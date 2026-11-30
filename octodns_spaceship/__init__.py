#
#
#

from collections import defaultdict
from logging import getLogger

from requests import Session
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

from octodns import __VERSION__ as octodns_version
from octodns.provider import ProviderException
from octodns.provider.base import BaseProvider
from octodns.record import Record

__version__ = '0.1.0'


class SpaceshipClientException(ProviderException):
    pass


class SpaceshipClientBadRequest(SpaceshipClientException):
    pass


class SpaceshipClientUnauthorized(SpaceshipClientException):
    pass


class SpaceshipClientForbidden(SpaceshipClientException):
    pass


class SpaceshipClientNotFound(SpaceshipClientException):
    pass


def _error_message(response):
    '''
    Spaceship answers errors as application/problem+json, ``detail`` says what
    went wrong in general and ``data[].details`` which item was at fault.
    '''
    try:
        body = response.json()
        message = body['detail']
        details = [d['details'] for d in body.get('data', []) if 'details' in d]
        if details:
            message = f'{message} {"; ".join(details)}'
    except (ValueError, KeyError, TypeError, AttributeError):
        message = response.text
    url = response.url.split('?')[0]
    return f'{response.status_code} {response.request.method} {url}: {message}'


class SpaceshipClient(object):
    '''
    Thin wrapper around the parts of the Spaceship API the provider uses:
    https://docs.spaceship.dev/
    '''

    # PUT and DELETE take at most this many records per request
    MAX_ITEMS = 500

    def __init__(
        self,
        api_key,
        api_secret,
        page_size=100,
        timeout=30,
        retries=3,
        endpoint='https://spaceship.dev/api/v1',
    ):
        self.page_size = page_size
        self.timeout = timeout
        self.endpoint = endpoint

        session = Session()
        session.headers.update(
            {
                'X-API-Key': api_key,
                'X-API-Secret': api_secret,
                'User-Agent': f'octodns/{octodns_version} octodns-spaceship/{__version__}',
            }
        )
        # Spaceship rate limits (300 requests per 300 seconds and domain) and
        # answers 429 with a Retry-After header, which urllib3 honors. Saving
        # and deleting records are idempotent, so they are retried as well.
        retry = Retry(
            total=retries,
            status_forcelist=(429, 502, 503, 504),
            allowed_methods=None,
            backoff_factor=1,
            respect_retry_after_header=True,
            raise_on_status=False,
        )
        session.mount('https://', HTTPAdapter(max_retries=retry))
        self._session = session

    def _request(self, method, path, **kwargs):
        response = self._session.request(
            method, f'{self.endpoint}{path}', timeout=self.timeout, **kwargs
        )
        if response.ok:
            return response
        message = _error_message(response)
        exception = {
            400: SpaceshipClientBadRequest,
            401: SpaceshipClientUnauthorized,
            403: SpaceshipClientForbidden,
            404: SpaceshipClientNotFound,
        }.get(response.status_code, SpaceshipClientException)
        raise exception(message)

    def _paginate(self, path):
        items = []
        while True:
            params = {'take': self.page_size, 'skip': len(items)}
            data = self._request('GET', path, params=params).json()
            page = data['items']
            items.extend(page)
            if not page or len(items) >= data['total']:
                return items

    def domains(self):
        return self._paginate('/domains')

    def records(self, domain):
        return self._paginate(f'/dns/records/{domain}')

    def save_records(self, domain, items):
        for i in range(0, len(items), self.MAX_ITEMS):
            # force: false keeps Spaceship's own conflict checks on
            body = {'force': False, 'items': items[i : i + self.MAX_ITEMS]}
            self._request('PUT', f'/dns/records/{domain}', json=body)

    def delete_records(self, domain, items):
        for i in range(0, len(items), self.MAX_ITEMS):
            self._request(
                'DELETE',
                f'/dns/records/{domain}',
                json=items[i : i + self.MAX_ITEMS],
            )


class SpaceshipProvider(BaseProvider):
    '''
    Spaceship DNS provider for octoDNS

    .. code-block:: yaml

        providers:
          spaceship:
            class: octodns_spaceship.SpaceshipProvider
            api_key: env/SPACESHIP_API_KEY
            api_secret: env/SPACESHIP_API_SECRET
            # Optional, the defaults are shown
            # records per request when reading (1-500)
            #page_size: 100
            # seconds to wait for an answer
            #timeout: 30
            # how often a request is retried after a 429 or 5xx answer
            #retries: 3
            # TTL range Spaceship accepts
            #min_ttl: 60
            #max_ttl: 3600

    Spaceship accepts TTLs from 60 to 3600 seconds. A desired record outside
    ``min_ttl``/``max_ttl`` is an error as long as ``strict_supports`` is on, or
    is clamped to the range, with a warning, when it is off.
    '''

    SUPPORTS_GEO = False
    SUPPORTS_DYNAMIC = False
    SUPPORTS_ROOT_NS = False
    SUPPORTS = set(
        ('A', 'AAAA', 'ALIAS', 'CAA', 'CNAME', 'MX', 'NS', 'SRV', 'TXT')
    )

    # A CNAME or ALIAS is a single record per name. Spaceship refuses a second
    # one ("CNAME with host ... already exists") instead of replacing it.
    SINGLE_VALUE_TYPES = ('ALIAS', 'CNAME')

    # What Spaceship stores when a record has no TTL (also the API maximum)
    DEFAULT_TTL = 3600

    # See _data_for_TXT
    STRAY_BACKSLASH_MARK = ' [published with a backslash before a semicolon]'

    def __init__(
        self,
        id,
        api_key,
        api_secret,
        page_size=100,
        timeout=30,
        retries=3,
        min_ttl=60,
        max_ttl=3600,
        *args,
        **kwargs,
    ):
        self.log = getLogger(f'SpaceshipProvider[{id}]')
        self.log.debug(
            '__init__: id=%s, page_size=%d, timeout=%s, retries=%d, '
            'min_ttl=%d, max_ttl=%d',
            id,
            page_size,
            timeout,
            retries,
            min_ttl,
            max_ttl,
        )
        super().__init__(id, *args, **kwargs)
        self.min_ttl = min_ttl
        self.max_ttl = max_ttl
        self._client = SpaceshipClient(
            api_key, api_secret, page_size, timeout, retries
        )

    def list_zones(self):
        self.log.debug('list_zones:')
        return sorted(f'{domain["name"]}.' for domain in self._client.domains())

    # reading

    @staticmethod
    def _fqdn(value):
        # Spaceship returns some targets with the trailing dot and some without
        return value if value.endswith('.') else f'{value}.'

    @staticmethod
    def _octodns_name(raw):
        '''The octoDNS name of a record as Spaceship returns it'''
        host = raw['name']
        host = '' if host == '@' else host
        if raw['type'] == 'SRV':
            # Spaceship keeps service and protocol apart from the host
            return '.'.join(
                p for p in (raw['service'], raw['protocol'], host) if p
            )
        return host

    def _data_for_values(self, _type, raws, values):
        return {
            'type': _type,
            'ttl': raws[0].get('ttl', self.DEFAULT_TTL),
            'values': values,
        }

    def _data_for_single(self, _type, raws, value):
        if len(raws) > 1:
            self.log.warning(
                'populate: %s %s has %d records, only the first is used',
                _type,
                raws[0]['name'],
                len(raws),
            )
        return {
            'type': _type,
            'ttl': raws[0].get('ttl', self.DEFAULT_TTL),
            'value': self._fqdn(value),
        }

    def _data_for_A(self, _type, raws):
        return self._data_for_values(_type, raws, [r['address'] for r in raws])

    _data_for_AAAA = _data_for_A

    def _data_for_ALIAS(self, _type, raws):
        return self._data_for_single(_type, raws, raws[0]['aliasName'])

    def _data_for_CNAME(self, _type, raws):
        return self._data_for_single(_type, raws, raws[0]['cname'])

    def _data_for_CAA(self, _type, raws):
        values = [
            {'flags': r['flag'], 'tag': r['tag'], 'value': r['value']}
            for r in raws
        ]
        return self._data_for_values(_type, raws, values)

    def _data_for_MX(self, _type, raws):
        values = [
            {
                'preference': r['preference'],
                'exchange': self._fqdn(r['exchange']),
            }
            for r in raws
        ]
        return self._data_for_values(_type, raws, values)

    def _data_for_NS(self, _type, raws):
        values = [self._fqdn(r['nameserver']) for r in raws]
        return self._data_for_values(_type, raws, values)

    def _data_for_SRV(self, _type, raws):
        values = [
            {
                'priority': r['priority'],
                'weight': r['weight'],
                'port': r['port'],
                'target': self._fqdn(r['target']),
            }
            for r in raws
        ]
        return self._data_for_values(_type, raws, values)

    def _txt_value(self, published):
        # octoDNS wants every semicolon escaped (`\;`), while the record as it
        # is published has bare ones (_params_for_TXT strips the escape on the
        # way out). A `\;` that Spaceship returns is part of the published
        # value: records pushed earlier with the escape kept have a literal
        # backslash there, which makes a DMARC, DKIM or MTA-STS record
        # unparseable. octoDNS cannot express that (it rejects `\\\;` as double
        # escaped), so mark the value instead; it then differs from the desired
        # one and the plan rewrites the record clean.
        stray = '\\;' in published
        value = published.replace('\\;', ';').replace(';', '\\;')
        return value + self.STRAY_BACKSLASH_MARK if stray else value

    def _data_for_TXT(self, _type, raws):
        values = [self._txt_value(r['value']) for r in raws]
        return self._data_for_values(_type, raws, values)

    def populate(self, zone, target=False, lenient=False):
        self.log.debug(
            'populate: name=%s, target=%s, lenient=%s',
            zone.name,
            target,
            lenient,
        )

        try:
            raws = self._client.records(zone.name[:-1])
        except SpaceshipClientNotFound:
            return False

        grouped = defaultdict(list)
        skipped = set()
        for raw in raws:
            if raw['type'] in self.SUPPORTS:
                grouped[(self._octodns_name(raw), raw['type'])].append(raw)
            else:
                skipped.add(raw['type'])
        for _type in sorted(skipped):
            self.log.warning('populate: skipping unsupported type %s', _type)

        before = len(zone.records)
        for (name, _type), group in grouped.items():
            data = getattr(self, f'_data_for_{_type}')(_type, group)
            record = Record.new(zone, name, data, source=self, lenient=lenient)
            zone.add_record(record, lenient=lenient)

        self.log.info('populate: found %d records', len(zone.records) - before)
        return True

    # writing

    def _process_desired_zone(self, desired):
        for record in desired.records:
            ttl = min(max(record.ttl, self.min_ttl), self.max_ttl)
            if ttl != record.ttl:
                new = record.copy()
                new.ttl = ttl
                desired.add_record(new, replace=True)
                self.supports_warn_or_except(
                    f'{record.fqdn} has ttl {record.ttl}, Spaceship accepts '
                    f'{self.min_ttl} to {self.max_ttl}',
                    f'using {ttl}',
                )
        return super()._process_desired_zone(desired)

    def _item(self, record, **fields):
        return {
            'type': record._type,
            'name': record.name or '@',
            'ttl': record.ttl,
            **fields,
        }

    def _params_for_A(self, record):
        for value in record.values:
            yield self._item(record, address=value)

    _params_for_AAAA = _params_for_A

    def _params_for_ALIAS(self, record):
        yield self._item(record, aliasName=record.value.rstrip('.'))

    def _params_for_CNAME(self, record):
        yield self._item(record, cname=record.value.rstrip('.'))

    def _params_for_CAA(self, record):
        for value in record.values:
            # the API calls it `flag`, not `flags`
            yield self._item(
                record, flag=value.flags, tag=value.tag, value=value.value
            )

    def _params_for_MX(self, record):
        for value in record.values:
            yield self._item(
                record,
                preference=value.preference,
                exchange=value.exchange.rstrip('.'),
            )

    def _params_for_NS(self, record):
        for value in record.values:
            yield self._item(record, nameserver=value.rstrip('.'))

    def _params_for_SRV(self, record):
        service, protocol, *host = record.name.split('.')
        for value in record.values:
            item = self._item(
                record,
                service=service,
                protocol=protocol,
                priority=value.priority,
                weight=value.weight,
                port=value.port,
                target=value.target.rstrip('.'),
            )
            item['name'] = '.'.join(host) or '@'
            yield item

    def _params_for_TXT(self, record):
        for value in record.values:
            # the escape octoDNS wants is not part of the published value
            yield self._item(record, value=value.replace('\\;', ';'))

    def _items_for(self, record):
        return list(getattr(self, f'_params_for_{record._type}')(record))

    def _live_index(self, domain):
        index = defaultdict(list)
        for raw in self._client.records(domain):
            index[(raw['type'], self._octodns_name(raw))].append(raw)
        return index

    def _items_to_delete(self, index, record):
        '''
        The records to send to DELETE for an existing octoDNS record.

        Spaceship matches a delete against the stored record exactly and
        answers success when nothing matches, so a body rebuilt from octoDNS'
        view (a CNAME value without its trailing dot, a TTL, a duplicate value,
        a field such as ``group``) can silently delete nothing. Use the records
        Spaceship itself returned for that name and type, every one of them:
        the octoDNS record is the whole set.
        '''
        found = [
            dict(raw) for raw in index.get((record._type, record.name), [])
        ]
        if found:
            return found

        items = self._items_for(record)
        self.log.warning(
            '_items_to_delete: Spaceship holds no %s record named %r; '
            'falling back to the rebuilt body %s',
            record._type,
            record.name,
            items,
        )
        return items

    def _prepare_creates(self, domain, items):
        '''
        Return the items that still have to be created.

        For CNAME and ALIAS items the live zone is read again:

        - an identical record that is already there is left alone;
        - a different record of the same name and type (left behind by a
          delete that did not match, or simply the record being replaced) is
          deleted, using the body Spaceship returned, so the create does not
          collide with it.
        '''
        if not any(i['type'] in self.SINGLE_VALUE_TYPES for i in items):
            return items

        live = defaultdict(list)
        for raw in self._client.records(domain):
            if raw['type'] in self.SINGLE_VALUE_TYPES:
                live[(raw['type'], raw['name'])].append(raw)

        stale = []
        todo = []
        for item in items:
            key = (item['type'], item['name'])
            if key not in live:
                todo.append(item)
                continue
            same = [
                r
                for r in live[key]
                if all(r.get(k) == v for k, v in item.items())
            ]
            if same and len(live[key]) == 1:
                self.log.info(
                    '_prepare_creates: %s %s is already in place',
                    item['type'],
                    item['name'],
                )
                continue
            self.log.warning(
                '_prepare_creates: %s %s exists as %s, removing it first',
                item['type'],
                item['name'],
                live[key],
            )
            stale.extend(live[key])
            todo.append(item)

        if stale:
            self._client.delete_records(domain, stale)
        return todo

    def _apply(self, plan):
        desired = plan.desired
        changes = plan.changes
        domain = desired.name[:-1]
        self.log.debug(
            '_apply: zone=%s, len(changes)=%d', desired.name, len(changes)
        )

        index = None
        deletes = []
        creates = []
        for change in changes:
            if change.existing is not None:
                if index is None:
                    index = self._live_index(domain)
                deletes.extend(self._items_to_delete(index, change.existing))
            if change.new is not None:
                creates.extend(self._items_for(change.new))

        # Deletes go first so that a replaced CNAME is out of the way. An update
        # is a delete of what is there and a create of what is wanted.
        if deletes:
            self._client.delete_records(domain, deletes)
        if creates:
            creates = self._prepare_creates(domain, creates)
        if creates:
            self._client.save_records(domain, creates)

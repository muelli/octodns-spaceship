#
#
#

'''
Tests of what the provider sends to Spaceship, against a fake Spaceship API.

The fake behaves like the real API did in the failures this guards against:

- DELETE only removes an item that matches a stored record exactly, and answers
  success either way (Spaceship stores CNAME values with or without a trailing
  dot, and records carry extra fields such as ``group``);
- PUT (save) refuses a CNAME whose host exists ("CNAME with host ... already
  exists").
'''

from copy import deepcopy
from unittest import TestCase

from requests_mock import mock as requests_mock

from octodns.provider.plan import Plan
from octodns.record import Create, Delete, Record, Update
from octodns.zone import Zone

from octodns_spaceship import SpaceshipClientBadRequest, SpaceshipProvider

URL = 'https://spaceship.dev/api/v1/dns/records/example.com'
CUSTOM = {'type': 'custom'}


class FakeApi(object):
    def __init__(self, live, skip_deletes=0):
        self.live = deepcopy(live)
        # the first N DELETE calls answer success and remove nothing
        self.skip_deletes = skip_deletes
        self.deletes = []
        self.puts = []
        self.gets = 0

    def install(self, mock):
        mock.get(URL, json=self._get)
        mock.delete(URL, json=self._delete)
        mock.put(URL, json=self._put)

    def _get(self, request, context):
        self.gets += 1
        take = int(request.qs['take'][0])
        skip = int(request.qs['skip'][0])
        return {
            'items': deepcopy(self.live[skip : skip + take]),
            'total': len(self.live),
        }

    def _delete(self, request, context):
        items = request.json()
        silent = len(self.deletes) < self.skip_deletes
        self.deletes.append(items)
        if not silent:
            for item in items:
                # an exact match only, otherwise silently nothing
                if item in self.live:
                    self.live.remove(item)
        return {}

    def _put(self, request, context):
        body = request.json()
        self.puts.append(body)
        for item in body['items']:
            if item['type'] == 'CNAME' and any(
                r['type'] == 'CNAME' and r['name'] == item['name']
                for r in self.live
            ):
                context.status_code = 400
                return {
                    'detail': 'Request validation error.',
                    'data': [
                        {
                            'details': f'CNAME with host {item["name"]} '
                            'already exists'
                        }
                    ],
                }
        self.live.extend(body['items'])
        return {}


def run(api, make_changes, **kwargs):
    zone = Zone('example.com.', [])
    kwargs.setdefault('retries', 0)
    provider = SpaceshipProvider('test', 'key', 'secret', **kwargs)
    plan = Plan(zone, zone, make_changes(zone), True)
    with requests_mock() as mock:
        api.install(mock)
        provider._apply(plan)
    return api


def record(zone, name, _type, ttl, **value):
    data = {'type': _type, 'ttl': ttl}
    key = 'values' if isinstance(value.get('values'), list) else 'value'
    data[key] = value.get('values', value.get('value'))
    return Record.new(zone, name, data, lenient=True)


def cname(name, target, ttl=1800, **extra):
    return {
        'type': 'CNAME',
        'name': name,
        'cname': target,
        'ttl': ttl,
        'group': CUSTOM,
        **extra,
    }


class TestApply(TestCase):
    def update_cname(self, api, existing_ttl, new_ttl, **kwargs):
        def changes(zone):
            old = record(
                zone,
                'k._domainkey',
                'CNAME',
                existing_ttl,
                value='k.dkim.example.net.',
            )
            new = record(
                zone,
                'k._domainkey',
                'CNAME',
                new_ttl,
                value='k.dkim.example.net.',
            )
            return [Update(old, new)]

        return run(api, changes, **kwargs)

    def test_update_of_a_cname_stored_with_a_trailing_dot_and_extra_fields(
        self,
    ):
        live = cname('k._domainkey', 'k.dkim.example.net.')
        api = self.update_cname(FakeApi([live]), 1800, 3600)
        # what is created is what octoDNS wants: no trailing dot, no `group`
        self.assertEqual(
            [
                {
                    'type': 'CNAME',
                    'name': 'k._domainkey',
                    'cname': 'k.dkim.example.net',
                    'ttl': 3600,
                }
            ],
            api.live,
        )
        # the delete sent the record exactly as Spaceship returned it, which
        # a body rebuilt from the octoDNS record would not have matched
        self.assertEqual([[live]], api.deletes)

    def test_update_of_a_cname_whose_live_ttl_is_out_of_range(self):
        # Spaceship may hold a TTL outside the range it accepts for new records
        live = cname('k._domainkey', 'k.dkim.example.net', ttl=7200)
        api = self.update_cname(FakeApi([live]), 7200, 3600)
        self.assertEqual([3600], [r['ttl'] for r in api.live])
        self.assertEqual(7200, api.deletes[0][0]['ttl'])

    def test_a_delete_that_still_matches_nothing_is_caught_before_the_create(
        self,
    ):
        # safety net: whatever the reason the delete did nothing, the create
        # must not collide with the record that is still there
        live = cname('k._domainkey', 'k.dkim.example.net.')
        api = self.update_cname(FakeApi([live], skip_deletes=1), 1800, 3600)
        self.assertEqual(['k.dkim.example.net'], [r['cname'] for r in api.live])
        self.assertEqual(1, len(api.live))
        # the first delete did nothing, the check before creating removed it
        self.assertEqual(2, len(api.deletes))
        self.assertEqual(1, len(api.puts))

    def test_an_identical_live_cname_is_left_alone(self):
        live = [
            {
                'type': 'CNAME',
                'name': 'k._domainkey',
                'cname': 'k.dkim.example.net',
                'ttl': 3600,
            }
        ]
        api = self.update_cname(FakeApi(live, skip_deletes=1), 1800, 3600)
        self.assertEqual([], api.puts)
        self.assertEqual(live, api.live)

    def test_a_cname_create_over_an_existing_cname_removes_it_first(self):
        # the plan had no idea about the existing CNAME, e.g. it was added
        # after the plan was made: the API would answer "already exists"
        live = cname('www', 'old.example.net.')
        api = run(
            FakeApi([live]),
            lambda zone: [
                Create(
                    record(zone, 'www', 'CNAME', 300, value='new.example.net.')
                )
            ],
        )
        self.assertEqual([[live]], api.deletes)
        self.assertEqual(['new.example.net'], [r['cname'] for r in api.live])

    def test_a_cname_create_leaves_other_live_records_alone(self):
        live = [
            {
                'type': 'A',
                'name': 'other',
                'address': '9.9.9.9',
                'ttl': 300,
                'group': CUSTOM,
            }
        ]
        api = run(
            FakeApi(live),
            lambda zone: [
                Create(
                    record(zone, 'www', 'CNAME', 300, value='new.example.net.')
                )
            ],
        )
        self.assertEqual([], api.deletes)
        self.assertEqual(['other', 'www'], sorted(r['name'] for r in api.live))

    def test_a_cname_create_that_the_api_refuses_raises(self):
        # every delete does nothing, so the CNAME is still there when it is
        # created: the API's refusal has to surface with its reason
        api = FakeApi([cname('www', 'x.example.net')], skip_deletes=100)
        with self.assertRaises(SpaceshipClientBadRequest) as ctx:
            run(
                api,
                lambda zone: [
                    Create(
                        record(
                            zone, 'www', 'CNAME', 300, value='y.example.net.'
                        )
                    )
                ],
            )
        self.assertIn('CNAME with host www already exists', str(ctx.exception))

    def test_delete_of_a_cname_stored_with_a_trailing_dot(self):
        live = [cname('_autoconfig', 'www.example.net.')]
        api = run(
            FakeApi(live),
            lambda zone: [
                Delete(
                    record(
                        zone,
                        '_autoconfig',
                        'CNAME',
                        1800,
                        value='www.example.net.',
                    )
                )
            ],
        )
        self.assertEqual([], api.live)
        self.assertEqual([], api.puts)

    def test_update_removes_every_duplicate_live_value(self):
        mx = {
            'type': 'MX',
            'name': '@',
            'preference': 0,
            'exchange': 'mail.example.net.',
            'ttl': 1800,
            'group': CUSTOM,
        }
        # Spaceship held the same MX twice

        def changes(zone):
            value = {'preference': 0, 'exchange': 'mail.example.net.'}
            old = record(zone, '', 'MX', 1800, values=[value])
            new = record(zone, '', 'MX', 300, value=value)
            return [Update(old, new)]

        api = run(FakeApi([dict(mx), dict(mx)]), changes)
        self.assertEqual(
            [
                {
                    'type': 'MX',
                    'name': '@',
                    'ttl': 300,
                    'preference': 0,
                    'exchange': 'mail.example.net',
                }
            ],
            api.live,
        )
        self.assertEqual([[mx, mx]], api.deletes)

    def test_update_removes_all_live_values_and_creates_the_new_ones(self):
        live = [
            {
                'type': 'A',
                'name': 'www',
                'address': a,
                'ttl': 300,
                'group': CUSTOM,
            }
            for a in ('1.1.1.1', '2.2.2.2')
        ]
        live.append(
            {
                'type': 'A',
                'name': 'other',
                'address': '9.9.9.9',
                'ttl': 300,
                'group': CUSTOM,
            }
        )

        def changes(zone):
            old = record(zone, 'www', 'A', 300, values=['1.1.1.1', '2.2.2.2'])
            new = record(zone, 'www', 'A', 300, values=['2.2.2.2', '3.3.3.3'])
            return [Update(old, new)]

        api = run(FakeApi(live), changes)
        self.assertEqual(
            [('other', '9.9.9.9'), ('www', '2.2.2.2'), ('www', '3.3.3.3')],
            sorted((r['name'], r['address']) for r in api.live),
        )

    def test_delete_without_a_live_record_falls_back_to_the_rebuilt_body(self):
        api = FakeApi([])
        with self.assertLogs('SpaceshipProvider[test]', 'WARNING') as logs:
            run(
                api,
                lambda zone: [
                    Delete(record(zone, 'gone', 'A', 7200, values=['1.1.1.1']))
                ],
            )
        self.assertIn('Spaceship holds no A record named', logs.output[0])
        # the TTL is the record's own, a delete is not clamped
        self.assertEqual(
            [
                [
                    {
                        'type': 'A',
                        'name': 'gone',
                        'ttl': 7200,
                        'address': '1.1.1.1',
                    }
                ]
            ],
            api.deletes,
        )

    def test_create_alias_and_srv(self):
        def changes(zone):
            return [
                Create(
                    record(zone, '', 'ALIAS', 300, value='target.example.net.')
                ),
                Create(
                    record(
                        zone,
                        '_sip._tcp.pbx',
                        'SRV',
                        300,
                        value={
                            'priority': 1,
                            'weight': 2,
                            'port': 5060,
                            'target': 'sip.example.net.',
                        },
                    )
                ),
            ]

        api = run(FakeApi([]), changes)
        self.assertEqual(
            [
                {
                    'type': 'ALIAS',
                    'name': '@',
                    'ttl': 300,
                    'aliasName': 'target.example.net',
                },
                {
                    'type': 'SRV',
                    'name': 'pbx',
                    'ttl': 300,
                    'service': '_sip',
                    'protocol': '_tcp',
                    'priority': 1,
                    'weight': 2,
                    'port': 5060,
                    'target': 'sip.example.net',
                },
            ],
            api.puts[0]['items'],
        )
        self.assertFalse(api.puts[0]['force'])

    def test_update_of_an_alias_and_srv_uses_the_live_records(self):
        alias = {
            'type': 'ALIAS',
            'name': '@',
            'aliasName': 'old.example.net.',
            'ttl': 300,
            'group': CUSTOM,
        }
        srv = {
            'type': 'SRV',
            'name': '@',
            'service': '_imap',
            'protocol': '_tcp',
            'priority': 0,
            'weight': 1,
            'port': 143,
            'target': 'imap.example.net.',
            'ttl': 300,
            'group': CUSTOM,
        }

        def changes(zone):
            value = {
                'priority': 0,
                'weight': 1,
                'port': 143,
                'target': 'imap.example.net.',
            }
            return [
                Update(
                    record(zone, '', 'ALIAS', 300, value='old.example.net.'),
                    record(zone, '', 'ALIAS', 300, value='new.example.net.'),
                ),
                Update(
                    record(zone, '_imap._tcp', 'SRV', 300, value=value),
                    record(zone, '_imap._tcp', 'SRV', 600, value=value),
                ),
            ]

        api = run(FakeApi([alias, srv]), changes)
        self.assertEqual([[alias, srv]], api.deletes)
        self.assertEqual(
            [('ALIAS', 300), ('SRV', 600)],
            sorted((r['type'], r['ttl']) for r in api.live),
        )

    def test_live_zone_is_read_in_pages(self):
        live = [
            {
                'type': 'A',
                'name': f'h{i}',
                'address': '1.1.1.1',
                'ttl': 300,
                'group': CUSTOM,
            }
            for i in range(5)
        ]
        api = run(
            FakeApi(live),
            lambda zone: [
                Delete(record(zone, 'h4', 'A', 300, values=['1.1.1.1']))
            ],
            page_size=2,
        )
        self.assertEqual(3, api.gets)
        self.assertEqual(
            ['h0', 'h1', 'h2', 'h3'], [r['name'] for r in api.live]
        )

    def test_only_deletes_and_creates_read_the_zone_when_needed(self):
        # a plain create of a record that is not a CNAME/ALIAS reads nothing
        api = run(
            FakeApi([]),
            lambda zone: [
                Create(record(zone, 'a', 'A', 300, values=['1.1.1.1']))
            ],
        )
        self.assertEqual(0, api.gets)
        self.assertEqual(1, len(api.puts))

    def test_txt_is_written_without_the_escape(self):
        api = run(
            FakeApi([]),
            lambda zone: [
                Create(
                    record(
                        zone, '_dmarc', 'TXT', 300, value='v=DMARC1\\; p=none'
                    )
                )
            ],
        )
        self.assertEqual('v=DMARC1; p=none', api.live[0]['value'])

    def test_a_stray_backslash_is_rewritten_clean(self):
        stray = {
            'type': 'TXT',
            'name': '_dmarc',
            'value': 'v=DMARC1\\; p=none',
            'ttl': 300,
            'group': CUSTOM,
        }
        desired = Zone('example.com.', [])
        desired.add_record(
            Record.new(
                desired,
                '_dmarc',
                {'type': 'TXT', 'ttl': 300, 'value': 'v=DMARC1\\; p=none'},
            )
        )
        provider = SpaceshipProvider('test', 'key', 'secret', retries=0)
        api = FakeApi([stray])
        with requests_mock() as mock:
            api.install(mock)
            plan = provider.plan(desired)
            self.assertEqual(1, len(plan.changes))
            provider.apply(plan)
        self.assertEqual(
            [
                {
                    'type': 'TXT',
                    'name': '_dmarc',
                    'ttl': 300,
                    'value': 'v=DMARC1; p=none',
                }
            ],
            api.live,
        )
        # and the next plan has nothing to do
        with requests_mock() as mock:
            api.install(mock)
            self.assertIsNone(provider.plan(desired))

    def test_plan_and_apply_with_a_ttl_outside_the_range(self):
        # clamping happens when the desired zone is processed, so what is
        # created is in range and the next plan is empty
        provider = SpaceshipProvider(
            'test', 'key', 'secret', retries=0, strict_supports=False
        )
        desired = Zone('example.com.', [])
        desired.add_record(
            Record.new(
                desired, 'a', {'type': 'A', 'ttl': 30, 'value': '1.1.1.1'}
            )
        )
        api = FakeApi([])
        with requests_mock() as mock:
            api.install(mock)
            provider.apply(provider.plan(desired))
            self.assertEqual([60], [r['ttl'] for r in api.live])
            self.assertIsNone(provider.plan(desired))

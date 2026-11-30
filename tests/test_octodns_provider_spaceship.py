#
#
#

from json import load
from os.path import dirname, join
from unittest import TestCase
from unittest.mock import patch

from requests_mock import mock as requests_mock

from octodns.provider import SupportsException
from octodns.provider.yaml import YamlProvider
from octodns.record import Record
from octodns.zone import Zone

from octodns_spaceship import (
    SpaceshipClient,
    SpaceshipClientBadRequest,
    SpaceshipClientException,
    SpaceshipClientForbidden,
    SpaceshipClientNotFound,
    SpaceshipClientUnauthorized,
    SpaceshipProvider,
    __version__,
)

API = 'https://spaceship.dev/api/v1'


def fixture(name):
    with open(join(dirname(__file__), 'fixtures', name)) as fh:
        return load(fh)


def paged(data):
    '''Serves ``data`` like Spaceship does, honoring take and skip'''

    def respond(request, context):
        take = int(request.qs['take'][0])
        skip = int(request.qs['skip'][0])
        return {
            'items': data['items'][skip : skip + take],
            'total': len(data['items']),
        }

    return respond


class TestSpaceshipProvider(TestCase):
    def setUp(self):
        self.provider = SpaceshipProvider('test', 'key', 'secret', retries=0)
        self.expected = Zone('unit.tests.', [])
        source = YamlProvider(
            'test',
            join(dirname(__file__), 'config'),
            escaped_semicolons=True,
            enforce_order=False,
        )
        source.populate(self.expected)

    def test_version(self):
        self.assertEqual('0.1.0', __version__)

    def test_list_zones(self):
        provider = SpaceshipProvider('test', 'key', 'secret', page_size=1)
        with requests_mock() as mock:
            mock.get(f'{API}/domains', json=paged(fixture('domains.json')))
            self.assertEqual(
                ['second.tests.', 'unit.tests.'], provider.list_zones()
            )
            # one page per domain, then total is reached
            self.assertEqual(2, mock.call_count)
            self.assertEqual(
                {'take': ['1'], 'skip': ['1']}, mock.last_request.qs
            )

    def test_populate(self):
        with requests_mock() as mock:
            mock.get(
                f'{API}/dns/records/unit.tests',
                json=paged(fixture('records.json')),
            )

            zone = Zone('unit.tests.', [])
            self.assertTrue(self.provider.populate(zone))
            # HTTPS and PTR are not supported and skipped
            self.assertEqual(15, len(zone.records))
            self.assertEqual(
                {'A', 'AAAA', 'CAA', 'CNAME', 'MX', 'NS', 'SRV', 'TXT'},
                {r._type for r in zone.records},
            )
            self.assertEqual(
                {'take': ['100'], 'skip': ['0']}, mock.last_request.qs
            )

            # everything but the TXT with a stray backslash is the expected zone
            changes = self.expected.changes(zone, self.provider)
            self.assertEqual(['_stray'], sorted(c.record.name for c in changes))

    def test_populate_pages(self):
        provider = SpaceshipProvider('test', 'key', 'secret', page_size=5)
        with requests_mock() as mock:
            mock.get(
                f'{API}/dns/records/unit.tests',
                json=paged(fixture('records.json')),
            )
            zone = Zone('unit.tests.', [])
            provider.populate(zone)
            self.assertEqual(15, len(zone.records))
            # 23 records in pages of 5
            self.assertEqual(5, mock.call_count)

    def test_populate_empty_page(self):
        # a page without items ends the loop even if total says there is more
        with requests_mock() as mock:
            mock.get(
                f'{API}/dns/records/unit.tests', json={'items': [], 'total': 10}
            )
            zone = Zone('unit.tests.', [])
            self.assertTrue(self.provider.populate(zone))
            self.assertEqual(0, len(zone.records))
            self.assertEqual(1, mock.call_count)

    def test_populate_unknown_zone(self):
        with requests_mock() as mock:
            mock.get(
                f'{API}/dns/records/unit.tests',
                status_code=404,
                json={'detail': 'Domain not found.'},
            )
            zone = Zone('unit.tests.', [])
            self.assertFalse(self.provider.populate(zone))
            self.assertEqual(0, len(zone.records))

    def test_plan(self):
        with requests_mock() as mock:
            mock.get(
                f'{API}/dns/records/unit.tests',
                json=paged(fixture('records.json')),
            )
            plan = self.provider.plan(self.expected)
            self.assertTrue(plan.exists)
            self.assertEqual(1, len(plan.changes))
            change = plan.changes[0]
            self.assertEqual('_stray', change.record.name)
            self.assertEqual(
                'v=DMARC1\\; p=none\\; rua=mailto:dmarc@unit.tests',
                change.new.values[0],
            )
            self.assertEqual(
                change.new.values[0] + SpaceshipProvider.STRAY_BACKSLASH_MARK,
                change.existing.values[0],
            )

    def test_errors(self):
        for status, exception in (
            (400, SpaceshipClientBadRequest),
            (401, SpaceshipClientUnauthorized),
            (403, SpaceshipClientForbidden),
            (404, SpaceshipClientNotFound),
            (422, SpaceshipClientException),
            (500, SpaceshipClientException),
        ):
            with requests_mock() as mock:
                mock.get(
                    f'{API}/domains', status_code=status, json={'detail': 'no'}
                )
                with self.assertRaises(exception) as ctx:
                    self.provider.list_zones()
                self.assertIn(
                    f'{status} GET {API}/domains: no', str(ctx.exception)
                )

    def test_error_details(self):
        body = {
            'detail': 'Request validation error.',
            'data': [
                {'field': 'items[0]', 'details': 'first'},
                {'details': 'second'},
                {'field': 'items[2]'},
            ],
        }
        with requests_mock() as mock:
            mock.get(f'{API}/domains', status_code=422, json=body)
            with self.assertRaises(SpaceshipClientException) as ctx:
                self.provider.list_zones()
            self.assertIn(
                'Request validation error. first; second', str(ctx.exception)
            )

    def test_error_without_json(self):
        with requests_mock() as mock:
            mock.get(f'{API}/domains', status_code=502, text='Bad Gateway')
            with self.assertRaises(SpaceshipClientException) as ctx:
                self.provider.list_zones()
            self.assertTrue(str(ctx.exception).endswith(': Bad Gateway'))

        # json that is not a problem description
        with requests_mock() as mock:
            mock.get(f'{API}/domains', status_code=500, json=['nope'])
            with self.assertRaises(SpaceshipClientException) as ctx:
                self.provider.list_zones()
            self.assertTrue(str(ctx.exception).endswith('["nope"]'))

    def test_request_settings(self):
        provider = SpaceshipProvider(
            'test', 'the-key', 'the-secret', timeout=7, retries=5
        )
        with requests_mock() as mock:
            mock.get(f'{API}/domains', json={'items': [], 'total': 0})
            provider.list_zones()
            request = mock.last_request
            self.assertEqual(7, request.timeout)
            self.assertEqual('the-key', request.headers['X-API-Key'])
            self.assertEqual('the-secret', request.headers['X-API-Secret'])
            self.assertIn(
                f'octodns-spaceship/{__version__}',
                request.headers['User-Agent'],
            )

        # 429 carries Retry-After and the API is rate limited, so it is retried
        retry = provider._client._session.get_adapter(API).max_retries
        self.assertEqual(5, retry.total)
        self.assertIn(429, retry.status_forcelist)
        self.assertTrue(retry.respect_retry_after_header)
        # saving and deleting is retried as well
        self.assertTrue(retry.is_retry('PUT', 503))
        self.assertTrue(retry.is_retry('DELETE', 429))
        self.assertFalse(retry.is_retry('GET', 400))

    def test_ttl_range(self):
        desired = Zone('unit.tests.', [])
        for name, ttl in (('low', 30), ('ok', 61), ('high', 7200)):
            desired.add_record(
                Record.new(
                    desired, name, {'type': 'A', 'ttl': ttl, 'value': '1.2.3.4'}
                )
            )

        # the API's limits are the default, strict_supports is on by default
        with self.assertRaises(SupportsException) as ctx:
            self.provider._process_desired_zone(desired.copy())
        self.assertIn('Spaceship accepts 60 to 3600', str(ctx.exception))

        provider = SpaceshipProvider(
            'test', 'key', 'secret', strict_supports=False
        )
        with self.assertLogs('SpaceshipProvider[test]', 'WARNING') as logs:
            zone = provider._process_desired_zone(desired.copy())
        self.assertEqual(
            {'low': 60, 'ok': 61, 'high': 3600},
            {r.name: r.ttl for r in zone.records},
        )
        self.assertEqual(2, len(logs.records))
        # the zone that was handed in is left alone
        self.assertEqual(
            {'low': 30, 'ok': 61, 'high': 7200},
            {r.name: r.ttl for r in desired.records},
        )

        # and the range is configurable
        provider = SpaceshipProvider(
            'test',
            'key',
            'secret',
            min_ttl=300,
            max_ttl=600,
            strict_supports=False,
        )
        zone = provider._process_desired_zone(desired.copy())
        self.assertEqual(
            {'low': 300, 'ok': 300, 'high': 600},
            {r.name: r.ttl for r in zone.records},
        )

    def test_ttl_range_in_a_plan(self):
        provider = SpaceshipProvider(
            'test', 'key', 'secret', retries=0, strict_supports=False
        )
        desired = Zone('unit.tests.', [])
        desired.add_record(
            Record.new(
                desired, 'www', {'type': 'A', 'ttl': 7200, 'value': '2.2.3.6'}
            )
        )
        with requests_mock() as mock:
            mock.get(
                f'{API}/dns/records/unit.tests',
                json={
                    'items': [
                        {
                            'type': 'A',
                            'name': 'www',
                            'ttl': 3600,
                            'address': '2.2.3.6',
                            'group': {'type': 'custom'},
                        }
                    ],
                    'total': 1,
                },
            )
            # the clamped record equals what is there, so there is no
            # perpetual change
            self.assertIsNone(provider.plan(desired))

    def test_data_for_edge_cases(self):
        zone = Zone('unit.tests.', [])
        raws = [
            {'type': 'ALIAS', 'name': '@', 'aliasName': 'target.unit.tests'},
            {'type': 'CNAME', 'name': 'a', 'cname': 'one.unit.tests'},
            {
                'type': 'CNAME',
                'name': 'a',
                'cname': 'two.unit.tests',
                'ttl': 60,
            },
            {'type': 'A', 'name': '@', 'address': '1.2.3.4', 'ttl': 120},
        ]
        with requests_mock() as mock:
            mock.get(
                f'{API}/dns/records/unit.tests',
                json={'items': raws, 'total': len(raws)},
            )
            with self.assertLogs('SpaceshipProvider[test]', 'WARNING') as logs:
                self.provider.populate(zone)
        self.assertIn('only the first is used', logs.output[0])

        records = {(r.name, r._type): r for r in zone.records}
        alias = records[('', 'ALIAS')]
        # no ttl is the API's maximum, the target gets its trailing dot
        self.assertEqual((3600, 'target.unit.tests.'), (alias.ttl, alias.value))
        cname = records[('a', 'CNAME')]
        self.assertEqual((3600, 'one.unit.tests.'), (cname.ttl, cname.value))
        self.assertEqual(120, records[('', 'A')].ttl)

    def test_items_for(self):
        zone = Zone('unit.tests.', [])

        def items(name, data):
            return self.provider._items_for(Record.new(zone, name, data))

        self.assertEqual(
            [
                {'type': 'A', 'name': '@', 'ttl': 300, 'address': '1.1.1.1'},
                {'type': 'A', 'name': '@', 'ttl': 300, 'address': '2.2.2.2'},
            ],
            items(
                '', {'type': 'A', 'ttl': 300, 'values': ['1.1.1.1', '2.2.2.2']}
            ),
        )
        self.assertEqual(
            [
                {
                    'type': 'AAAA',
                    'name': 'v6',
                    'ttl': 300,
                    'address': '2001:db8::1',
                }
            ],
            items('v6', {'type': 'AAAA', 'ttl': 300, 'value': '2001:db8::1'}),
        )
        self.assertEqual(
            [
                {
                    'type': 'ALIAS',
                    'name': '@',
                    'ttl': 300,
                    'aliasName': 'target.unit.tests',
                }
            ],
            items(
                '', {'type': 'ALIAS', 'ttl': 300, 'value': 'target.unit.tests.'}
            ),
        )
        # Spaceship does not like trailing dots when writing
        self.assertEqual(
            [
                {
                    'type': 'CNAME',
                    'name': 'c',
                    'ttl': 300,
                    'cname': 'target.unit.tests',
                }
            ],
            items(
                'c',
                {'type': 'CNAME', 'ttl': 300, 'value': 'target.unit.tests.'},
            ),
        )
        self.assertEqual(
            [
                {
                    'type': 'CAA',
                    'name': '@',
                    'ttl': 300,
                    'flag': 128,
                    'tag': 'issue',
                    'value': 'ca.unit.tests',
                }
            ],
            items(
                '',
                {
                    'type': 'CAA',
                    'ttl': 300,
                    'value': {
                        'flags': 128,
                        'tag': 'issue',
                        'value': 'ca.unit.tests',
                    },
                },
            ),
        )
        self.assertEqual(
            [
                {
                    'type': 'MX',
                    'name': '@',
                    'ttl': 300,
                    'preference': 10,
                    'exchange': 'mx.unit.tests',
                }
            ],
            items(
                '',
                {
                    'type': 'MX',
                    'ttl': 300,
                    'value': {'preference': 10, 'exchange': 'mx.unit.tests.'},
                },
            ),
        )
        self.assertEqual(
            [
                {
                    'type': 'NS',
                    'name': 'sub',
                    'ttl': 300,
                    'nameserver': 'ns.other.tests',
                }
            ],
            items(
                'sub', {'type': 'NS', 'ttl': 300, 'value': 'ns.other.tests.'}
            ),
        )
        # service and protocol are fields of their own, the name is the host
        srv = {
            'type': 'SRV',
            'ttl': 300,
            'value': {
                'priority': 1,
                'weight': 2,
                'port': 3,
                'target': 'srv.unit.tests.',
            },
        }
        expected = {
            'type': 'SRV',
            'ttl': 300,
            'service': '_sip',
            'protocol': '_tcp',
            'priority': 1,
            'weight': 2,
            'port': 3,
            'target': 'srv.unit.tests',
        }
        self.assertEqual([{**expected, 'name': '@'}], items('_sip._tcp', srv))
        self.assertEqual(
            [{**expected, 'name': 'host.sub'}], items('_sip._tcp.host.sub', srv)
        )
        self.assertEqual(
            [
                {
                    'type': 'TXT',
                    'name': 't',
                    'ttl': 300,
                    'value': 'v=DMARC1; p=none',
                }
            ],
            items(
                't', {'type': 'TXT', 'ttl': 300, 'value': 'v=DMARC1\\; p=none'}
            ),
        )

    def test_txt_semicolons(self):
        zone = Zone('unit.tests.', [])
        desired = r'v=DMARC1\; p=quarantine\; rua=mailto:dmarc@unit.tests'
        clean = 'v=DMARC1; p=quarantine; rua=mailto:dmarc@unit.tests'
        txt = self.provider._data_for_TXT

        # published bare: reads as the octoDNS value, and is written back bare
        self.assertEqual([desired], txt('TXT', [{'value': clean}])['values'])
        record = Record.new(
            zone, '_dmarc', {'type': 'TXT', 'ttl': 300, 'value': desired}
        )
        self.assertEqual(clean, self.provider._items_for(record)[0]['value'])

        # published with the backslash kept: must differ from the desired value
        # (a sync then rewrites it), yet be a value octoDNS accepts
        stray = txt('TXT', [{'value': clean.replace(';', '\\;')}])['values'][0]
        self.assertNotEqual(desired, stray)
        self.assertEqual(
            desired + SpaceshipProvider.STRAY_BACKSLASH_MARK, stray
        )
        Record.new(zone, '_dmarc', {'type': 'TXT', 'ttl': 300, 'value': stray})

        # a value without semicolons is untouched
        self.assertEqual(
            ['hello world'], txt('TXT', [{'value': 'hello world'}])['values']
        )


class TestSpaceshipClient(TestCase):
    def test_chunking(self):
        client = SpaceshipClient('key', 'secret', retries=0)
        items = [{'type': 'A', 'name': str(i)} for i in range(5)]
        with patch.object(SpaceshipClient, 'MAX_ITEMS', 2):
            with requests_mock() as mock:
                mock.put(f'{API}/dns/records/unit.tests', status_code=204)
                mock.delete(f'{API}/dns/records/unit.tests', status_code=204)

                client.save_records('unit.tests', items)
                self.assertEqual(
                    [2, 2, 1],
                    [len(r.json()['items']) for r in mock.request_history],
                )
                self.assertEqual(
                    [False] * 3,
                    [r.json()['force'] for r in mock.request_history],
                )

                mock.reset_mock()
                client.delete_records('unit.tests', items)
                self.assertEqual(
                    [2, 2, 1], [len(r.json()) for r in mock.request_history]
                )

                mock.reset_mock()
                client.delete_records('unit.tests', [])
                client.save_records('unit.tests', [])
                self.assertEqual(0, mock.call_count)

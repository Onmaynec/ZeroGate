"""stdlib-only offline tests for probe report comparison."""
import importlib.util
import json
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / 'scripts' / 'compare-probes.py'
spec = importlib.util.spec_from_file_location('compare_probes', SCRIPT)
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)


def report(status='ok', https=False):
    check = lambda s: {'status': s, 'elapsed_ms': 1, 'attempts': 1}
    h = lambda: {'tls': 'not_tested', 'http_head': 'not_tested', 'http_status': None, 'elapsed_ms': 0}
    return {'schema_version': 2, 'version': '0.3.0-alpha.15',
            'network_profile': 'system-route-https-head-v1' if https else 'system-route-v1',
            'https_enabled': https, 'timeout_ms': 2000, 'started_unix_ms': 123,
            'driver_loaded_by_probe': False, 'strategy_changed': False,
            'service_functionality_verified': False,
            'endpoints': [{'endpoint': {'service': 'youtube', 'component': 'web',
                                        'host': 'www.youtube.com', 'port': 443},
                           'system_resolution': check(status), 'tcp_ipv4': check(status),
                           'tcp_ipv6': check('no_address_for_family'),
                           'https_ipv4': h(), 'https_ipv6': h(),
                           'http_api': check('not_tested'), 'quic': check('not_tested'),
                           'user_function': check('not_tested')}]}


def extended_report():
    data = report(https=True)
    data.update(schema_version=3, network_profile='system-route-extended-v1')
    endpoint = data['endpoints'][0]
    for key in ('http_api', 'quic', 'user_function'):
        del endpoint[key]
    result = lambda status, verified=False, code=None: {
        'status': status, 'transport_verified': verified, 'http_status': code, 'elapsed_ms': 10}
    endpoint['extended'] = {
        'public_probe': dict(zip(('kind', 'method', 'path', 'media_type'), mod.PUBLIC['www.youtube.com'])),
        'public_ipv4': result('ok', True, 200),
        'public_ipv6': result('no_address_for_family'),
        'http3_ipv4': result('http_error', True, 403),
        'http3_ipv6': result('no_address_for_family'),
    }
    return data


class CompareProbeTests(unittest.TestCase):
    def load(self, obj):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / 'report.json'
            p.write_text(json.dumps(obj), encoding='utf-8')
            return mod.load(p)

    def test_identical(self):
        result, code = mod.compare(self.load(report()), self.load(report()))
        self.assertEqual(code, 0)
        self.assertEqual(result['changes'], [])
        self.assertFalse(result['service_functionality_verified'])

    def test_status_changes_not_overinterpreted(self):
        result, code = mod.compare(self.load(report('ok')), self.load(report('timeout')))
        self.assertEqual(code, 0)
        self.assertEqual(len(result['changes']), 2)
        self.assertEqual(result['changes'][0]['after'], 'timeout')

    def test_incompatible_profile(self):
        result, code = mod.compare(self.load(report()), self.load(report(https=True)))
        self.assertEqual(code, 3)
        self.assertIn('network_profile', result['mismatched_fields'])

    def test_no_unknown_hosts_or_duplicates(self):
        data = report()
        data['endpoints'][0]['endpoint']['host'] = 'personal.internal'
        with self.assertRaises(mod.InvalidReport):
            self.load(data)
        data = report()
        data['endpoints'].append(data['endpoints'][0].copy())
        with self.assertRaises(mod.InvalidReport):
            self.load(data)

    def test_rejects_unverified_claims_and_unexpected_status(self):
        data = report()
        data['service_functionality_verified'] = True
        with self.assertRaises(mod.InvalidReport):
            self.load(data)
        data = report()
        data['endpoints'][0]['tcp_ipv4']['status'] = 'unblocked'
        with self.assertRaises(mod.InvalidReport):
            self.load(data)

    def test_endpoint_set_mismatch(self):
        data = report()
        data['endpoints'][0]['endpoint'].update(service='discord', component='web_api_host', host='discord.com')
        result, code = mod.compare(self.load(report()), self.load(data))
        self.assertEqual(code, 3)
        self.assertIn('endpoint_set', result['mismatched_fields'])

    def test_extended_comparison_and_schema_mismatch(self):
        after = extended_report()
        after['endpoints'][0]['extended']['http3_ipv4'].update(
            status='quic_unavailable', transport_verified=False, http_status=None)
        result, code = mod.compare(self.load(extended_report()), self.load(after))
        self.assertEqual(code, 0)
        self.assertEqual(len(result['changes']), 3)
        self.assertFalse(result['service_functionality_verified'])
        result, code = mod.compare(self.load(report(https=True)), self.load(after))
        self.assertEqual(code, 3)
        self.assertIn('schema_version', result['mismatched_fields'])

    def test_extended_invalid_definition_and_transport(self):
        data = extended_report()
        data['endpoints'][0]['extended']['public_probe']['path'] = '/private'
        with self.assertRaises(mod.InvalidReport):
            self.load(data)
        data = extended_report()
        data['endpoints'][0]['extended']['http3_ipv4']['transport_verified'] = False
        with self.assertRaises(mod.InvalidReport):
            self.load(data)

    def test_version_cannot_reflect_arbitrary_strings(self):
        data = report()
        data['version'] = 'my-private-token'
        with self.assertRaises(mod.InvalidReport):
            self.load(data)
        data = report()
        data['started_unix_ms'] = 2**100
        with self.assertRaises(mod.InvalidReport):
            self.load(data)

    def test_incompatible_version(self):
        data = report()
        data['version'] = '0.3.0-alpha.16'
        result, code = mod.compare(self.load(report()), self.load(data))
        self.assertEqual(code, 3)
        self.assertIn('version', result['mismatched_fields'])


if __name__ == '__main__':
    unittest.main()

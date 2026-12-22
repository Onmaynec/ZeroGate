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

    def test_incompatible_version(self):
        data = report()
        data['version'] = '0.3.0-alpha.16'
        result, code = mod.compare(self.load(report()), self.load(data))
        self.assertEqual(code, 3)
        self.assertIn('version', result['mismatched_fields'])


if __name__ == '__main__':
    unittest.main()

"""Synthetic and loopback-only tests; never access a live driver or external service."""
import importlib.util
import ipaddress
import socket
import threading
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / 'scripts' / 'acceptance-fixture.py'
spec = importlib.util.spec_from_file_location('acceptance_fixture', SCRIPT)
fixture = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fixture)


class FixtureTests(unittest.TestCase):
    def test_exact_requests_and_no_open_echo(self):
        for mode in ('dns', 'echo'):
            data = fixture.request(mode, 2)
            self.assertEqual(fixture.identify(mode, data, 3), 2)
            self.assertIsNone(fixture.identify(mode, data, 2))
            self.assertIsNone(fixture.identify(mode, data[:-1], 3))
            self.assertIsNone(fixture.identify(mode, b'personal secret', 3))
        self.assertNotEqual(fixture.request('dns', 2), fixture.response('dns', 2))

    def test_reports_never_contain_addresses_or_payload(self):
        r = fixture.result('dns', 'udp', 'ipv6', 'client', 3, {0, 2}, 1, 0)
        self.assertFalse(r['pass'])
        self.assertEqual(r['verified'], 2)
        self.assertEqual(len(r['synthetic_sha256']), 64)
        self.assertNotIn('fixture.invalid', str(r))

    def exercise(self, host, transport, mode):
        addr = ipaddress.ip_address(host)
        af = socket.AF_INET if addr.version == 4 else socket.AF_INET6
        kind = socket.SOCK_STREAM if transport == 'tcp' else socket.SOCK_DGRAM
        with socket.socket(af, kind) as sock:
            try:
                sock.bind((host, 0))
            except OSError:
                if addr.version == 6:
                    self.skipTest('IPv6 loopback unavailable')
                raise
            if transport == 'tcp':
                sock.listen(8)
            reports = []
            worker = threading.Thread(target=lambda: reports.append(
                fixture.serve(sock, mode, transport, f'ipv{addr.version}', 3, 4)))
            worker.start()
            client = fixture.connect(addr, sock.getsockname()[1], mode, transport, 3)
            worker.join(6)
            self.assertFalse(worker.is_alive())
            self.assertTrue(client['pass'], client)
            self.assertTrue(reports[0]['pass'], reports)
            self.assertEqual(client['synthetic_sha256'], reports[0]['synthetic_sha256'])

    def test_ipv4_tcp_dns(self):
        self.exercise('127.0.0.1', 'tcp', 'dns')

    def test_ipv4_udp_dns(self):
        self.exercise('127.0.0.1', 'udp', 'dns')

    def test_ipv6_tcp_echo(self):
        self.exercise('::1', 'tcp', 'echo')

    def test_ipv6_udp_echo(self):
        self.exercise('::1', 'udp', 'echo')


if __name__ == '__main__':
    unittest.main()

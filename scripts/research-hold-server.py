#!/usr/bin/env python3
"""Controlled local HTTP fixture. No external access, files or request logging."""
import argparse
import ipaddress
import time
from http.server import BaseHTTPRequestHandler, HTTPServer

BODY = b"ZeroGate evidence coverage OK"
PRIVATE = tuple(ipaddress.ip_network(cidr) for cidr in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))


class Handler(BaseHTTPRequestHandler):
    def setup(self):
        self.request.settimeout(5)
        super().setup()

    def log_message(self, *_args):
        pass

    def do_GET(self):
        if self.path != "/hold":
            self.send_error(404)
            return
        self.send_response(200)
        self.send_header("Content-Length", str(len(BODY)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.flush()
        # Keep the TCP connection established while the owner-table sampler runs.
        time.sleep(self.server.hold_seconds)
        try:
            self.wfile.write(BODY)
            self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError, TimeoutError):
            pass
        self.close_connection = True


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bind", required=True, type=ipaddress.IPv4Address)
    parser.add_argument("--port", type=int, default=8080)
    parser.add_argument("--hold-ms", type=int, default=1500)
    args = parser.parse_args()
    if not (args.bind.is_loopback or any(args.bind in net for net in PRIVATE)):
        parser.error("bind must be a specific private IPv4 or loopback address")
    if not 1024 <= args.port <= 65535 or not 500 <= args.hold_ms <= 3000:
        parser.error("port 1024..65535; hold-ms 500..3000")
    with HTTPServer((str(args.bind), args.port), Handler) as server:
        server.hold_seconds = args.hold_ms / 1000
        print("Local evidence fixture ready; Ctrl+C to stop", flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass


if __name__ == "__main__":
    main()

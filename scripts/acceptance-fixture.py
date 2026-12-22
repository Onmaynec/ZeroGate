#!/usr/bin/env python3
"""Finite, private-network TCP/UDP fixture with synthetic echo and DNS messages.

No WinDivert control, arbitrary payload, scanning, or client identifiers in reports.
Start a fresh server for each baseline/Observe/Passthrough phase.
"""
import argparse
import hashlib
import ipaddress
import json
import socket
import struct
import sys
import time

MAX_MESSAGES = 100
QUESTION = b'\x07fixture\x07invalid\x00\x00\x01\x00\x01'
NETWORKS = tuple(map(ipaddress.ip_network, (
    '10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', 'fc00::/7',
    '127.0.0.0/8', '::1/128',
)))


def private_address(text):
    try:
        addr = ipaddress.ip_address(text)
    except ValueError as exc:
        raise argparse.ArgumentTypeError('use a numeric private fixture address') from exc
    if not any(addr in net for net in NETWORKS):
        raise argparse.ArgumentTypeError('only private or loopback fixture addresses allowed')
    return addr


def bounded_int(lo, hi):
    def parse(text):
        try:
            number = int(text)
        except ValueError as exc:
            raise argparse.ArgumentTypeError('expected integer') from exc
        if not lo <= number <= hi:
            raise argparse.ArgumentTypeError(f'expected {lo}..{hi}')
        return number
    return parse


def request(mode, index):
    if mode == 'dns':
        # Fixed synthetic query, transaction ID is the fixture sequence.
        return struct.pack('!6H', index, 0x0100, 1, 0, 0, 0) + QUESTION
    return b'ZG01' + struct.pack('!H', index) + hashlib.sha256(
        b'ZeroGate controlled acceptance v1' + struct.pack('!H', index)).digest()


def response(mode, index):
    if mode == 'dns':
        # Valid response with the question echoed and no RDATA.
        return struct.pack('!6H', index, 0x8180, 1, 0, 0, 0) + QUESTION
    return request(mode, index)


def identify(mode, data, count):
    if len(data) != len(request(mode, 0)):
        return None
    index = int.from_bytes(data[:2] if mode == 'dns' else data[4:6], 'big')
    return index if index < count and data == request(mode, index) else None


def recv_exact(conn, size, deadline):
    chunks = bytearray()
    while len(chunks) < size:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError
        conn.settimeout(min(remaining, 1.0))
        part = conn.recv(size - len(chunks))
        if not part:
            if not chunks:
                return None
            raise ValueError('truncated fixture message')
        chunks.extend(part)
    return bytes(chunks)


def frame(mode, data):
    return struct.pack('!H', len(data)) + data if mode == 'dns' else data


def read_message(conn, mode, deadline):
    size = len(request(mode, 0))
    if mode == 'dns':
        prefix = recv_exact(conn, 2, deadline)
        if prefix is None:
            return None
        if int.from_bytes(prefix, 'big') != size:
            raise ValueError('unexpected fixture frame size')
    data = recv_exact(conn, size, deadline)
    if data is None and mode == 'dns':
        raise ValueError('missing fixture frame')
    return data


def result(mode, transport, family, role, count, seen, failures, duplicates):
    # Hash only the deterministic, successfully verified synthetic messages.
    digest = hashlib.sha256(b''.join(response(mode, i) for i in sorted(seen))).hexdigest()
    return {'schema_version': 1, 'fixture': f'{mode}-v1', 'role': role,
            'transport': transport, 'family': family, 'expected': count,
            'verified': len(seen), 'errors': failures, 'duplicates': duplicates,
            'synthetic_sha256': digest,
            'pass': len(seen) == count and failures == 0 and duplicates == 0}


def serve(sock, mode, transport, family, count, seconds):
    deadline = time.monotonic() + seconds
    seen = set()
    failures = duplicates = 0

    def verify(data):
        nonlocal failures, duplicates
        index = identify(mode, data, count)
        if index is None:
            failures += 1
            return None
        if index in seen:
            duplicates += 1
        seen.add(index)
        return response(mode, index)

    while len(seen) < count and time.monotonic() < deadline:
        sock.settimeout(min(0.25, max(0.001, deadline - time.monotonic())))
        try:
            if transport == 'udp':
                try:
                    data, peer = sock.recvfrom(2048)
                except socket.timeout:
                    continue
                reply = verify(data)
                if reply is not None:
                    sock.sendto(reply, peer)
            else:
                try:
                    conn, _ = sock.accept()
                except socket.timeout:
                    continue
                with conn:
                    # DNS can carry multiple messages per connection, ordinary
                    # echo tests make a fresh connection for each message.
                    for _ in range(2 if mode == 'dns' else 1):
                        if time.monotonic() >= deadline:
                            break
                        data = read_message(conn, mode, deadline)
                        if data is None:
                            break
                        reply = verify(data)
                        if reply is None:
                            break
                        conn.sendall(frame(mode, reply))
        except (OSError, ValueError):
            failures += 1
    return result(mode, transport, family, 'server', count, seen, failures, duplicates)


def connect(addr, port, mode, transport, count):
    family = 'ipv4' if addr.version == 4 else 'ipv6'
    af = socket.AF_INET if addr.version == 4 else socket.AF_INET6
    kind = socket.SOCK_DGRAM if transport == 'udp' else socket.SOCK_STREAM
    seen = set()
    failures = 0
    group = 2 if mode == 'dns' and transport == 'tcp' else 1
    for first in range(0, count, group):
        try:
            with socket.socket(af, kind) as sock:
                sock.settimeout(1.0)
                sock.connect((str(addr), port))
                for index in range(first, min(first + group, count)):
                    data = request(mode, index)
                    if transport == 'tcp' and mode == 'dns':
                        # Two writes deliberately split the length prefix;
                        # TCP may coalesce them, so no segment-count claim.
                        wire = frame(mode, data)
                        sock.sendall(wire[:1])
                        time.sleep(0.01)
                        sock.sendall(wire[1:])
                        reply = read_message(sock, mode, time.monotonic() + 1)
                    elif transport == 'tcp':
                        sock.sendall(data)
                        reply = read_message(sock, mode, time.monotonic() + 1)
                    else:
                        sock.send(data)
                        reply = sock.recv(2048)
                    if reply != response(mode, index):
                        failures += 1
                    else:
                        seen.add(index)
        except (OSError, ValueError):
            failures += 1
    return result(mode, transport, family, 'client', count, seen, failures, 0)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('role', choices=('server', 'client'))
    parser.add_argument('--address', type=private_address, required=True)
    parser.add_argument('--port', type=bounded_int(1, 65535), required=True)
    parser.add_argument('--mode', choices=('echo', 'dns'), default='echo')
    parser.add_argument('--transport', choices=('tcp', 'udp'), required=True)
    parser.add_argument('--count', type=bounded_int(1, MAX_MESSAGES), default=10)
    parser.add_argument('--seconds', type=bounded_int(1, 120), default=30, help='server lifetime (seconds)')
    args = parser.parse_args(argv)
    af = socket.AF_INET if args.address.version == 4 else socket.AF_INET6
    family = 'ipv4' if af == socket.AF_INET else 'ipv6'
    try:
        if args.role == 'client':
            report = connect(args.address, args.port, args.mode, args.transport, args.count)
        else:
            kind = socket.SOCK_DGRAM if args.transport == 'udp' else socket.SOCK_STREAM
            with socket.socket(af, kind) as sock:
                if af == socket.AF_INET6:
                    sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
                sock.bind((str(args.address), args.port))
                if args.transport == 'tcp':
                    sock.listen(8)
                print('Fixture ready; run the client explicitly.', file=sys.stderr, flush=True)
                report = serve(sock, args.mode, args.transport, family, args.count, args.seconds)
    except (OSError, ValueError):
        # Never expose exception messages containing local addresses or paths.
        report = result(args.mode, args.transport, family, args.role, args.count, set(), 1, 0)
    print(json.dumps(report, sort_keys=True))
    return 0 if report['pass'] else 1


if __name__ == '__main__':
    sys.exit(main())

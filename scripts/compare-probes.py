#!/usr/bin/env python3
"""Offline, privacy-limited comparison of ZeroGate probe run JSON reports."""
import argparse
import json
import sys
from pathlib import Path

HOSTS = {
    ('youtube', 'web', 'www.youtube.com', 443),
    ('youtube', 'thumbnail_host', 'i.ytimg.com', 443),
    ('discord', 'web_api_host', 'discord.com', 443),
    ('discord', 'gateway_host', 'gateway.discord.gg', 443),
    ('telegram', 'public_link_host', 't.me', 443),
    ('telegram', 'bot_api_host', 'api.telegram.org', 443),
}
CHECKS = ('system_resolution', 'tcp_ipv4', 'tcp_ipv6', 'https_ipv4',
          'https_ipv6', 'http_api', 'quic', 'user_function')
STATUSES = {'ok', 'timeout', 'resolution_error', 'no_eligible_address',
            'no_address_for_family', 'refused', 'network_error', 'skipped',
            'not_tested', 'tool_unavailable', 'tls_error', 'certificate_error',
            'http_error', 'indeterminate'}

class InvalidReport(ValueError):
    pass


def load(path):
    try:
        # Cap report bytes, including hostile or accidentally excessive input.
        with Path(path).open('rb') as f:
            data = f.read(262145)
        if len(data) > 262144:
            raise InvalidReport('report exceeds 256 KiB')
        report = json.loads(data)
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise InvalidReport('cannot read a valid JSON report') from exc
    if not isinstance(report, dict) or report.get('schema_version') != 2:
        raise InvalidReport('expected probe run schema_version=2')
    for key in ('version', 'network_profile'):
        if not isinstance(report.get(key), str) or not report[key]:
            raise InvalidReport('invalid '+key)
    if not isinstance(report.get('timeout_ms'), int) or isinstance(report['timeout_ms'], bool) or not 100 <= report['timeout_ms'] <= 5000:
        raise InvalidReport('invalid timeout_ms')
    if type(report.get('https_enabled')) is not bool:
        raise InvalidReport('invalid https_enabled')
    if report['network_profile'] != ('system-route-https-head-v1' if report['https_enabled'] else 'system-route-v1'):
        raise InvalidReport('network profile and HTTPS setting disagree')
    if report.get('driver_loaded_by_probe') is not False or report.get('strategy_changed') is not False:
        raise InvalidReport('not a passive ZeroGate probe report')
    if report.get('service_functionality_verified') is not False:
        raise InvalidReport('unverifiable functionality claim')
    if not isinstance(report.get('started_unix_ms'), int) or type(report['started_unix_ms']) is bool or report['started_unix_ms'] < 0:
        raise InvalidReport('invalid timestamp')
    endpoints = report.get('endpoints')
    if not isinstance(endpoints, list) or not 1 <= len(endpoints) <= 6:
        raise InvalidReport('invalid endpoint list')
    selected = {}
    for item in endpoints:
        if not isinstance(item, dict) or not isinstance(item.get('endpoint'), dict):
            raise InvalidReport('invalid endpoint')
        e = item['endpoint']
        key = (e.get('service'), e.get('component'), e.get('host'), e.get('port'))
        if any(type(value) is not str for value in key[:3]) or type(key[3]) is not int or key not in HOSTS or key in selected:
            raise InvalidReport('unexpected or duplicate endpoint')
        values = {}
        for check in CHECKS:
            obj = item.get(check)
            if not isinstance(obj, dict):
                raise InvalidReport('missing check '+check)
            fields = ('tls', 'http_head') if check.startswith('https_') else ('status',)
            for field in fields:
                value = obj.get(field)
                if type(value) is not str or value not in STATUSES:
                    raise InvalidReport('invalid status for '+check)
                values[check+'.'+field] = value
            if check.startswith('https_'):
                code = obj.get('http_status')
                if code is not None and (type(code) is not int or not 200 <= code <= 599):
                    raise InvalidReport('invalid HTTP status')
                values[check+'.http_status'] = code
        selected[key] = values
    return report, selected


def compare(before, after):
    old, old_items = before
    new, new_items = after
    keys = ('schema_version', 'version', 'network_profile', 'timeout_ms', 'https_enabled')
    mismatches = [key for key in keys if old[key] != new[key]]
    if old_items.keys() != new_items.keys():
        mismatches.append('endpoint_set')
    if mismatches:
        return {'comparable': False, 'mismatched_fields': mismatches, 'changes': []}, 3
    changes = []
    for key in sorted(old_items):
        for field in sorted(old_items[key]):
            a, b = old_items[key][field], new_items[key][field]
            if a == b:
                continue
            # Not-tested, absent IPv6 and HTTP errors are not connectivity verdicts.
            changes.append({'service': key[0], 'component': key[1], 'host': key[2],
                            'check': field, 'before': a, 'after': b})
    return {'comparable': True, 'version': new['version'],
            'network_profile': new['network_profile'], 'timeout_ms': new['timeout_ms'],
            'before_started_unix_ms': old['started_unix_ms'],
            'after_started_unix_ms': new['started_unix_ms'],
            'endpoint_count': len(new_items), 'changes': changes,
            'service_functionality_verified': False}, 0


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('before', help='first probe run --json report')
    parser.add_argument('after', help='second probe run --json report')
    args = parser.parse_args(argv)
    try:
        result, exit_code = compare(load(args.before), load(args.after))
    except InvalidReport as exc:
        print(json.dumps({'comparable': False, 'error': str(exc)}))
        return 2
    print(json.dumps(result, sort_keys=True, separators=(',', ':')))
    return exit_code


if __name__ == '__main__':
    sys.exit(main())

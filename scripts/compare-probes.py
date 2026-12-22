#!/usr/bin/env python3
"""Offline, privacy-limited comparison of ZeroGate probe run JSON reports."""
import argparse
import json
import re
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
EXTENDED_STATUSES = STATUSES | {'unsupported', 'quic_unavailable', 'unexpected_response', 'response_limit'}
PUBLIC = {
    'www.youtube.com': ('public_video_metadata', 'GET', '/oembed?url=https%3A%2F%2Fwww.youtube.com%2Fwatch%3Fv%3DM7lc1UVf-VE&format=json', 'application/json'),
    'i.ytimg.com': ('public_thumbnail', 'GET', '/vi/M7lc1UVf-VE/default.jpg', 'image/jpeg'),
    'discord.com': ('public_gateway_discovery', 'GET', '/api/v10/gateway', 'application/json'),
    'gateway.discord.gg': ('websocket_session', 'unsupported', None, None),
    't.me': ('public_link_head', 'HEAD', '/telegram', None),
    'api.telegram.org': ('authenticated_bot_api', 'unsupported', None, None),
}
EXTENDED_CHECKS = ('public_ipv4', 'public_ipv6', 'http3_ipv4', 'http3_ipv6')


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
    except InvalidReport:
        raise
    except (OSError, ValueError, RecursionError) as exc:
        raise InvalidReport('cannot read a valid JSON report') from exc
    if not isinstance(report, dict) or type(report.get('schema_version')) is not int or report['schema_version'] not in (2, 3):
        raise InvalidReport('expected probe run schema_version=2 or 3')
    extended = report['schema_version'] == 3
    if type(report.get('version')) is not str or not re.fullmatch(r'[0-9]{1,9}\.[0-9]{1,9}\.[0-9]{1,9}(?:-(?:alpha|beta|rc)\.[0-9]{1,9})?', report['version']):
        raise InvalidReport('invalid version')
    if not isinstance(report.get('timeout_ms'), int) or isinstance(report['timeout_ms'], bool) or not 100 <= report['timeout_ms'] <= 5000:
        raise InvalidReport('invalid timeout_ms')
    if type(report.get('https_enabled')) is not bool:
        raise InvalidReport('invalid https_enabled')
    if extended and not report['https_enabled']:
        raise InvalidReport('extended profile requires HTTPS')
    profile = ('system-route-extended-v1' if extended else
               'system-route-https-head-v1' if report['https_enabled'] else 'system-route-v1')
    if report.get('network_profile') != profile:
        raise InvalidReport('network profile and HTTPS setting disagree')
    if report.get('driver_loaded_by_probe') is not False or report.get('strategy_changed') is not False:
        raise InvalidReport('not a passive ZeroGate probe report')
    if report.get('service_functionality_verified') is not False:
        raise InvalidReport('unverifiable functionality claim')
    if type(report.get('started_unix_ms')) is not int or not 0 <= report['started_unix_ms'] < 2**64:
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
        for check in (CHECKS[:5] if extended else CHECKS):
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
        if extended:
            ext = item.get('extended')
            if not isinstance(ext, dict):
                raise InvalidReport('missing extended checks')
            expected = dict(zip(('kind', 'method', 'path', 'media_type'), PUBLIC[key[2]]))
            if ext.get('public_probe') != expected:
                raise InvalidReport('unexpected public check definition')
            for name in EXTENDED_CHECKS:
                obj = ext.get(name)
                if not isinstance(obj, dict):
                    raise InvalidReport('missing extended result')
                status, verified, code = (obj.get(k) for k in ('status', 'transport_verified', 'http_status'))
                if type(status) is not str or status not in EXTENDED_STATUSES or type(verified) is not bool:
                    raise InvalidReport('invalid extended status')
                if code is not None and (type(code) is not int or not 200 <= code <= 599):
                    raise InvalidReport('invalid extended HTTP status')
                if verified != (code is not None):
                    raise InvalidReport('inconsistent transport verification')
                if name.startswith('public_') and expected['method'] == 'unsupported' and status != 'unsupported':
                    raise InvalidReport('unsupported public probe reported as tested')
                if status in ('ok', 'http_error', 'unexpected_response') and not verified:
                    raise InvalidReport('HTTP result without verified transport')
                if status == 'ok' and not 200 <= code < 300:
                    raise InvalidReport('success with non-successful HTTP status')
                values[name+'.status'] = status
                values[name+'.transport_verified'] = verified
                values[name+'.http_status'] = code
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

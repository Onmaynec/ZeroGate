# Independent Attribution & Evidence Architecture — alpha.12

## Decision and scope

Alpha.11 local tests: Observe 40 SOCKET CONNECT / 40 FLOW established / 40 agreements, 202 parsed, 77 matched / 77 excluded / 48 unknown. Passthrough 80 SOCKET CONNECT / 80 FLOW established / 40 agreements / 36 unverified / 4 missing; 40 PID4 FLOW failures (Win32 31), 40 SOCKET snapshot failures, 204 parsed/forwarded, all unknown. These counts support an interception-associated effect, not proof of causal origin, recapture, or packet identity.

Sources: [GetExtendedTcpTable](https://learn.microsoft.com/en-us/windows/win32/api/iphlpapi/nf-iphlpapi-getextendedtcptable), [MIB_TCPROW_OWNER_PID](https://learn.microsoft.com/en-us/windows/win32/api/tcpmib/ns-tcpmib-mib_tcprow_owner_pid), [TCP/IP ETW](https://learn.microsoft.com/en-us/windows/win32/etw/tcpip), [ETW buffer loss](https://learn.microsoft.com/en-us/windows/win32/etw/consuming-events), [WinDivert 2.2](https://reqrypt.org/windivert-doc.html).

## Components and trust boundaries

- Existing NETWORK packet engine: unchanged bytes/direct return; existing FLOW attribution remains the only decision path.
- FLOW/SOCKET: same driver family, corroboration is not independent.
- IP Helper sampler: separate worker and Windows API, not packet interception. Opt-in only; app scope plus all targets IPv4 TCP. A system TCP owner table is transiently queried in memory, immediately restricted to exact target, established state, nonzero addresses/ports. No unrelated owners are retained or reported.
- A sample is bounded to 4 MiB, three buffer sizing attempts, 4096 scoped rows, 100 ms between samples; 250 ms maximum age since collection start. API failures and bounds errors invalidate the sample. No refresh from packet activity. Connection owner row is not packet owner proof; PID reuse cannot be entirely excluded by snapshot timing alone. IPv6, UDP, listening and non-established states are excluded in this phase.
- Evidence resolver: diagnostic-only verdict. A unanimous verified non-PID4 candidate in a mixed group is compared to the independent full identity, but original lookup remains Ambiguous. Distinct process creation times or paths disagree. Duplicate conflicting independent rows remain conflict; unavailable never substitutes a prior snapshot. No global priority override, no artifact allowlisting, no new packet operation.
- Counters `evidence_*` partition compared packet lookups when opted in; `independent_diagnostics` counts samples/rows, not packets; null when disabled. No raw process IDs, paths, connection keys or payloads in these reports. Independent agreement never changes `app_scope_matched`.

## Research protocol

1. Use a controlled local test server and two known programs, selected and excluded, same build and exact scope. Use repeated baseline (no driver), Observe and direct Passthrough with identical requests, order, timed stops, and HTTP response-body verification. Repeat at least three times; record complete aggregate reports locally.
2. Compare request success, received/forwarded/parsed counts, FLOW and SOCKET events, PID4 categories, independent sample availability and resolver verdicts. Keep missing/expired/unverified separate from conflict. If independent corroboration occurs in a mixed group, report a candidate only, not packet attribution.
3. A Drop arm changes TCP handshake and retry behavior and cannot alone prove reinjection causality. This version deliberately adds no live Drop mode, does not alter send/receive descriptors or filters, and makes no causal claim. Any future causal experiment needs an isolated lab protocol and independent ground truth.
4. ETW schema inventory: `scripts/research-etw.ps1` accepts an existing local ETL and reports event ID/version/opcode/schema field names only, or captures an explicitly authorized short trace on an isolated lab with `-Collect -IsolatedLab`. This is a schema discovery stage, not a live ETW owner decoder. Header PID is not authoritative; validate payload field mapping for each event version, QPC/FILETIME conversion, event delivery order and loss before using ETW as evidence. Trace metadata can include unrelated machine activity; do not share ETL or run on shared/production systems. The circular trace may lose events; loss is explicitly unknown in the schema report.

## Acceptance gates

- CI on Windows/Linux, malformed input regressions, independent sampling diagnostics and opt-out unchanged.
- Local tests verify no forwarding regressions, exact response bodies and cleanup. Compare repeatability and sample coverage. Short-lived flows can be missed.
- ETW provider schema and loss/clock validation, and independent identity agreement must be physically demonstrated before a later packet-level policy change.
- No known/allow decision based solely on IP Helper, SOCKET agreement, numeric PID4, or timing proximity. Unresolved mixed groups remain unknown/direct. FR-007 remains open.

## Offline comparison

`zerogate research compare --observe-report observe.json --passthrough-report passthrough.json --json` reads only alpha.12 stopped run reports with matching visible research profile settings, validates aggregate counter partitions and produces a side-by-side comparison. It cannot prove exact target equality, requests, response integrity, causal origin or attribution acceptance. New run-report fields are additive: version, mode, and non-identifying research profile settings. Keep JSON stdout separate from stderr when recording. No network or driver access by compare.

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

## Alpha.13 coverage and long-lived fixture

Physical alpha.12: 756 successful samples across both modes, 12 scoped row observations, 16 mixed-candidate corroborated packet lookups out of 162 mixed in Passthrough. Sample count is not connection coverage. Alpha.13 reports five exclusive independent observation categories (known/missing/unverified/conflict/unavailable) per compared lookup independently of resolver verdicts. Known means a verified process snapshot for a connection-table row, not packet ownership. Successful samples split into empty/nonempty; expired-at-publication is an overlapping subset of successful. Collection duration includes API and snapshot work, and sampler_elapsed_ms is actual worker lifetime. Sampling period and max age remain 100/250ms. No history is used to extend evidence lifetime.

For a controlled lab, transfer scripts/research-hold-server.py to the owned LAN server and run with its specific private IPv4 bind and port 8080, hold 1500ms. Use scripts/research-hold-client.ps1 -Target <lab IPv4> -Count 4 on the test Windows machine, while each unchanged Observe/Passthrough profile runs. The client alternates curl.exe and PowerShell HttpWebRequest, verifies expected response content, and emits only counts and elapsed time. Keep the same settings and run three repetitions plus no-driver baseline; do not infer packet ownership from request success. Use research compare for same-version reports.

ETW provider inventory: powershell -NoProfile -File scripts/research-etw.ps1 -Manifest. Uses Get-WinEvent -ListProvider, returns static metadata only; no trace is started. See https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.diagnostics/get-winevent?view=powershell-5.1. Event schemas declared in manifests may differ from observed ETL; compare separately. Existing ETL/isolated capture modes remain optional, loss remains unverified, no PID inference or live ETW decoder. No causal experiment or change in packet processing.

## Alpha.14 ETW schema validation and readiness

Physical alpha.13 tests deferred; retain its long-lived fixture and coverage checks. ETW reports now use schema_version 2. Trace schema inventory includes aggregate timestamp presence, regressions in enumeration order and span in milliseconds; no timestamps or payload values exported. `zerogate research etw-compare --manifest-report etw-manifest.json --trace-report etw-trace.json --json` compares provider, event ID, version, opcode and exact ordered field names with bounded input. Multiple distinct declared layouts are ambiguous. Unknown opcode is not a match. Static types and observed names are not proof of decoding, clock alignment, event loss or attribution. Microsoft documents native ETW loss accounting in https://learn.microsoft.com/en-us/windows/win32/etw/consuming-events and https://learn.microsoft.com/en-us/windows/win32/etw/trace-logfile-header; these counters are not read by the current PowerShell inventory. Loss remains unknown even for fully matching names. Existing isolated capture opt-in and local-only handling remain unchanged.

Independent unavailable lookup reasons now partition unavailable: not_ready, sample_failed, sample_expired, lock_busy, worker_unavailable. A new sample state replaces the prior sample on every result; no refresh or fallback. These are diagnostic categories, not packet loss. Run research compare on same-version engine reports. No new attribution policy, packet operations or reinjection experiment.

## Alpha.15 native ETL header evidence

Build optional helper with `scripts\\build-etw-header.cmd` (MSVC x64 + Windows SDK). `target\\research\\zerogate-etw-header.exe local.etl` opens an existing local ETL (max 64 MiB), reads `EVENT_TRACE_LOGFILEW.LogfileHeader` populated by OpenTraceW, closes the handle without ProcessTrace. API docs: https://learn.microsoft.com/en-us/windows/win32/api/evntrace/nf-evntrace-opentracew and https://learn.microsoft.com/en-us/windows/desktop/ETW/trace-logfile-header. Output contains aggregate header event/buffer losses, buffers written, log mode, pointer size, clock type and frequency. No raw timestamps, process identities or event payloads. A file header may be incomplete; circular overwrite and report truncation are not excluded by zero loss counters. The header does not prove that the trace belongs to a particular workload or that the trace is complete.

Optional `-HeaderTool` path for research-etw.ps1 Existing or Collect modes reads the same ETL before schema inventory and embeds header diagnostics in the schema v2 report. Use a completed immutable ETL and a trusted locally built helper; no cryptographic binding or trace-wide completeness guarantee. `research etw-compare` validates header fields, exposes reported loss and circular mode, still sets loss_verified, attribution_accepted, clock_alignment_verified and causal_claim false. Same-name manifest layouts with different input/output types are now ambiguous. No live ETW decoder or packet policy change.

# DNS Transport Diagnostics — v0.3.0-alpha.3

Первый инкремент Issue #5. DNS поверх TCP разбирается только при включённой `tcp_reassembly` и наблюдаемом SYN на TCP/53. Не производится угадывание границы из произвольного сегмента.

- Двухбайтовая длина в сетевом порядке, минимум 12 байт DNS, диагностический лимит 16 384 байта сообщения.
- До 32 сообщений в первых 16 424 байтах TCP-потока, максимум 128 одновременно отслеживаемых префиксов. Это ограниченная начальная диагностика, не полноценная TCP state machine.
- Незавершённый кадр ожидает непрерывного префикса; полностью полученный, но структурно повреждённый кадр прекращает разбор. Превышение бюджета отмечается отдельно. Повторы не увеличивают число уже разобранных сообщений; конфликтующий overlap прекращает дальнейшую классификацию, но не отменяет ранее накопленные метрики.
- Счётчики `dns_tcp_queries`, `dns_tcp_responses`, `dns_tcp_errors`, `dns_tcp_truncated`, `dns_tcp_unknown`, `dns_tcp_malformed`, `dns_tcp_limit_hits`, `dns_tcp_partial_fin` находятся в `reassembly` JSON. Последний считает только наблюдаемый FIN с неполным непрерывным кадром, не все потерянные сообщения.
- Данные временно буферизуются в RAM; payload, имена и RDATA не выводятся и не сохраняются на диск. Метрики DNS/UDP отдельно.

Пример `profiles/dns-tcp-observe.toml` использует документальный адрес; замените на IP собственного контролируемого тестового сервера. `config plan` не загружает драйвер. Live-фильтр остаётся outbound-only; ответы и полные сессии не гарантируются. DoT, DoH, mDNS, QUIC short headers и двунаправленная атрибуция не входят в этот инкремент. Passthrough не модифицируется.

## Opt-in bidirectional observation (FR-008)

Set `bidirectional_observe = true` in an Observe profile targeting only TCP/UDP
port 53 or UDP port 443. See `profiles/dns-bidirectional-observe.toml`.
Its addresses are documentation placeholders; use only your controlled test endpoints.
The setting is rejected for Passthrough and application scope. Default remains outbound-only.

A single read-only NETWORK sniff handle observes exact remote IP, protocol and port:
destination for outbound, source for inbound. Direction is taken from NETWORK packet
metadata, not deduced from DNS QR bits or the address. User-mode scope is rechecked.
Unknown direction is counted and excluded from classification. The Observe handle
does not reinject; the original outbound Passthrough filter and send-before-parse
path are unchanged. An inbound packet is not attributed to an application or joined
to an outbound flow merely because the reverse tuple happens to match.

The run report identifies `capture_visibility` as `outbound_only` or
`bidirectional_partial`. Legacy `protocols`, `reassembly` and flow tracker
remain **outbound**. When opted in, `stats.directional` contains received counts for
outbound, inbound and unknown direction (including packets excluded by user-mode
scope), plus `inbound_protocols` and `inbound_reassembly`.
Each directional TCP prefix table is capped at min(max_flows, 128), so opt-in mode
has at most 256 tracked prefixes across both directions. Each is SYN/SYN-ACK
anchored independently with the existing per-prefix framing and retransmission limits.
Top-level packet/byte counts describe captured packets; they are not delivered-packet
or complete-session counts. No request/response pairing, loss or retransmission
rate for UDP can be inferred. The tables and packet buffers remain in memory only.

- mDNS: multicast/5353 is outside this scope.
- DoT: TLS/853 is not DNS framing.
- DoH: encrypted HTTPS/HTTP3 content is not decoded.
- QUIC: classification is structural long-header only; encrypted short headers,
  handshake completion, streams, and connection migration are not inferred.

Acceptance still requires controlled Windows 10/11 x64 IPv4/IPv6 runs,
comparison to direct fixture traffic, and separate Passthrough baseline tests.
Synthetic tests and hosted build CI cannot attest packet delivery on real desktops.

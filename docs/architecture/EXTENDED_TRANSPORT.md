# Extended Transport — v0.3.0-alpha.1 (historical increment)

Этот инкремент расширяет read-only диагностику транспортов. Он не добавляет сетевую модификацию и не меняет политику live-режима: в WinDivert по-прежнему допускается только `direct` в Observe/Passthrough.

## DNS поверх UDP/53

Парсер вызывается только для UDP-пакетов, у которых source или destination port равен 53. Он проверяет:

- 12-байтовый DNS header, opcode и зарезервированный Z-бит;
- ограниченное количество вопросов и resource records;
- QNAME и owner names, включая compression pointers;
- границы QTYPE/QCLASS, RR fixed fields и RDATA;
- отсутствие усечения и лишних байтов в конце сообщения.

Compression pointers должны ссылаться назад, не выходить за границы сообщения и не образовывать чрезмерно длинную цепочку. Развёрнутое имя ограничено 255 байтами. Внутреннее содержимое имён не декодируется, не логируется и не попадает в отчёт.

JSON-счётчики: `dns_queries`, `dns_responses`, `dns_errors`, `dns_truncated`. RCODE учитывается только как признак ошибки; сами ответы, IP-адреса из RDATA и доменные имена не сохраняются. Текущий live-фильтр захватывает только исходящий трафик, поэтому обычные входящие ответы DNS от внешнего resolver не попадут в live-счётчики; parser-level tests отдельно проверяют структуру response. DNS-over-TCP, mDNS, DoT и DoH в этом инкременте не классифицируются.

Пример профиля: `profiles/dns-observe.toml`. Он использует зарезервированный адрес документации и предназначен только для проверки конфигурации/плана. Перед живым запуском пользователь обязан указать точный адрес собственного тестового DNS-сервера.

## QUIC v1/v2

Классификатор проверяет long header, version, Destination/Source Connection ID (0–20 байт), тип пакета и длины varint. Для v1 и v2 учитывается разная кодировка packet type. Распознаются:

- Initial — с проверкой Token Length и Packet Length;
- 0-RTT и Handshake — с проверкой Packet Length;
- Retry — с проверкой наличия минимального 16-байтового integrity tag;
- Version Negotiation — со списком версий, кратным четырём байтам.

Классификация структурная. ZeroGate не снимает header protection, не дешифрует payload, не проверяет Retry integrity tag и не связывает пакеты в QUIC-соединение. Short headers и неизвестные версии остаются Unknown.

JSON-счётчики: `quic_candidates` (совместимый агрегат) и отдельные `quic_initial`, `quic_zero_rtt`, `quic_handshake`, `quic_retry`, `quic_version_negotiation`. Они относятся только к наблюдаемому направлению: текущий live-фильтр outbound-only и не видит серверные пакеты, приходящие клиенту.

## Границы и безопасность

- Диагностика выполняется после проверки точной области IP/порта/транспорта в ядре.
- Observe не инжектирует пакеты; Passthrough отправляет исходные байты до разбора.
- Парсеры не создают сетевые подключения и не выполняют DNS-запросы.
- Ни DNS-имена, ни DNS RDATA, ни QUIC payload не сохраняются.
- Ограничения количества секций, записей, pointer hops, длин и смещений защищают от неограниченного разбора недоверенных пакетов.
- Результаты не доказывают доступность сайта, успешное разрешение конкретного домена или эффективность обхода DPI.

## Что остаётся в v0.3.0

1. FR-007 получил первый инкремент в v0.3.0-alpha.2: outbound FLOW attribution, полный путь EXE, process creation time, endpoint-aware correlation и fail-open. Ограничения и незакрытая Windows-приёмка описаны в [Process-aware Scope](PROCESS_AWARE_SCOPE.md).
2. DNS-over-TCP и дополнительные сценарии UDP/IPv6 на реальном тестовом стенде.
3. FR-009: безопасные функциональные проверки сервисов с отчётом по функциям, без сбора учётных данных или содержимого пользовательских сессий.
4. Приёмка WinDivert на Windows 10/11 x64 остаётся отдельным блокирующим этапом.

## Дополнение v0.3.0-alpha.2 — Process-aware Scope

App allowlist ограничивает протокольную диагностику по exact executable path. WinDivert NETWORK layer не содержит PID, поэтому отдельный FLOW collector получает только flow metadata для выбранных remotePort/protocol и затем проверяет точный destination IP в user mode. Неизвестная идентичность, уже существующий flow, гонка первого пакета и shared/inherited endpoint дают unknown/direct. В live режиме остаётся только direct Observe/Passthrough; app scope не является firewall или per-app routing.

Подробности: [Process-aware Network Scope](PROCESS_AWARE_SCOPE.md).

## Автоматические проверки

CI проверяет DNS query/response, compression pointer, NXDOMAIN/TC, усечение, trailing bytes, привязку DNS к UDP/53, QUIC v1/v2 packet types, Version Negotiation и некорректные длины. Эти тесты используют синтетические данные и не заменяют живую приёмку.

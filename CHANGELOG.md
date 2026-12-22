# История изменений

## [Unreleased]

- Opt-in bidirectional Observe for exact DNS/53 and UDP/443 scope, with separate directional and inbound protocol/TCP-prefix counters. Default outbound-only and direct Passthrough are unchanged.
- Extended explicit service probe (schema 3): fixed public endpoint checks, independent HTTP/3-only results, no fallback, and conservative verification. Schema 2 remains the default.
- Offline probe report comparison, synthetic TCP/UDP IPv4/IPv6 acceptance fixture, PowerShell 5.1/7 and pre-driver elevation regression checks.
- Physical Windows 10/11 driver acceptance and controlled external endpoint tests remain unverified. No production-readiness or service-functionality claim.


## [0.3.0-alpha.15] — ETL Header Evidence & Research Reliability

- Исправлена ошибка компиляции alpha.14 в json! schema verdict.
- Native offline ETL header utility uses Windows SDK OpenTraceW / CloseTrace, reports header EventsLost, BuffersLost, BuffersWritten, mode and clock metadata; no ProcessTrace, event payloads, network requests or packet policy changes. Bounded local ETL input. Optional integration via -HeaderTool and offline ETW comparator. Zero loss counters, circular logs and report consistency do not certify completeness.
- Manifest schema ambiguity includes field input/output types, not only names. New regression tests; CI compiles and packages helper and checks invalid ETL rejection. No live ETW ownership decoder.

## [0.3.0-alpha.14] — ETW Schema Validation & Evidence Readiness

- ETW schema report v2: aggregate timestamp presence, regressions and span (no raw timestamps). Offline `research etw-compare` validates provider, event version, opcode, ordered field names and count partitions; distinguishes missing, mismatched and ambiguous schemas. Bounded 1 MiB UTF-8 JSON inputs; no payload values or owner inference.
- Separate independent unavailable reasons: not ready, failed sample, expired sample, lock contention, worker unavailable. Existing evidence decisions unchanged; no stale fallback. Offline comparison validates partition and reports reasons.
- Regression tests and combined alpha.13/14 protocol. No live ETW decoder, clock alignment or loss certification; physical alpha.13 acceptance deferred. No change to direct forwarding, filters or attribution.

## [0.3.0-alpha.13] — Evidence Coverage & ETW Research

- Пять взаимоисключающих категорий покрытия IP Helper на lookup, empty/nonempty/expired samples, время сбора и фактическое время worker. Просроченный снимок не публикуется.
- Research compare проверяет partition coverage и sample counters и вычисляет independent known fraction, mean/max collection time.
- Локальный HTTP fixture с задержкой ответа и ограниченным private IPv4 bind; PowerShell клиент проверяет тело от curl и HttpWebRequest. CI проверяет синтаксис скриптов; физическая проверка обязательна.
- ETW manifest inventory без запуска трассировки: event ID/version/opcode и типы полей. Не декодирует владельцев; loss/clock validation и причинное происхождение PID4 остаются открытыми. Политика обработки неизменна.

## [0.3.0-alpha.12] — Independent Attribution & Evidence Architecture

- Независимый opt-in IP Helper sampler через GetExtendedTcpTable: только IPv4 TCP ESTABLISHED с exact scope, bounded 4 MiB API buffer, максимум 4096 scoped rows, свежий снимок с TTL 250 ms; ошибки не заменяются старым снимком. Worker не использует WinDivert и не блокирует пакетный цикл на сборе.
- Отдельный диагностический Evidence Resolver: corroborated / mixed candidate corroborated / disagreement / independent only / flow only / no evidence / unresolved conflict / independent unavailable / flow unavailable. Смешанный PID4 кандидат никогда не превращает Ambiguous в Known. Старые счётчики и direct forwarding сохранены.
- Config opt-in, CLI plan, агрегированный independent_diagnostics, offline research compare с проверкой согласованности счётчиков и одинаковых видимых настроек; regression tests на конфликты, PID reuse, точный tuple, TTL, malformed row buffer и ограничения профиля.
- ETW lab и протокол сравнения в docs; live ETW decoding/correlation, доказательство артефакта и изменение политики атрибуции отложены до физических данных. Не добавлен режим Drop, не изменены дескрипторы.

## [0.3.0-alpha.11] — Socket Evidence & Attribution Architecture

- Новый opt-in SOCKET CONNECT metadata collector (SNIFF | RECV_ONLY), только TCP и app scope, портовый фильтр плюс точная проверка цели; по умолчанию выключен. Не открывает SOCKET policy и не отправляет данные.
- Независимая bounded SocketEvidenceTable: exact tuple + Endpoint ID, QPC ordering, проверенная identity, sticky conflict, TTL 60 с, максимум 4096 наблюдений. Сравнение при FLOW_ESTABLISHED, без изменения решений lookup.
- Отдельный socket_diagnostics, счётчики FLOW comparison (agree/conflict/missing/unverified/later/unavailable), план фильтра в CLI. Отсутствие записи не означает отсутствие владельца; CONNECT не подтверждает активный сокет. SOCKET_CLOSE не собирается в этом этапе, потому что pinned driver может не предоставлять remote tuple.
- Тесты декодера, ограничений профиля и модели доказательств. Alpha.10: 205/205 forwarded, 205 unknown, 40 PID4-only, 165 mixed verified, Win32 error 31. Alpha.11 требует контролируемой физической приёмки; это не исправление per-packet attribution.

## [0.3.0-alpha.10] — System Flow Attribution & Reliability

- Различены неподтверждённые endpoint с PID 4: только такие endpoint, смесь с единогласными проверенными владельцами, смесь с прочей неоднозначностью. Это диагностические подмножества unknown/ambiguous; PID 4 не игнорируется и не превращается в identity.
- Счётчики первого вставленного PID 4 endpoint и ошибки его snapshot; первый Win32 error code запроса пути и флаг разных кодов. Никаких путей, идентификаторов или payload в отчёте.
- Регрессии воспроизводят системное событие перед пользовательским, конфликтующие владельцы и неизвестный третий endpoint. Alpha.9 live: Observe 80/80/40 matched/excluded/unknown; Passthrough 200 forwarded, 200 unknown, 40 failed PID4, 160 ambiguous. Установление причин и физическая приёмка остаются открытыми; прямой возврат не изменён.

## [0.3.0-alpha.9] — Correlation Hardening & Scope Consistency

- Устранён устаревающий кэш allowlist при изменении публичного Vec приложений; нормализованный HashSet строится из актуального конфигурационного снимка до pump и не меняется во время обработки. Некорректный allowlist отклоняется целиком.
- Абсолютный 60-секундный TTL группы FLOW вместо sliding TTL: lookup, повторное establishment и delete не продлевают срок; позднее удаление не оживляет просроченную группу. Долгоживущие соединения без нового наблюдения становятся unknown, это намеренная консервативная деградация диагностики.
- Endpoint ID 0 помечает tuple как недостоверный до истечения TTL (bounded table); `lookup_invalid_endpoint` показывает причину unknown. Повторно проверяется состояние FLOW collector перед использованием результата lookup.
- Регрессионные тесты и описание ограничений. Alpha.8 физически не проверена по решению пользователя; alpha.9 включает её диагностику, но не обещает устранение Passthrough attribution без новых данных. Direct forwarding не изменён.

## [0.3.0-alpha.8] — Process Identity & Endpoint Provenance

- Разделены отказы QueryFullProcessImageNameW (access denied / другой код), недопустимая длина, UTF-16, нормализация и специальная строка System. Старые агрегаты сохранены; системная метка не считается EXE.
- Добавлены наблюдения PID 4 и ParentEndpointId: отсутствие, self, видимый родитель/потомок, общий родитель или ненаблюдаемый родитель в том же tuple. Дополнительные endpoint отдельно учитывают ошибки snapshot, PID 4 и связь с наблюдаемыми endpoint. Только агрегаты, без путей и идентификаторов.
- Просроченные группы не оживают при новом FLOW_ESTABLISHED между prune. Тесты на parent metadata, TTL, неизвестного владельца и декодирование пути. Parent metadata не изменяет решение lookup.
- Alpha.7: Observe 80 matched/80 excluded/40 unknown; Passthrough 200 forwarded/200 unknown, 40 дополнительных endpoint, 40 snapshot_path_failed, 160 ambiguous, 40 unknown_owner. Alpha.8 — диагностический инкремент, физическая приёмка необходима.

## [0.3.0-alpha.7] — Flow Correlation & Passthrough Reliability

- Повторы с одинаковой проверенной identity идемпотентны; несколько endpoint с полностью одинаковыми PID, creation time и executable допускают однозначную диагностическую identity. Любой неизвестный или конфликтующий endpoint блокирует attribution. Конфликт на одном endpoint сохраняет unknown до удаления/expiry; PID reuse и разные процессы не объединяются.
- Исправлена проверка TTL при lookup между периодическими prune.
- Добавлены счётчики duplicate/additional/conflicting endpoint, шесть причин snapshot failure и шесть исходов lookup. Существующие агрегаты сохранены; нет PID, IP, путей или payload в отчёте.
- Подтверждение alpha.6: scoped Observe 80/80/40 matched/excluded/unknown; scoped Passthrough 200/200 forwarded, 200 unknown, 80 established, 40 deleted и 40 snapshot failures. Источник повторов и эффективность alpha.7 ещё требуют физического теста. Live direct forwarding не менялся.

## [0.3.0-alpha.6] — Windows Compatibility & Process Attribution Fix

- ASCII и вычисление default destination в теле скрипта, UseBasicParsing; CI проверяет PowerShell 5.1 без параметра и 7 с явным параметром.
- `doctor` сообщает `is_elevated` (null если неизвестно); живой запуск проверяет TokenElevation до открытия WinDivert, без автоматического повышения прав.
- Исправлена перестановка всех 16 байт host-order FLOW IP; независимые literal fixtures и проверка Windows token.
- Агрегированные `flow_diagnostics` при app scope: события, отбрасывания, snapshot failures, ошибки таблицы и recv. Без PID, IP, путей или payload.
- alpha.4: 18/18 offline; два Observe по 100 пакетов/20 HTTP; Passthrough 100/100 forwarded; app scope 200 unknown. Повторная физическая приёмка alpha.6 не выполнена.

## [0.3.0-alpha.5] — Advanced Connectivity Diagnostics

- Опциональный `probe plan/run --https on`: HTTPS HEAD с обязательной проверкой сертификата, по одному системно разрешённому адресу каждого семейства на endpoint. Без редиректов, пользовательской конфигурации curl и передачи учётных данных.
- Системный curl используется только по явному opt-in; отсутствие инструмента отражается отдельно. Таймаут процесса и ограниченный вывод; HTTP-код без заголовков и тела.
- JSON schema_version=2: `https_ipv4`, `https_ipv6`, отдельные TLS/HTTP HEAD статусы, `all_endpoints_https_responded`; `http_api`, QUIC и функции приложения по-прежнему not_tested. TCP-only остаётся default.
- Тесты классификации ошибок, безопасных аргументов и offline plan; реальные сервисы не вызываются в CI.

## [0.3.0-alpha.4] — Service Connectivity Diagnostics

- Добавлены opt-in `probe plan` / `probe run` и шесть фиксированных endpoint для YouTube, Discord и Telegram.
- Системный resolver и TCP/443 проверяются раздельно, с отдельными результатами IPv4/IPv6, ограниченными попытками и таймаутами.
- JSON-отчёт содержит версию, профиль system-route-v1, время, длительность, статусы; не содержит разрешённых IP, токенов или payload.
- TLS, HTTP/API, QUIC и функции сервиса явно `not_tested`; успешное TCP-соединение не означает доступность приложения. Нет автоматического изменения стратегий или загрузки драйвера.
- Добавлены offline CLI-тесты, синтетические проверки и loopback TCP smoke test. Реальные внешние endpoint в CI не проверяются.

## [0.3.0-alpha.3] — DNS Transport Diagnostics

- Добавлена структурная диагностика DNS-over-TCP с двухбайтовым length prefix; неполные кадры не классифицируются, повреждённые и превышающие бюджет прекращают разбор.
- SYN-anchored TCP-префикс обрабатывает несколько сообщений, разделённые сегменты, повторы и перестановку; максимум 32 кадра и 16 424 байта на поток. TCP/53 не классифицируется по произвольному отдельному сегменту.
- Счётчики DNS/TCP в `reassembly` отделены от DNS/UDP. Имена и содержимое не возвращаются; направление live-фильтра не меняется.
- Добавлены regression tests и профиль `dns-tcp-observe.toml`. Live WinDivert acceptance и двунаправленная диагностика остаются открытыми.

## [0.3.0-alpha.2] — Process-aware Network Scope

- Добавлен Windows WinDivert FLOW collector, запускаемый только при непустом списке приложений. FLOW filter ограничен исходящими remotePort/protocol из профиля; точные IP/порт/transport повторно проверяются в user mode.
- Добавлена идентичность процесса: PID, FILETIME создания и нормализованный абсолютный путь EXE. Сопоставление использует timestamp FLOW event и QPC→FILETIME проверку против PID reuse.
- Добавлена ограниченная таблица 5-tuple → endpoint → process identity с endpoint-guarded delete, TTL, лимитами и fail-open при unknown/ambiguous/overflow.
- Добавлен TOML allowlist до 32 приложений, offline config plan, пример `profiles/app-observe.toml` и раздельные метрики matched/excluded/unknown.
- Добавлены unit/integration tests на path validation, PID/endpoint reuse, late delete, ambiguous tuple, capacity, TTL, IPv4/IPv6, CLI plan и неизменность Passthrough.
- App scope пока ограничивает диагностику и будущий контекст стратегии; он не блокирует и не перенаправляет приложения. Existing flows, первый пакет до FLOW event и shared/inherited sockets могут оставаться unknown.
- Реальная приёмка WinDivert на Windows 10/11 не выполнена. CI и cross-build не заменяют испытания с многопроцессными приложениями.

## [0.3.0-alpha.1] — Extended Transport

- Добавлена структурная диагностика DNS поверх UDP/53: запросы, ответы, RCODE, TC, ограниченные секции и безопасная обработка обратных compression pointers.
- Добавлена классификация QUIC v1/v2 long-header: Initial, 0-RTT, Handshake, Retry и Version Negotiation; проверяются CID, varint и длины пакетов.
- В агрегированные JSON-метрики добавлены DNS-счётчики и раздельные счётчики типов QUIC; имена, RDATA и payload не сохраняются. Метрики отражают только исходящее направление текущего live-фильтра.
- Добавлен пример UDP DNS-профиля и CLI-проверка сухого плана без загрузки драйвера.
- Исправлено ложное обнаружение уже запущенного экземпляра при устаревшем GetLastError перед CreateMutexW.
- DNS/QUIC остаются read-only диагностикой. DNS-over-TCP, per-app routing, дешифрование QUIC и живые экспериментальные операции не реализованы; реальная приёмка WinDivert остаётся открытой.

## [0.2.0-alpha.2] — Strategy Lab & Reliability

- Экспериментальная операция ZGS `tcp_chunk`: ограниченная обработка синтетического TCP-пакета, не более 16 сегментов, отдельные статусы безопасного возврата исходных байтов.
- Диагностика ClientHello в нескольких TLS-записях (до 8), включая разделённый заголовок handshake; TCP-префикс ограничен 16 424 байтами.
- Исправлена обработка ровно 128 HTTP-заголовков и TLS-расширений.
- `lab compare --suite`: базовая стратегия и до 8 кандидатов; сравнение всех шести сценариев, ожидаемого и фактического результата, количества пакетов, полезной нагрузки и IP-байтов.
- Локальный TOML-комплект сравнения с ограничениями размера и путей. JSON детерминирован; данные реального трафика не используются.
- Контролируемый план приёмки WinDivert и обновлённые проверки Windows-архива.

Живой режим не изменяет пакеты. Лабораторные инварианты не измеряют результат обхода блокировок.

## [0.2.0-alpha.1] — Anti-DPI Core

- Новые модули: `zerogate-engine`, `zerogate-stream`, `zerogate-lab`.
- Поля TCP sequence/flags и расположение заголовка; диагностическая реконструкция начального префикса от SYN, включая перестановку, повторы и переход через 32-битную границу.
- Ограничение префиксов до 128 потоков по 16 389 байт полезной нагрузки с картой заполнения; освобождение после классификации, FIN/RST или TTL.
- Экспериментальная операция ZGS `tcp_split` с корректировкой длины, TCP sequence, PSH и контрольных сумм IPv4/IPv6; только на поддерживаемых синтетических пакетах автономной лаборатории.
- Команда `lab run` с четырьмя сценариями, агрегированным JSON-отчётом и проверкой восстановления данных. Неподдерживаемые пакеты не изменяются.
- В `config plan` отображается операция и допуск к живому режиму. Экспериментальная стратегия отклоняется до загрузки WinDivert.
- Автоматический подбор ещё не реализован; стабильный выпуск отложен до реальных испытаний.

## [0.1.0-alpha.2] — Network Foundation

- Строгий ZGS v1: локальные декларативные стратегии, SemVer, совместимость с ядром и транспортами, единственная операция direct.
- До 16 точных целей (IP, порт, транспорт) в одном профиле; обратная совместимость с одиночной целью.
- Сухой запуск `config plan` и проверка `strategy validate`, без загрузки драйвера.
- Счётчики признаков HTTP/1.x, TLS ClientHello (SNI/ECH) и кандидатов QUIC v1/v2 без хранения имён и содержимого.
- Повторная проверка области при сборе метрик; passthrough по-прежнему возвращает исходные байты.
- Ограничение дренирования, причина остановки и дополнительные unit/integration-тесты.
- Portable ZIP содержит все профили и документацию.

Anti-DPI, автоматический подбор стратегий и испытания живого драйвера ещё не реализованы/не подтверждены.

## [0.1.0-alpha.1] — Network Foundation (разработка)

- Первый Cargo Workspace с пятью модулями.
- Парсеры IP и транспортных заголовков, ограниченный учёт сетевых потоков.
- CLI, строгая TOML-конфигурация и агрегированная диагностика.
- Адаптер WinDivert 2.2.2 x64 с проверкой SHA-256, ограниченным фильтром и контролируемой остановкой.
- Режимы наблюдения и прозрачной передачи; без Anti-DPI-операций.
- Тесты без драйвера и CI для Linux/Windows, подготовка portable-архива.

Живые испытания драйвера на Windows и проверка доступности ограниченных сервисов остаются обязательными перед соответствующим релизом.

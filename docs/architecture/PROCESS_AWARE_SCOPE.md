# Process-aware Network Scope — v0.3.0-alpha.2

## Назначение

FR-007 добавляет привязку выбранных сетевых потоков к конкретным Windows-приложениям. App scope — дополнительное условие поверх существующей точной тройки IP/порт/транспорт. Пустой список `applications` полностью сохраняет прежнее поведение.

## Почему используется FLOW layer

На NETWORK layer WinDivert отдаёт пакет и сетевые метаданные, но не PID. Поэтому ZeroGate открывает отдельный read-only `WINDIVERT_LAYER_FLOW` collector только при непустом allowlist приложений. FLOW layer сообщает события создания/удаления соединений и process ID; сами пакеты и payload на этом слое не перехватываются.

FLOW filter ограничен парами remotePort/protocol, присутствующими в профиле. FLOW_ESTABLISHED принимается только для outbound; FLOW_DELETED может быть directionless и принимается лишь после проверки точного tuple и endpoint ID. Для очереди FLOW events выставлены лимиты 4096 событий, 1000 мс и 4 MiB; это снижает вероятность потерь при burst, но не гарантирует безошибочную доставку. После получения события ZeroGate повторно проверяет точный destination IP, порт и транспорт в user mode. Сбор метаданных не запускается для всех пакетов: сетевой NETWORK filter остаётся ограниченным точными IP/порт/transport-целями профиля.

WinDivert не отдаёт PID для уже существующих flow events до открытия FLOW handle. Поэтому collector запускается до NETWORK handle. Первое событие всё равно может обогнать запись в таблицу; первый пакет без готовой записи считается unknown.

## Идентичность процесса

Для FLOW event ZeroGate получает:

- PID из `Flow.ProcessId`;
- endpoint ID;
- outbound 5-tuple (local/remote address, local/remote port, protocol);
- timestamp события на часах QueryPerformanceCounter.

Процесс открывается с `PROCESS_QUERY_LIMITED_INFORMATION`. Снимок включает FILETIME создания процесса и полный путь из `QueryFullProcessImageNameW`. Путь нормализуется к абсолютному Windows-пути, сравнение не учитывает регистр. Basename, relative path, wildcard и путь не к `.exe` отклоняются.

QPC timestamp события сопоставляется с FILETIME. Если процесс, который сейчас владеет PID, был создан позже FLOW event, запись отклоняется как вероятный PID reuse. Недоступный процесс, неизвестный путь, нулевой PID или ошибка проверки дают unknown, а не совпадение.

В runtime-метриках не сохраняются PID, путь, имя приложения или история соединений.

## Корреляция и гонки

Таблица ключуется полным outbound 5-tuple. Каждая запись содержит endpoint IDs и снимки ProcessIdentity.

- FLOW_ESTABLISHED добавляет endpoint; новая запись не вытесняет активные при заполнении таблицы.
- FLOW_DELETED удаляет только соответствующий endpoint ID. Запоздалое удаление старого endpoint не может удалить новую запись с тем же tuple.
- Если один tuple относится к нескольким endpoint, с alpha.7 lookup возвращает identity лишь при полном согласии всех проверенных PID, creation time и пути; неизвестный либо конфликтующий endpoint оставляет unknown.
- Если процесс нельзя идентифицировать, endpoint сохраняется как unknown, чтобы не приписать tuple соседнему процессу.
- Таблица ограничена 4096 tuple, 8 endpoint на tuple и абсолютным TTL 60 секунд на группу (с alpha.9). Пакеты, повторные establishment и delete не продлевают срок. Переполнение, invalid endpoint и истечение TTL приводят к unknown.
- После ошибки FLOW collector таблица очищается, а все последующие lookup возвращают unknown.

Эти правила намеренно предпочитают ложный пропуск выбранного приложения ложному включению чужого процесса. WinDivert не предоставляет подтверждения отсутствия потерь FLOW events; короткий TTL уменьшает окно stale mapping, но не превращает user-mode correlation в математическую гарантию при потере события.

## Конфигурация

Пример: `profiles/app-observe.toml`.

```toml
[[applications]]
executable = 'C:\Program Files\Vendor\browser.exe'

[[applications]]
executable = 'C:\Program Files\Vendor\browser-helper.exe'
```

Разрешается до 32 уникальных абсолютных путей к EXE. Пути сравниваются без учёта регистра. Выбор basename, wildcard и относительных путей запрещён. Конфигурация остаётся привязанной к точному сетевому профилю: приложение AND (одна из заданных троек IP/порт/transport).

`config plan` показывает обычный NETWORK filter, ограниченный FLOW metadata filter, число выбранных EXE и политику unknown=direct. Команда не загружает драйвер.

## Поведение live режима

Текущая версия ZeroGate всё ещё разрешает только `direct` в Observe/Passthrough. App scope в этом инкременте:

- ограничивает протокольную диагностику и будущий контекст стратегии;
- считает matched, excluded и unknown пакеты раздельно;
- не блокирует, не перенаправляет и не модифицирует трафик;
- в Passthrough возвращает исходные байты до проверки приложения, в том числе пакеты невыбранных и unknown процессов.

Это не полноценная per-app firewall/routing реализация и не доказательство того, что невыбранное приложение никогда не будет кратковременно перехвачено: NETWORK layer не содержит PID. Пакеты по точным IP/порт/transport целям могут кратковременно проходить через ZeroGate и возвращаться без изменений.

## Ограничения

- Только исходящие TCP/UDP IPv4/IPv6 flow, совпадающие с сетевыми целями профиля.
- Уже существующие соединения, созданные до старта FLOW collector, unknown до появления новой записи.
- Гонка между FLOW event и первым NETWORK packet может сделать первый пакет unknown.
- WinDivert сообщает процесс, создавший flow. Унаследованный или совместно используемый сокет не позволяет достоверно различать каждого потребителя; неоднозначность не разрешается предположением.
- Не реализованы SOCKET-layer policy, inbound per-app attribution, process tree inheritance, цифровая подпись/хеширование бинарника и гарантированная идентификация при гонке PID reuse до OpenProcess.
- Реальные испытания на Windows 10/11 с многопроцессным браузером и helper-процессами обязательны. CI cross-build не заменяет такую приёмку.

## Автоматические проверки

Unit tests покрывают нормализацию пути, запрет basename/wildcard/traversal, точное сравнение путей, endpoint reuse, PID reuse, позднее FLOW_DELETED, конфликтующие endpoint, unknown owner, переполнение, TTL и IPv4/IPv6 TCP/UDP ключи. Windows CI дополнительно открывает текущий процесс с PROCESS_QUERY_LIMITED_INFORMATION, сверяет полный путь и FILETIME создания и проверяет отказ для искусственного FLOW timestamp до старта процесса. Core tests проверяют app matched/excluded/unknown и неизменность Passthrough. CLI test проверяет offline plan без загрузки драйвера.

## Исправление alpha.6

WinDivert 2.2.2 использует host-order 128-bit FLOW addresses; `WinDivertHelperHtonIPv6Address` меняет порядок всех 16 байт. Старый decoder переставлял байты только внутри 32-bit words. Независимые byte fixtures; live attribution требует повторной приёмки. `flow_diagnostics` — nullable агрегат run-отчёта: received, rejected_address, outside_scope, established, deleted, snapshot_failed, table_rejected, delete_miss, receive_error. Снимается после завершения FLOW worker; очередь может содержать события после последнего сетевого пакета. Это счётчики событий, не пакетов, без идентификаторов. Unknown/direct политика неизменна.

## Корреляция alpha.7

WinDivert 2.2.2 `windivert_flow_established_classify` ставит FLOW_ESTABLISHED в очередь до `FwpsFlowAssociateContext0`. Число событий не гарантирует число уникальных endpoint или соответствие удалений. Alpha.6 scoped Passthrough зарегистрировал вдвое больше established, чем Observe; связь с reinjection и причина snapshot failures пока гипотезы. Alpha.7 различает повтор идентичного endpoint, конфликт его снимков и дополнительный endpoint. Согласие всех полных проверенных identity разрешено; None никогда не игнорируется. Новый конфликт одного endpoint не перезаписывает identity, а сохраняет unknown до удаления или TTL. Счётчики `snapshot_*` показывают причины отказов, `lookup_*` — результаты корреляции; их суммы соответственно равны snapshot_failed и числу попыток lookup. Ни один счётчик не является числом уникальных процессов. Не публикуются исходные PID/endpoint/IP. Передача direct предшествует lookup, без новых операций над трафиком. Неизвестный владелец по-прежнему unknown; корректность на физическом Passthrough требует проверки.

## Process Identity & Endpoint Provenance (alpha.8)

Alpha.7 narrowed the failure to snapshot_path_failed (40/40) and additional_endpoint (40), with 160 ambiguous lookups and 40 unknown-owner lookups. Alpha.8 retains the aggregate snapshot_path_failed; its mutually exclusive children are snapshot_path_query_failed, snapshot_path_length_invalid, snapshot_path_utf16_invalid, snapshot_path_validation_failed and snapshot_path_system_label. Query failures split into access denied (Win32 code 5) and other error. The bare string System is a diagnostic category, not an executable identity. PID 4 counters indicate the numeric metadata value, not verified provenance. No PID, endpoint ID, path or payload is emitted. Parent relation counts are mutually exclusive per established event, based only on previously observed unexpired endpoints of the same tuple: self, observed parent, observed child, shared parent, no parent, unobserved parent. They do not prove causality, ownership or that a specific driver generated a flow. additional_parent_linked counts additional endpoint events with one of the three observed relationships. additional_pid4 and additional_snapshot_failed are overlapping subsets of additional_endpoint. Parent metadata does not grant identity, bypass consensus or change forwarding. TTL checked on new establishment as well as lookup; no wider scope or new live operations. Physical Windows retest is necessary.

## Correlation Hardening & Scope Consistency (alpha.9)

Static review found that the previous normalized application cache could be stale after an equal-length edit to the public list; runtime now builds an immutable HashSet from the current config before pump. Standalone matches_application recompiles and rejects invalid/duplicate allowlists. FLOW groups now expire 60 seconds after creation, not after the last lookup, duplicate establishment or delete. An expired group is discarded before lookup/establish/delete; this bounds stale attribution even if packets continue after a lost event. Established connections lasting longer than the TTL can become unknown, including valid long-lived flows; no inference or automatic refresh from packets is made. Endpoint ID zero is untrackable and taints its bounded tuple until expiration even if other owners are present or deleted; lookup_invalid_endpoint counts that outcome. Parent metadata remains observational. Collector running state is checked under the table lock and again before recording a lookup result. These guards do not guarantee event delivery or solve all races; no new network operations or scope changes. Alpha.8 physical test deferred, so the cause of its additional endpoint observations remains unverified.

## System Flow Attribution & Reliability (alpha.10)

Source: [WinDivert 2.2 documentation](https://reqrypt.org/windivert-doc.html), FLOW and NETWORK layers; [v2.2.2 driver source](https://github.com/basil00/WinDivert/blob/v2.2.2/sys/windivert.c), windivert_flow_established_classify. NETWORK has no process ID, FLOW reports process metadata and endpoint IDs; the shared tuple does not prove which endpoint owns an individual packet. Driver source queues the establishment event before associating flow context for deletion. Alpha.9 physical logs show 40 PID4 establishment events, 40 failed PID4 snapshots, 40 path query failures, 40 additional endpoint events with successful snapshots, and no observed parent links. This is consistent with an unresolved PID4 observation arriving first; direct provenance from reinjection is unproven. Alpha.10 tracks only a boolean unresolved PID4 on each bounded endpoint. Lookup returns the same conservative result as before; diagnostic subsets lookup_pid4_only, lookup_pid4_mixed_verified and lookup_pid4_mixed_other explain unresolved/ambiguous decisions. A conflicting observation clears the diagnostic label; it never grants identity. Unknown remains unknown. inserted_pid4 and inserted_pid4_failed distinguish initial insertion, not unique process counts. snapshot_path_query_first_error and snapshot_path_query_multiple_errors preserve one numeric Win32 error and heterogeneity without storing arbitrary identifiers. No live traffic behavior changed.

## Socket Evidence & Attribution Architecture (alpha.11)

Opt-in `socket_evidence = true` requires at least one TCP target and an application allowlist. A separate SOCKET layer worker opens with SNIFF | RECV_ONLY before FLOW and NETWORK. Only outbound non-loopback TCP CONNECT metadata matching selected remote ports enters the worker; exact destination IP/port/transport is checked before a process snapshot. Source: [WinDivert 2.2.2 header](https://github.com/basil00/WinDivert/blob/v2.2.2/include/windivert.h) and [driver](https://github.com/basil00/WinDivert/blob/v2.2.2/sys/windivert.c), auth_connect and resource_release callbacks. Resource release zeroes remote address/port, so this increment intentionally does not collect broad CLOSE events or claim socket lifetime. A bounded table retains exact tuple+endpoint CONNECT evidence for at most 60 seconds, 4096 entries, no refresh on duplicates, conflict on changed stamp/identity. At TCP FLOW_ESTABLISHED, compare exact key, event ordering and full verified process identity (PID, creation time, normalized path). A missing record may mean worker scheduling, an incomplete tuple, different endpoint, expired evidence or event loss. Agree is corroboration of two metadata observations, not proof of individual packet ownership. FLOW comparison counters are mutually exclusive per compared event; socket_diagnostics contains only aggregates, null when disabled. No raw PID/path/tuple is emitted by diagnostics. No payload collection added. No source can grant identity or bypass the existing FLOW ambiguity policy. Startup error for explicitly requested SOCKET evidence aborts before NETWORK opens; worker failure makes evidence unavailable. Direct forwarding is unchanged. Alpha.10 physical result: 40 PID4-only and 165 mixed verified unknown, path-query error 31. Physical alpha.11 retest needed; no claim of resolved passthrough attribution.

## Independent Attribution & Evidence Architecture (alpha.12)

See [independent evidence architecture](INDEPENDENT_EVIDENCE.md). The IP Helper worker samples only scoped IPv4 TCP established connections with independently checked process snapshots. The resolver returns diagnostic verdicts only. Legacy FLOW attribution and packet forwarding do not change. SOCKET/FLOW are correlated sources, not independent proof. A mixed PID4 candidate may be corroborated by IP Helper but remains ambiguous. ETW lab is an explicit external schema research stage, not a live owner source.

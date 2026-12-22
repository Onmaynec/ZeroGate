# Контролируемая приёмка WinDivert

Статус: **не выполнена**. CI компилирует Windows-код и проверяет официальные файлы драйвера, но не подтверждает доступ к ядру Windows или работу сетевого перехвата. Испытания выполняются на собственном стенде с разрешением владельца сети. Экспериментальные операции запрещены в живом режиме.

## Подготовка

1. Чистая Windows 10 или 11 x64 (отдельная VM или тестовый компьютер). Сохранить возможность восстановления сети и остановки процесса.
2. Собственный тестовый сервер с отдельным доступным числовым IPv4/IPv6 и TCP/UDP echo или другим известным тестовым сервисом. Не использовать loopback: он исключён фильтром. Не тестировать на сторонних сервисах.
3. Распаковать ZIP, сверить SHA-256, подготовить драйвер штатным скриптом, выполнить `doctor --json`. Не отключать защиту и не удалять чужие драйверы.
4. Создать локальную копию профиля с точным IP, портом, транспортом; выполнить `config validate` и `config plan`. Для начала использовать Observe, максимум 30 секунд. Перед Passthrough сохранить baseline и проверить работу Observe.

## Последовательность

- Без ZeroGate передать известные тестовые данные от клиента к серверу и обратно, фиксируя длину, контрольную сумму, успешность, задержку и количество ошибок. Повторить не менее трёх раз.
- Запустить Observe, повторить тот же сценарий, дождаться штатной остановки. Сравнить результаты на сервере и счётчики ZeroGate. Убедиться, что трафик вне области не перехвачен.
- Только после успешного Observe повторить с Passthrough (операция direct). Ожидание: исходные полезные данные и работоспособность новых соединений после завершения.
- Отдельно проверить Ctrl+C при простое и нагрузке, ограничение времени, конфликт/отказ драйвера, сеть после смены интерфейса и сна. При первых нежелательных последствиях остановить испытание; не считать частичный результат успешным.
- Повторить матрицу IPv4/IPv6, TCP/UDP и Windows 10/11. Отсутствующие конфигурации пометить как не проверенные.

## Дополнительная приёмка Process-aware Scope (v0.3.0-alpha.2)

Эта часть обязательна перед тем, как считать FR-007 принятым. Она не заменяется CI cross-build или синтетическими тестами.

1. На тестовой Windows 10/11 x64 создать отдельные локальные тестовые приложения: основной процесс, helper-процесс и второе приложение. Использовать только контролируемый тестовый сервер и адреса из собственного стенда.
2. Для каждого приложения указать точный абсолютный путь к EXE в `[[applications]]`. Проверить `config validate` и `config plan`; убедиться, что FLOW filter ограничен remotePort/protocol из сетевых целей и что драйвер не загружается при plan.
3. Запустить профиль Observe. Создать новые TCP и UDP соединения из каждого приложения. Проверить, что только выбранные приложения увеличивают `app_scope_matched`; невыбранные учитываются как excluded, а события без достоверной записи — как unknown.
4. Повторить для IPv4 и IPv6. Проверить несколько сетевых интерфейсов и несколько helper-процессов одного приложения.
5. Создать быстрые повторные соединения с повторным использованием локального порта. Проверить PID reuse и поздний FLOW_DELETED; старая запись не должна снять новую.
6. Проверить одновременные endpoint с одинаковым 5-tuple, если стенд позволяет. При конфликте ожидается unknown, не выбор одного из приложений.
7. Создать burst из большого числа коротких соединений, чтобы проверить очередь FLOW events (4096/1000 ms/4 MiB). Сверить результат с системным списком соединений; при сомнительной корреляции ожидается unknown, не чужой процесс.
8. Запустить процесс до ZeroGate и оставить соединение активным. Ожидается unknown для flow, созданного до открытия FLOW handle. Первый пакет, обогнавший FLOW_ESTABLISHED, также может быть unknown.
9. Повторить в Passthrough. Сравнить байты и контрольные суммы на сервере с baseline. Не выбранные и unknown приложения должны продолжать работать без изменения содержимого.
10. Завершить ZeroGate во время активных соединений. Убедиться, что FLOW collector остановлен и новые соединения после завершения работают.

Отчёт должен фиксировать Windows build, ZeroGate commit, профиль (без публикации локальных пользовательских путей), transport/family, количество matched/excluded/unknown, результат baseline и Passthrough. Не публиковать PID, реальные executable paths, IP пользователя или payload.

## Шаблон отчёта

| Поле | Результат |
|---|---|
| Версия/коммит ZeroGate | Не заполнено |
| ОС/разрядность/сборка Windows | Не заполнено |
| Хеш ZIP, версия и результат doctor | Не заполнено |
| Контролируемый стенд, транспорт, режим | Не заполнено |
| Baseline: повторения, данные, результат | Не заполнено |
| Observe: отчёт и данные сервера | Не заполнено |
| Passthrough: отчёт и данные сервера | Не заполнено |
| Остановка и восстановление соединений | Не заполнено |
| Ошибки, пропуски, ограничения | Не заполнено |
| Итог: pass / fail / skipped | Не проверено |

Для публикации отчёта исключить реальные IP/имена клиентов, полезную нагрузку, токены и персональные данные. Живую активацию новых операций не допускать на основании одного успешного запуска direct или лабораторного сравнения.

## Повторная приёмка alpha.6

На alpha.4 Windows x64 подтверждены запуск/таймер/Ctrl+C, два Observe TCP/HTTP IPv4 прогона (100 пакетов, 20 HTTP каждый), Passthrough (100 forwarded), но app scope дал 200 unknown из 200. На alpha.6 повторить подготовку без -Destination в Windows PowerShell 5.1, doctor без и с повышением прав и тот же стенд с двумя приложениями. Для принятия app scope нужны ненулевые matched и excluded, успешные HTTP-ответы; unknown допустим для гонок, но не 100% неизвестных. Сохранить flow_diagnostics; не публиковать IP, PID, локальные пути и payload. IPv6, UDP и нагрузка не подтверждены.

## Повторная приёмка alpha.7

Alpha.6 scoped Observe: 200 parsed, 80 matched, 80 excluded, 40 unknown, 40 established/deleted, 0 snapshot failures. Scoped Passthrough: 200 parsed/forwarded, 200 unknown, 80 established, 40 deleted, 40 snapshot failures. На одном и том же контролируемом TCP/HTTP стенде повторить оба режима с двумя приложениями, подтвердить HTTP-ответы и контрольную сумму до/во время/после. Сравнить `snapshot_*`, `duplicate_endpoint`, `additional_endpoint`, `conflicting_endpoint`, `lookup_*`; если matched/excluded остаются нулевыми, attribution не принята. Нельзя считать неизвестный PID подтверждённым владельцем. IPv6/UDP и нагрузка по-прежнему не проверены.

## Повторная приёмка alpha.8

Повторить alpha.7 локальный Observe/Passthrough сценарий с двумя процессами. Сравнить snapshot_path_failed с суммой пяти подкатегорий, parent relation counts с established, additional subsets с additional_endpoint. Успешный возврат всех пакетов и HTTP-ответы проверяются независимо от attribution. Ненулевые matched/excluded и проверенная принадлежность обязательны для принятия scoped Passthrough; наличие PID 4, System label или parent link само по себе недостаточно. Не публиковать локальные идентификаторы. Проверки за пределами локального IPv4/TCP стенда остаются открытыми.

## Alpha.9 combined retest

Manual alpha.8 retest deferred; alpha.9 contains its diagnostics. Repeat the existing alpha.7 local Observe/Passthrough two-process scenario on alpha.9, preserving both full JSON reports and verifying all HTTP responses. Check snapshot_path subcategories, PID4 and parent-relation aggregates, lookup_invalid_endpoint and old counters. Long-running flows without new observation can become unknown after the 60 s absolute group TTL by design. Do not claim successful scoped Passthrough attribution unless matched/excluded are demonstrated and all returned traffic is intact.

## Alpha.10 combined retest

Repeat the controlled local IPv4/TCP two-process Observe and Passthrough tests; compare inserted_pid4, inserted_pid4_failed, lookup_pid4_only, lookup_pid4_mixed_verified, lookup_pid4_mixed_other and snapshot_path_query_first_error with prior counters. These are explanatory subsets, not new attribution successes. Verify 40 expected HTTP responses, forwarding counts, status and network after stop. A matching mixed-PID4 pattern is diagnostic reproduction, not scoped Passthrough acceptance. Do not bypass uncertainty based on numeric PID or same tuple.

## Alpha.11 opt-in SOCKET evidence retest

On the existing controlled local IPv4/TCP two-process profiles, add `socket_evidence = true` before `[[applications]]`. Validate and inspect `config plan` before loading the driver. Repeat Observe and direct Passthrough with identical HTTP requests, then compare `socket_diagnostics` and FLOW `socket_*` counters. Verify all response bodies, packet return count, status and network after stop. SOCKET CONNECT may lack a full tuple or arrive at the worker after FLOW; missing evidence does not establish a conflict. Check enabled/disabled behavior and startup failure explicitly. Keep FR-007 open: no new packet ownership decision is authorized by this feature.

## Alpha.12 independent evidence

Use controlled local IPv4/TCP profiles with `socket_evidence = true` and `independent_evidence = true` before application blocks. Compare baseline Observe and direct Passthrough with identical request counts, response body checks and timed stops. Independent sample diagnostics and evidence verdicts are separate from legacy matched/excluded/unknown. Short connections may be missed; no proof of per-packet ownership or artifact causality. Run optional ETW lab only in isolated authorized environment per [research protocol](architecture/INDEPENDENT_EVIDENCE.md). No live Drop experiment in this release.

Save stdout-only reports and use `research compare --observe-report observe.json --passthrough-report passthrough.json --json` for offline comparison. Verify actual response bodies separately.

## Alpha.13 long-lived evidence coverage

Use the controlled hold fixture and client in docs/architecture/INDEPENDENT_EVIDENCE.md, then repeat original short HTTP workload separately. Save client success report and both engine JSON reports. Compare independent_known_fraction and collection timing; coverage is per packet lookup, not unique connections. Run ETW manifest inventory separately; it starts no trace. Do not share raw ETL. No attribution acceptance until independently validated packet ownership.

## Combined alpha.13/14 acceptance

Alpha.13 physical tests deferred. Use the same long-lived local fixture and two clients, optionally WSL2 NAT on the test PC (first verify nonzero Observe packets). Run alpha.14 Observe and Passthrough, save engine/client reports, check coverage partition and unavailable reason partition. Verify fixture body and timed stop. ETW manifest-only is safe without a trace; optional local ETL schema v2 is required for etw-compare. No raw ETL upload; no loss/clock/ownership claims from schema comparison alone. Keep FR-007 open.

## Alpha.15 cumulative acceptance

Alpha.13–14 physical tests deferred. Retest long-lived fixture and readiness metrics on alpha.15, run manifest inventory, optional isolated ETL inventory with trusted locally built `-HeaderTool target\\research\\zerogate-etw-header.exe`, compare schema reports. Confirm header report does not imply loss-free capture. CI builds helper and checks malformed file rejection; positive ETL header read and clock/loss assessment require physical test. Keep FR-007 open.

### FR-008 / FR-009 / PowerShell follow-up

- On Windows 10 and Windows 11, record the exact build/commit, OS build,
  verified driver hashes and mode. Use documentation placeholders only in examples;
  replace them with controlled fixture addresses for the actual test.
- For FR-008, run direct traffic against your own DNS fixture first, then the
  opt-in Observe profile. Exercise UDP queries and responses, TCP framed messages
  split across segments, and IPv4/IPv6. Check outbound and inbound counts separately;
  unknown direction or missing anchors must not be counted as complete sessions.
  Check that incoming observations are never mixed into the outbound metrics.
  Observe must report zero forwarded. Run the existing outbound-only Passthrough
  profile separately and compare application-level success/data to the direct baseline.
- For #12, launch `powershell.exe -NoProfile -File <portable>/scripts/prepare-driver.ps1`
  from a different working directory without Destination, then use PowerShell 7
  with an explicit destination. Verify official file hashes and the offline
  `doctor --json` report. Run the CLI once without administrator rights: it must
  reject before accessing the driver files or opening a handle. Do not disable
  OS protection. Hosted runner checks are not a user's Windows rerun.
- Record failures and unexecuted scenarios as such. Do not include local paths,
  addresses, PIDs, packet contents, or account data. Do not close #1, #3, #5 or
  #12 solely from CI results.

### Reproducible private-network fixture (FR-007/FR-008)

Use an independently controlled server and the Windows desktop under test.
The portable package includes `scripts/acceptance-fixture.py` (Python 3,
standard library only). It handles only exact deterministic synthetic
messages, uses finite counts and timeouts, and rejects arbitrary or public
addresses. Do not expose it outside your authorized isolated network.
The placeholder private address below must be replaced with the **server's**
actual private address. For IPv6 use a private ULA address and repeat every case.

Start a fresh server before each phase, then run the client from a separate
machine (no loopback in WinDivert acceptance):

```powershell
# Server (in a separate terminal on the authorized test host):
python scripts/acceptance-fixture.py server --address 192.168.50.10 --port 53530 --transport tcp --mode echo --count 10 --seconds 30
# Windows under test:
python scripts/acceptance-fixture.py client --address 192.168.50.10 --port 53530 --transport tcp --mode echo --count 10
```

Repeat with `--transport udp`. For DNS, use `--mode dns --port 53`
on a dedicated host whose port 53 is free. In TCP mode the client uses two
DNS messages per connection and splits each length prefix across writes;
TCP is free to combine writes, so this does not guarantee packet segmentation.
DNS replies are synthetically generated, with a fixed question and no RDATA.
The fixture is not a resolver and never sends to a public endpoint.

For every transport/family, save both reports for direct, Observe, and direct
Passthrough separately. Each report must show pass=true, all expected messages
verified, zero errors/duplicates, and identical synthetic_sha256 across the
three phases and both roles. Choose the exact target address/port/transport
in the ZeroGate profile, verify the plan, and start Observe for at most
30 seconds before running the client. Run the bidirectional option only in
Observe for DNS; do not enable it for Passthrough. Check direction-specific
DNS query/response counters against the known messages. For echo on port
53530 use the existing outbound-only profile. Compare an out-of-scope
fixture on a separate port. Repeat at least three times per required matrix
cell. For process scope use independent clients with verified distinct EXE
paths, and retain the previous long-lived two-process and browser tests.
A shared Python executable cannot demonstrate matched/excluded attribution
for different scripts.

The fixture reports no IP, PID, path or payload. Aggregate results are not
packet-loss proof: TCP retransmission or packets after the finite server
exits may be invisible. Compare driver counters and baseline, and verify
out-of-scope traffic, lifecycle, bursts, shared sockets, sleep/resume and
interface changes independently. These loopback tests in CI validate the
fixture only, never Windows driver acceptance or QUIC transport.

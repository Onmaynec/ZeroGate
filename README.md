# ZeroGate

> Адаптивный сетевой движок восстановления доступа к интернет-ресурсам.

![Rust](https://img.shields.io/badge/Rust-сетевое%20ядро-orange)
![Windows](https://img.shields.io/badge/Windows-10%2F11%20x64-blue)
![License](https://img.shields.io/badge/License-MIT-green)
![Status](https://img.shields.io/badge/Статус-alpha-orange)
![Version](https://img.shields.io/badge/Версия-0.3.0--alpha.15-blue)

ZeroGate — открытый проект на Rust для локальной избирательной обработки сетевого трафика. Основной сценарий — прямое подключение без обязательной VPN-подписки. Альтернативные маршруты через доверенные прокси являются дополнительной функцией.

## Основные направления

- Собственное сетевое ядро и интеграция с WinDivert.
- Диагностика UDP/DNS и структурная классификация QUIC v1/v2.
- Автоматический и ручной выбор сетевых стратегий.
- Собственный декларативный формат ZGS и независимые обновления стратегий.
- Process-aware scope: точная привязка outbound flow к выбранному Windows EXE.
- Правила для выбранных приложений и ресурсов.
- CLI и опциональная служба Windows.
- Встроенная исследовательская лаборатория.
- Локальное хранение исследовательских данных и добровольный экспорт.

## Документация

- [Техническое задание](docs/TECHNICAL_SPEC.md) — архитектура, требования, критерии приёмки и план развития.
- [Фундамент сетевого ядра](docs/architecture/FOUNDATION.md) — устройство текущей сборки и границы поддержки.
- [Лаборатория Anti-DPI Core](docs/architecture/ANTI_DPI_CORE.md) — исполнение ZGS и проверка синтетических пакетов.
- [Приёмка на Windows](docs/LIVE_TEST_CHECKLIST.md) — порядок контролируемых испытаний WinDivert и шаблон отчёта.
- [План проверок](docs/TEST_PLAN.md) — план испытаний и критерии выпуска.
- [Формат ZGS v1](docs/ZGS.md) — локальные стратегии и проверка совместимости.
- [Extended Transport](docs/architecture/EXTENDED_TRANSPORT.md) — DNS/UDP, QUIC и границы диагностики.
- [Process-aware Scope](docs/architecture/PROCESS_AWARE_SCOPE.md) — WinDivert FLOW, PID reuse, endpoint correlation и fail-open.
- [DNS-over-TCP](docs/architecture/DNS_TCP.md) — ограниченная диагностика TCP-префикса.
- [Independent Evidence Architecture](docs/architecture/INDEPENDENT_EVIDENCE.md) — независимые наблюдения и протокол исследования.
- [История изменений](CHANGELOG.md).

## Дорожная карта

| Версия | Этап |
|---|---|
| v0.1.0 | Network Foundation |
| v0.2.0 | Anti-DPI Core |
| v0.3.0 | Extended Transport |
| v0.4.0 | Adaptive Engine |
| v0.5.0 | Strategy Ecosystem |
| v0.6.0 | Alternative Routing |
| v0.7.0 | Network Lab |
| v0.8.0 | System Integration |
| v0.9.0 | Production Hardening |
| v1.0.0 | Stable Release |

## Текущее состояние

**v0.3.0-alpha.15 — ETL Header Evidence & Research Reliability**: нативный локальный анализ заголовка ETL через OpenTraceW, опциональный отчёт статистики потерь, проверка конфликтующих типов манифеста, исправление компиляции alpha.14. Нулевая статистика потерь не доказывает полноту трассы. Физические тесты alpha.13–15 отложены.

**v0.3.0-alpha.14 — ETW Schema Validation & Evidence Readiness**: offline ETW manifest/trace schema comparison with version/opcode/ordered field checks, aggregate timestamp diagnostics and independent sampler unavailable-reason partition. No packet ownership decision changes. Alpha.13 physical tests deferred; combined retest required.

**v0.3.0-alpha.13 — Evidence Coverage & ETW Research**: измерение покрытия IP Helper, длительности снимков, пустых и просроченных снимков; локальный HTTP fixture с удержанием TCP и проверкой ответа двух приложений; ETW manifest inventory без запуска трассировки. Атрибуция и forwarding не меняются.

**v0.3.0-alpha.12 — Independent Attribution & Evidence Architecture**: opt-in `independent_evidence = true` запускает отдельный IP Helper IPv4/TCP sampler. Новый resolver диагностически сравнивает независимые наблюдения и FLOW, в том числе кандидата при смешанном PID4. Не разрешает обработку по предположению, не изменяет forwarding и app scope policy. ETW schema research и причинный протокол — отдельная лаборатория; live ETW attribution пока не реализована.

**v0.3.0-alpha.11 — Socket Evidence & Attribution Architecture**: opt-in `socket_evidence = true` в TCP-профиле с app scope запускает отдельный read-only SOCKET CONNECT collector. Сопоставляются exact tuple, Endpoint ID, время и полная проверенная identity с FLOW; результаты диагностические, без изменения packet attribution или direct forwarding. По умолчанию выключено. Физическая приёмка необходима.

**v0.3.0-alpha.10 — System Flow Attribution & Reliability**: отдельная диагностика неподтверждённых PID 4 endpoint (only/mixed verified/mixed other), счётчики первого endpoint и код ошибки Windows API. На alpha.9 40 из 40 ошибок снимка относились к PID 4 и QueryFullProcessImageNameW; дополнительно вставленные endpoint были успешно проверены. Это не доказывает происхождение системного события. Unknown/direct остаётся неизменным; scoped Passthrough attribution не принята.

**v0.3.0-alpha.9 — Correlation Hardening & Scope Consistency**: свежий immutable allowlist на запуск, абсолютный TTL группы FLOW без продления по пакетам/повторам/удалениям, консервативный отказ при Endpoint ID 0, повторная проверка состояния FLOW collector. Alpha.8 объединена после CI, физический тест отложен; scoped Passthrough attribution по-прежнему не подтверждён. Новых live-операций нет.

**v0.3.0-alpha.8 — Process Identity & Endpoint Provenance**: раздельная диагностика получения пути процесса, PID 4 как наблюдаемый числовой признак (не правило идентификации), агрегированные отношения ParentEndpointId внутри одного tuple и исправление просроченной группы при новом FLOW_ESTABLISHED. На alpha.7 Passthrough 200/200 forwarded, 40 дополнительных endpoint, 40 ошибок пути и 160 ambiguous lookup. Связь с системным процессом и устранение отказа пока не подтверждены; unknown/direct сохраняется.

**v0.3.0-alpha.7 — Flow Correlation & Passthrough Reliability**: безопасная корреляция повторных FLOW-событий, согласованные проверенные identity нескольких endpoint, sticky unknown при конфликте одного endpoint, диагностика причин snapshot failure и lookup miss. На alpha.6 scoped Observe прошёл IPv4/TCP стенд (80 matched / 80 excluded / 40 unknown), scoped Passthrough не прошёл attribution (200 unknown, 80 established, 40 snapshot failures), при 200/200 forwarded. Повторный live тест обязателен; исправление всех неизвестных событий не подтверждено.

**v0.3.0-alpha.6 — Windows Compatibility & Process Attribution Fix**: ASCII-скрипт подготовки WinDivert, default destination в Windows PowerShell 5.1/7, проверка повышения прав до запуска драйвера, исправленный host-order decoder FLOW и агрегированные `flow_diagnostics`. На alpha.4 подтверждены Observe/Passthrough counters локального TCP/HTTP IPv4 стенда; app attribution не прошёл (200/200 unknown). Повторная приёмка обязательна.

**v0.3.0-alpha.5 — Advanced Connectivity Diagnostics**: opt-in `--https on` добавляет проверку TLS и HTTPS HEAD каждого семейства адресов через установленный системный curl. JSON schema_version=2; проверка сертификатов обязательна, редиректы и пользовательские curlrc не используются. HTTP 4xx/5xx не считается успехом функции, но подтверждает получение HTTP-ответа. См. [контракт](docs/architecture/SERVICE_DIAGNOSTICS.md).

Предыдущий этап **v0.3.0-alpha.4 — Service Connectivity Diagnostics**: явные команды `probe plan` (offline) и `probe run` (сетевые запросы) для YouTube, Discord и Telegram. Проверяются системное разрешение имён и TCP/443 по IPv4/IPv6 для двух фиксированных узлов каждого сервиса. Расширенный opt-in режим `--https on --extended on` добавляет HTTPS, публичные endpoint-проверки и HTTP/3 без fallback (при поддержке curl). Полная функциональность приложений не подтверждается. Результаты не подтверждают обход блокировок. См. [диагностику доступности](docs/architecture/SERVICE_DIAGNOSTICS.md).

Предыдущий инкремент **v0.3.0-alpha.3 — DNS Transport Diagnostics**. При `tcp_reassembly = true` доступна ограниченная SYN-anchored диагностика DNS-over-TCP на порту 53: разбор последовательных length-prefixed сообщений, раздельные счётчики в `reassembly`, без повторного подсчёта одинаковых TCP retransmissions. Не более 32 сообщений и 16 424 байт начального префикса на поток. Live visibility остаётся outbound-only; входящие ответы не подтверждены.

В предыдущей версии v0.3.0-alpha.2 — Process-aware Network Scope Поверх Extended Transport добавлена привязка выбранных outbound flow к полному абсолютному пути EXE. Windows FLOW collector получает PID, endpoint ID и 5-tuple; ProcessIdentity включает FILETIME создания процесса и нормализованный путь. Таблица ограничена по размеру и TTL, защищена от позднего FLOW_DELETED, PID reuse и конфликтующих endpoint. Неоднозначная идентичность становится unknown/direct.

Добавлен пример `profiles/app-observe.toml` и offline `config plan`, показывающий FLOW filter и политику unknown=direct. App scope ограничивает диагностику; он не блокирует и не перенаправляет трафик. В Passthrough исходные байты возвращаются до проверки process identity. Уже существующие соединения, первый пакет до FLOW event и shared/inherited sockets могут быть unknown. Путь процесса и PID не попадают в отчёты.

DNS/UDP и QUIC v1/v2 остаются read-only диагностикой. Live режим всё ещё разрешает только `direct` (Observe/Passthrough); реальные испытания WinDivert на Windows 10/11 с несколькими процессами ещё не выполнены. Эта сборка не подтверждает обход блокировок или доступность конкретных сервисов.

### Сборка и безопасная проверка

Требуется Rust 1.85.1 (rustup установит закреплённый toolchain).

```powershell
cargo test --workspace --all-targets --locked
cargo build --release --locked --target x86_64-pc-windows-msvc
.\target\x86_64-pc-windows-msvc\release\zerogate.exe --help
.\target\x86_64-pc-windows-msvc\release\zerogate.exe config validate --config profiles/example.toml --json
.\target\x86_64-pc-windows-msvc\release\zerogate.exe strategy validate --strategy profiles/strategies/baseline.direct.toml --json
.\target\x86_64-pc-windows-msvc\release\zerogate.exe config plan --config profiles/multi-target.toml --strategy profiles/strategies/baseline.direct.toml --json
.\target\x86_64-pc-windows-msvc\release\zerogate.exe config plan --config profiles/dns-observe.toml --json
.\target\x86_64-pc-windows-msvc\release\zerogate.exe config plan --config profiles/app-observe.toml --json
```

В portable-архиве находится `zerogate.exe`. Для подготовки официального драйвера используйте PowerShell из каталога архива:

```powershell
.\scripts\prepare-driver.ps1
.\zerogate.exe doctor --json
```

Команды `doctor`, `config validate`, `config plan` и `strategy validate` не запускают драйвер. План показывает точный фильтр и проверяет совместимость ZGS с целями. Пример использует зарезервированные адреса документации, а не адреса коммерческих сервисов. Живые режимы требуют администратора, доверенного каталога и явно выбранного IP/порта собственного тестового сервера. По умолчанию используется режим Observe и время 30 секунд. Подробности: `zerogate run --help`.

### Автономная лаборатория

Из каталога portable-архива (драйвер, администратор и подключение к интернету не нужны):

```powershell
.\zerogate.exe lab run --strategy profiles/strategies/lab.tcp-split.toml --scenario tcp4 --json
.\zerogate.exe lab run --strategy profiles/strategies/lab.tcp-split.toml --scenario tls6 --json
.\zerogate.exe config plan --config profiles/tcp-reassembly.toml --json
```

Доступны сценарии `tcp4`, `tcp6`, `tls4`, `tls6`, `tls4_records`, `tls6_records`.

Сравнение трёх поставляемых стратегий на всех шести сценариях:

```powershell
.\zerogate.exe lab compare --suite profiles/lab-comparison.toml --json
```

Отчёт не содержит реального трафика и может быть сохранён локальной переадресацией stdout. Реконструкция для живой диагностики включается явно полем `tcp_reassembly = true` в сетевом профиле. Данные удерживаются ограниченное время в оперативной памяти и не выгружаются в отчёт.


## Лицензия

Собственный исходный код ZeroGate распространяется по лицензии [MIT](LICENSE). Условия распространения сторонних зависимостей учитываются отдельно: [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

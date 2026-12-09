# ZeroGate

> Адаптивный сетевой движок восстановления доступа к интернет-ресурсам.

![Rust](https://img.shields.io/badge/Rust-сетевое%20ядро-orange)
![Windows](https://img.shields.io/badge/Windows-10%2F11%20x64-blue)
![License](https://img.shields.io/badge/License-MIT-green)
![Status](https://img.shields.io/badge/Статус-alpha-orange)
![Version](https://img.shields.io/badge/Версия-0.3.0--alpha.1-blue)

ZeroGate — открытый проект на Rust для локальной избирательной обработки сетевого трафика. Основной сценарий — прямое подключение без обязательной VPN-подписки. Альтернативные маршруты через доверенные прокси являются дополнительной функцией.

## Основные направления

- Собственное сетевое ядро и интеграция с WinDivert.
- Диагностика UDP/DNS и структурная классификация QUIC v1/v2.
- Автоматический и ручной выбор сетевых стратегий.
- Собственный декларативный формат ZGS и независимые обновления стратегий.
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

Разрабатывается **v0.3.0-alpha.1 — Extended Transport**. В дополнение к TCP/HTTP/TLS-диагностике добавлена ограниченная структурная проверка DNS поверх UDP/53: запросы, ответы, RCODE, TC-флаг, длины секций и безопасная обработка compression pointers. Для QUIC v1/v2 распознаются long-header Initial, 0-RTT, Handshake, Retry и Version Negotiation с проверкой CID и длины пакета. В JSON-отчёт добавлены агрегированные счётчики; имена DNS, RDATA и содержимое QUIC не сохраняются. Live-фильтр пока видит только исходящее направление, поэтому входящие ответы DNS и серверные QUIC-пакеты не входят в эти счётчики.

Добавлен пример `profiles/dns-observe.toml` для сухого планирования UDP/53. QUIC остаётся диагностикой заголовков без дешифрования, короткие заголовки не классифицируются, DNS-over-TCP и per-app routing ещё не реализованы. В живом режиме разрешена только `direct` (Observe или Passthrough); экспериментальные операции остаются автономными. Эта сборка не подтверждает обход блокировок или доступность конкретных сервисов.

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

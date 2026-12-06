# ZeroGate

> Адаптивный сетевой движок восстановления доступа к интернет-ресурсам.

![Rust](https://img.shields.io/badge/Rust-сетевое%20ядро-orange)
![Windows](https://img.shields.io/badge/Windows-10%2F11%20x64-blue)
![License](https://img.shields.io/badge/License-MIT-green)
![Status](https://img.shields.io/badge/Статус-alpha-orange)
![Version](https://img.shields.io/badge/Версия-0.1.0--alpha.2-blue)

ZeroGate — открытый проект на Rust для локальной избирательной обработки сетевого трафика. Основной сценарий — прямое подключение без обязательной VPN-подписки. Альтернативные маршруты через доверенные прокси являются дополнительной функцией.

## Основные направления

- Собственное сетевое ядро и интеграция с WinDivert.
- Автоматический и ручной выбор сетевых стратегий.
- Собственный декларативный формат ZGS и независимые обновления стратегий.
- Правила для выбранных приложений и ресурсов.
- CLI и опциональная служба Windows.
- Встроенная исследовательская лаборатория.
- Локальное хранение исследовательских данных и добровольный экспорт.

## Документация

- [Техническое задание](docs/TECHNICAL_SPEC.md) — архитектура, требования, критерии приёмки и план развития.
- [Фундамент сетевого ядра](docs/architecture/FOUNDATION.md) — устройство текущей сборки и границы поддержки.
- [Проверки v0.1.0](docs/TEST_PLAN.md) — план испытаний и критерии выпуска.
- [Формат ZGS v1](docs/ZGS.md) — локальные стратегии и проверка совместимости.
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

Разрабатывается **v0.1.0-alpha.2 — Network Foundation**. Реализованы базовые парсеры, Flow Tracker, CLI, строгая конфигурация TOML (до 16 IP/порт/транспорт целей), адаптер WinDivert для Windows x64, ограниченная диагностика HTTP/TLS/QUIC и загрузчик ZGS v1 с единственной операцией direct. Режимы Observe и Passthrough не обходят DPI. Живой перехват пока не подтверждён испытаниями на целевой ОС.

### Сборка и безопасная проверка

Требуется Rust 1.85.1 (rustup установит закреплённый toolchain).

```powershell
cargo test --workspace --all-targets --locked
cargo build --release --locked --target x86_64-pc-windows-msvc
.\target\x86_64-pc-windows-msvc\release\zerogate.exe --help
.\target\x86_64-pc-windows-msvc\release\zerogate.exe config validate --config profiles/example.toml --json
.\target\x86_64-pc-windows-msvc\release\zerogate.exe strategy validate --strategy profiles/strategies/baseline.direct.toml --json
.\target\x86_64-pc-windows-msvc\release\zerogate.exe config plan --config profiles/multi-target.toml --strategy profiles/strategies/baseline.direct.toml --json
```

В portable-архиве находится `zerogate.exe`. Для подготовки официального драйвера используйте PowerShell из каталога архива:

```powershell
.\scripts\prepare-driver.ps1
.\zerogate.exe doctor --json
```

Команды `doctor`, `config validate`, `config plan` и `strategy validate` не запускают драйвер. План показывает точный фильтр и проверяет совместимость ZGS с целями. Пример использует зарезервированные адреса документации, а не адреса коммерческих сервисов. Живые режимы требуют администратора, доверенного каталога и явно выбранного IP/порта собственного тестового сервера. По умолчанию используется режим Observe и время 30 секунд. Подробности: `zerogate run --help`.

## Лицензия

Собственный исходный код ZeroGate распространяется по лицензии [MIT](LICENSE). Условия распространения сторонних зависимостей учитываются отдельно: [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

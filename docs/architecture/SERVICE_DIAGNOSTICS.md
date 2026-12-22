# Service Connectivity Diagnostics — alpha.4 / alpha.5

Первый этап FR-009 (Issue #4). Проверки доступны только по явному запуску:

```powershell
zerogate probe plan --service all --json
zerogate probe run --service youtube --timeout-ms 2000 --json
```


Сервисы: youtube, discord, telegram, all. Фиксированный список содержит www.youtube.com / i.ytimg.com, discord.com / gateway.discord.gg, t.me / api.telegram.org. Все TCP-проверки используют порт 443. Это узлы веб-интерфейсов, миниатюр, gateway и Bot API, а не проверки воспроизведения, сообщений, звонков или MTProto. Произвольные хосты, порты и учётные данные не принимаются.

## Контракт

- plan не обращается к сети и не загружает драйвер.
- run использует системный resolver (включая кеш/hosts) и обычные TCP-сокеты ОС. Не форсирует сетевой маршрут, не меняет профиль ZeroGate, не загружает WinDivert и не применяет стратегии. Уже действующие системные настройки могут влиять на результат.
- Таймаут 100..5000 ms (по умолчанию 2000) отдельно на resolver и каждое семейство TCP; до двух адресов каждого семейства, до 64 рассмотренных результатов resolver. Адреса локальных и ряда специальных диапазонов исключаются. Этот фильтр не является проверкой подлинности DNS или универсальным реестром глобальных IP.
- Системный resolver не имеет переносимой отмены: CLI ограничивает ожидание; максимум шесть resolver workers на вызов, завершение CLI завершает оставшиеся потоки. Никаких повторов по расписанию.
- TCP-соединение закрывается без отправки прикладных данных. HTTPS выполняется только при явном `--https on` (см. ниже); HTTP API, QUIC и user_function всегда not_tested.
- JSON schema_version=2 (alpha.5; alpha.4 использовала 1): endpoint, component, status, attempts, elapsed_ms, timestamp, version, network_profile=system-route-v1. IP, тело запросов/ответов, токены и cookies не выводятся. DNS/TCP-запросы всё равно видимы сети. Ошибка TCP отражает последнюю выполненную попытку, не все адреса.
- Exit 0: все выбранные endpoint имеют успешное разрешение и хотя бы одно успешное TCP-соединение; при HTTPS opt-in дополнительно требуется хотя бы один проверенный HTTP HEAD ответ (включая 4xx/5xx) на каждый endpoint. Exit 6: частичный/неуспешный результат, отчёт сохраняется в stdout. Exit 2: неверные аргументы. Наличие IPv6 не обязательно.

## Ограничения и приёмка

TCP success не подтверждает сертификат, доступ к API, загрузку страницы или функциональность приложения. DNS failure не доказывает блокировку; локальный resolver, сеть и сервер могут ошибаться. Результаты разных сетей и моментов могут отличаться. Сравнивать одинаковые endpoint, версии, параметры и сеть, не трактовать not_tested как failure.

CI использует синтетические результаты и локальный loopback, не обращается к перечисленным внешним сервисам. Контролируемые реальные проверки, TLS/HTTP/API, QUIC и отдельные функции остаются открытыми. FR-009 не закрывается этим инкрементом.

Ссылки на описание узлов: https://developers.google.com/youtube/data/getting-started ; https://discord.com/developers/docs/topics/gateway ; https://core.telegram.org/bots/api ; https://core.telegram.org/bots .

## HTTPS HEAD (alpha.5)

`zerogate probe plan --service all --https on --json` — offline план. `zerogate probe run --service youtube --https on --json` — явная проверка. Default off. Используется установленный curl: Windows SystemRoot/System32/curl.exe или Unix /usr/bin/curl. Не включён в ZIP; используйте обычного пользователя, не запускайте probe с повышенными правами. Если curl отсутствует или не запускается, статус tool_unavailable. Не используется поиск по PATH.

Один HEAD / по первому допустимому адресу IPv4 и IPv6, с исходным hostname и проверкой сертификата (TLS >=1.2). Адрес получен системным resolver; curl не использует proxy и curlrc, не следует редиректам. Не передаются cookies, токены, тело или идентификаторы пользователя. Заголовки и тело отбрасываются, выводится только код HTTP. curl может обращаться к инфраструктуре проверки сертификатов ОС; фактический маршрут зависит от ОС. Это диагностика прямых сокетов, не тест прокси и не механизм обхода ограничений. Таймаут на каждое семейство отдельно, родительский процесс ограничивает ожидание curl дополнительно (250 ms grace). Ошибки запуска/завершения ОС могут увеличивать длительность.

Schema 2 заменяет прежнее поле tls на https_ipv4/https_ipv6 с tls, http_head, http_status, elapsed_ms; http_api остаётся not_tested. TLS ok только после успешного curl и валидного конечного HTTP-кода 200..599. 4xx/5xx — http_error, не доступность функции. При неоднозначном сбое TLS indeterminate, HTTP skipped; timeout не определяет точную фазу. Отсутствие адреса семейства не считается отказом другого. all_endpoints_https_responded=null в TCP-only режиме; иначе true при хотя бы одном аутентифицированном ответе для каждого endpoint. Сравнивайте только одинаковые profile, endpoint, timeout и версию схемы; отдельный compare CLI пока отсутствует. Не тестируются воспроизведение, сообщения, API с авторизацией, QUIC. Реальные HTTPS-испытания ещё не выполнены.

Справка curl: https://curl.se/docs/manpage.html и https://curl.se/libcurl/c/libcurl-errors.html .


## Offline comparison of probe reports (FR-009 increment)

Run probes only when explicitly requested, on the same network profile, service selection, timeout, and core version. Save two `probe run --json` outputs locally (for example `before.json` and `after.json`), then compare without network access:

```powershell
python scripts/compare-probes.py before.json after.json
python -m unittest discover -s tests -p test_compare_probes.py -v
```

This auxiliary Python 3 standard-library tool requires matching schema v2, core version, profile, HTTPS mode, timeout and exact endpoint set. Its bounded input validator accepts only the six fixed probe endpoints and documented status values; output includes endpoint host/component and changed statuses or HTTP codes, not addresses, payload, tokens, paths or HTTP bodies. Exit 0 means **comparable reports**, even if a status changed; exit 2 means invalid report; exit 3 means incomparable report metadata. It does **not** infer functional service availability, blocked/unblocked state, or success from HTTP 4xx/5xx, missing IPv6, or untested probes. Do not publish raw probe reports without reviewing them for privacy. This is offline comparison only, not completion of FR-009 live or functional acceptance.

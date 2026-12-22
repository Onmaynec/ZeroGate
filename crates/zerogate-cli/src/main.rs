//! Командный интерфейс ZeroGate. Сообщения stderr, результат stdout.
#![forbid(unsafe_code)]
mod connectivity;
mod etw_research;
mod research;

use serde_json::{json, Value};
use std::{collections::BTreeMap, env, path::PathBuf, process::ExitCode};
use zerogate_core::{Config, RunMode, Transport};
use zerogate_strategy::{Protocol, Strategy};
const VERSION: &str = env!("CARGO_PKG_VERSION");
const HELP: &str = r#"ZeroGate — Advanced Connectivity Diagnostics (alpha)

Использование:
  zerogate --version
  zerogate doctor [--driver-dir ПУТЬ] [--json]
  zerogate status [--json]
  zerogate probe plan --service youtube|discord|telegram|all [--timeout-ms 100..5000] [--https on|off] [--extended on|off] [--json]
  zerogate probe run --service youtube|discord|telegram|all [--timeout-ms 100..5000] [--https on|off] [--extended on|off] [--json]
  zerogate config validate --config ФАЙЛ [--json]
  zerogate config plan --config ФАЙЛ [--strategy ФАЙЛ] [--json]
  zerogate strategy validate --strategy ФАЙЛ [--json]
  zerogate lab run --strategy ФАЙЛ [--scenario СЦЕНАРИЙ] [--json]
  zerogate lab compare --suite ФАЙЛ [--json]
  zerogate research compare --observe-report ФАЙЛ --passthrough-report ФАЙЛ [--json]
  zerogate research etw-compare --manifest-report ФАЙЛ --trace-report ФАЙЛ [--json]
  Сценарии: tcp4, tcp6, tls4, tls6, tls4_records, tls6_records
  zerogate run --target IP --port ПОРТ [--transport tcp|udp]
               [--mode observe|passthrough] [--seconds 1..3600]
               [--strategy ФАЙЛ] [--driver-dir ПУТЬ] [--json]
  zerogate run --config ФАЙЛ [--strategy ФАЙЛ] [--driver-dir ПУТЬ] [--json]

Для app scope задайте в TOML один или несколько блоков:
  [[applications]]
  executable = 'C:\Program Files\Vendor\app.exe'

Указывайте полный абсолютный путь к .exe. Basename и wildcard запрещены.
Сопоставление использует WinDivert FLOW events, PID + creation time и 5-tuple.
Неоднозначная или отсутствующая identity считается unknown и не включается
в app-scoped диагностику. Пакеты при этом остаются direct/passthrough.

Режим observe только наблюдает. Passthrough перехватывает и возвращает
байты без изменения. Обход DPI в этой версии ещё не реализован в живом режиме.
Экспериментальные tcp_split и tcp_chunk работают только в автономной лаборатории.
Укажите IP и порт собственного тестового сервера. Для живого запуска нужны
Windows x64, проверенные файлы WinDivert 2.2.2 и права администратора.
Остановка: Ctrl+C или истечение заданного времени (по умолчанию 30 с).
"#;
#[derive(Debug)]
struct CliError {
    code: u8,
    message: String,
}
impl CliError {
    fn new(code: u8, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}
#[derive(Debug)]
struct Options {
    values: BTreeMap<String, String>,
    json: bool,
}
impl Options {
    fn parse(args: &[String], allowed: &[&str]) -> Result<Self, CliError> {
        let mut values = BTreeMap::new();
        let mut json = false;
        let mut iter = args.iter();
        while let Some(k) = iter.next() {
            if k == "--json" {
                if json {
                    return Err(CliError::new(2, "Повтор --json"));
                }
                json = true;
                continue;
            }
            if !allowed.contains(&k.as_str()) {
                return Err(CliError::new(2, format!("Неизвестный параметр: {k}")));
            }
            let val = iter
                .next()
                .filter(|v| !v.starts_with("--"))
                .ok_or_else(|| CliError::new(2, format!("Нужно значение для {k}")))?;
            if values.insert(k.clone(), val.clone()).is_some() {
                return Err(CliError::new(2, format!("Повтор параметра: {k}")));
            }
        }
        Ok(Self { values, json })
    }
    fn get(&self, key: &str) -> Option<&str> {
        self.values.get(key).map(String::as_str)
    }
    fn required(&self, key: &str) -> Result<&str, CliError> {
        self.get(key)
            .ok_or_else(|| CliError::new(2, format!("Обязателен {key}")))
    }
    fn driver_dir(&self) -> Result<PathBuf, CliError> {
        if let Some(p) = self.get("--driver-dir") {
            return Ok(PathBuf::from(p));
        }
        let exe = env::current_exe().map_err(|e| CliError::new(5, e.to_string()))?;
        Ok(exe
            .parent()
            .ok_or_else(|| CliError::new(5, "Не удалось найти каталог программы"))?
            .join("driver"))
    }
    fn config(&self) -> Result<Config, CliError> {
        if let Some(path) = self.get("--config") {
            if ["--target", "--port", "--transport", "--mode", "--seconds"]
                .iter()
                .any(|k| self.get(k).is_some())
            {
                return Err(CliError::new(
                    2,
                    "--config нельзя смешивать с параметрами сетевого профиля",
                ));
            }
            return Config::load(&PathBuf::from(path)).map_err(|e| CliError::new(3, e));
        }
        let target = self
            .required("--target")?
            .parse()
            .map_err(|_| CliError::new(2, "Требуется числовой IP-адрес"))?;
        let port = self
            .required("--port")?
            .parse()
            .map_err(|_| CliError::new(2, "Некорректный порт"))?;
        let tr = match self.get("--transport").unwrap_or("tcp") {
            "tcp" => Transport::Tcp,
            "udp" => Transport::Udp,
            _ => return Err(CliError::new(2, "Транспорт: tcp или udp")),
        };
        let mode = match self.get("--mode").unwrap_or("observe") {
            "observe" => RunMode::Observe,
            "passthrough" => RunMode::Passthrough,
            _ => return Err(CliError::new(2, "Режим: observe или passthrough")),
        };
        let seconds = self
            .get("--seconds")
            .unwrap_or("30")
            .parse()
            .map_err(|_| CliError::new(2, "Некорректное время"))?;
        let config = Config::new(target, port, tr, mode, seconds);
        config.validate().map_err(|e| CliError::new(3, e))?;
        Ok(config)
    }
}
fn load_strategy(path: &str) -> Result<Strategy, CliError> {
    let strategy = Strategy::load(&PathBuf::from(path)).map_err(|e| CliError::new(3, e))?;
    strategy
        .check_engine(VERSION)
        .map_err(|e| CliError::new(3, e))?;
    Ok(strategy)
}
fn selected_strategy(
    o: &Options,
    config: &Config,
    live: bool,
) -> Result<Option<Strategy>, CliError> {
    let Some(path) = o.get("--strategy") else {
        return Ok(None);
    };
    let strategy = load_strategy(path)?;
    strategy
        .check_scope(
            config.targets().map(|t| match t.transport {
                Transport::Tcp => Protocol::Tcp,
                Transport::Udp => Protocol::Udp,
            }),
            live,
        )
        .map_err(|e| CliError::new(3, e))?;
    Ok(Some(strategy))
}
fn emit(machine: bool, value: Value, human: impl FnOnce()) {
    if machine {
        println!("{value}");
    } else {
        human();
    }
}
fn execute(args: &[String]) -> Result<u8, CliError> {
    let Some(command) = args.first().map(String::as_str) else {
        println!("{HELP}");
        return Ok(0);
    };
    if matches!(command, "--help" | "-h") || args.get(1).map(String::as_str) == Some("--help") {
        println!("{HELP}");
        return Ok(0);
    }
    match command {
        "--version" if args.len() == 1 => {
            println!("ZeroGate {VERSION}");
            Ok(0)
        }
        "doctor" => {
            let o = Options::parse(&args[1..], &["--driver-dir"])?;
            let path = o.driver_dir()?;
            let os = zerogate_windivert::supported();
            let elevation = zerogate_windivert::is_elevated().ok();
            let verify = zerogate_windivert::verify_driver_dir(&path);
            let verified = verify.is_ok();
            let error = verify.err().map(|e| e.to_string());
            emit(
                o.json,
                json!({"schema_version":1,"version":VERSION,"platform":env::consts::OS,"arch":env::consts::ARCH,"platform_supported":os,"is_elevated":elevation,"driver_files_verified":verified,"driver_error":error,"live_driver_tested":false}),
                || {
                    println!("ZeroGate {VERSION}\nПлатформа: {} {}\nПоддержка живого режима: {}\nФайлы WinDivert: {}\nДрайвер не загружался, живой тест не выполнялся.",env::consts::OS,env::consts::ARCH,if os{"да"}else{"нет"},if verified{"хеши совпадают"}else{"не подтверждены"});
                    println!("Administrator elevation: {elevation:?}");
                    if let Some(e) = &error {
                        eprintln!("{e}");
                    }
                },
            );
            Ok(if os && verified { 0 } else { 5 })
        }
        "probe" if matches!(args.get(1).map(String::as_str), Some("plan" | "run")) => {
            let o = Options::parse(
                &args[2..],
                &["--service", "--timeout-ms", "--https", "--extended"],
            )?;
            let service = o.required("--service")?;
            let endpoints = connectivity::endpoints(service).map_err(|e| CliError::new(2, e))?;
            let budget =
                connectivity::timeout(o.get("--timeout-ms")).map_err(|e| CliError::new(2, e))?;
            let https =
                connectivity::https_enabled(o.get("--https")).map_err(|e| CliError::new(2, e))?;
            let extended = connectivity::extended_enabled(o.get("--extended"), https)
                .map_err(|e| CliError::new(2, e))?;
            if args[1] == "plan" {
                let mut plan = json!({"schema_version":if extended {3} else {2},"version":VERSION,"network_profile":connectivity::profile(https,extended),"timeout_ms":budget.as_millis() as u64,"endpoints":endpoints,"checks":if https {vec!["system_resolution","tcp_ipv4","tcp_ipv6","https_ipv4","https_ipv6"]} else {vec!["system_resolution","tcp_ipv4","tcp_ipv6"]},"not_tested":if https {vec!["http_api","quic","user_function"]} else {vec!["tls","http_api","quic","user_function"]},"https_enabled":https,"network_accessed":false,"driver_loaded_by_probe":false});
                if extended {
                    plan["checks"] = json!([
                        "system_resolution",
                        "tcp_ipv4",
                        "tcp_ipv6",
                        "https_ipv4",
                        "https_ipv6",
                        "public_ipv4",
                        "public_ipv6",
                        "http3_ipv4",
                        "http3_ipv6"
                    ]);
                    plan["not_tested"] =
                        json!(["authenticated_functions", "end_to_end_application"]);
                    plan["public_checks"] = json!(endpoints
                        .iter()
                        .copied()
                        .map(connectivity::public_probe)
                        .collect::<Vec<_>>());
                    plan["http3"] = json!({"method":"HEAD","path":"/","fallback":false});
                }
                emit(o.json, plan, || {
                    println!("План без сетевых запросов:");
                    for e in &endpoints {
                        println!("{} {} {}:{}", e.service, e.component, e.host, e.port);
                    }
                    println!("Системный resolver и TCP IPv4/IPv6; HTTPS HEAD: {https}.");
                    if extended {
                        for endpoint in &endpoints {
                            println!(
                                "{}: {:?}",
                                endpoint.host,
                                connectivity::public_probe(*endpoint)
                            );
                        }
                        println!("HTTP/3 HEAD /: no TCP fallback. Authenticated functions are not tested.");
                    } else {
                        println!("HTTP API, QUIC и функции сервисов не проверяются.");
                    }
                });
                return Ok(0);
            }
            let report = connectivity::run(&endpoints, budget, VERSION, https, extended);
            emit(o.json, json!(report), || {
                for e in &report.endpoints {
                    println!(
                        "{} {}: resolution {:?}, TCP/IPv4 {:?}, TCP/IPv6 {:?}",
                        e.endpoint.service,
                        e.endpoint.host,
                        e.system_resolution.status,
                        e.tcp_ipv4.status,
                        e.tcp_ipv6.status
                    );
                }
                if https {
                    for e in &report.endpoints {
                        println!(
                            "{} HTTPS IPv4 {:?}/{:?}, IPv6 {:?}/{:?}",
                            e.endpoint.host,
                            e.https_ipv4.tls,
                            e.https_ipv4.http_status,
                            e.https_ipv6.tls,
                            e.https_ipv6.http_status
                        );
                    }
                }
                if extended {
                    for e in &report.endpoints {
                        if let Some(result) = &e.extended {
                            println!(
                                "{} {:?}: IPv4 {:?}/{:?}, IPv6 {:?}/{:?}; HTTP/3 IPv4 {:?}/{:?}, IPv6 {:?}/{:?}",
                                e.endpoint.host,
                                result.public_probe,
                                result.public_ipv4.status,
                                result.public_ipv4.http_status,
                                result.public_ipv6.status,
                                result.public_ipv6.http_status,
                                result.http3_ipv4.status,
                                result.http3_ipv4.http_status,
                                result.http3_ipv6.status,
                                result.http3_ipv6.http_status
                            );
                        }
                    }
                    println!(
                        "These are endpoint observations, not proof of service functionality."
                    );
                } else {
                    println!("HTTP API, QUIC и функции сервисов не проверены.");
                }
            });
            Ok(
                if report.all_endpoints_tcp_reachable
                    && report.all_endpoints_https_responded.unwrap_or(true)
                    && report.all_supported_public_checks_passed.unwrap_or(true)
                {
                    0
                } else {
                    6
                },
            )
        }
        "status" => {
            let o = Options::parse(&args[1..], &[])?;
            let present =
                zerogate_windivert::status().map_err(|e| CliError::new(5, e.to_string()))?;
            emit(
                o.json,
                json!({"schema_version":1,"instance_present":present,"scope":"current_session","connectivity_tested":false}),
                || {
                    println!(
                        "{}",
                        if present {
                            "Экземпляр ZeroGate запущен или запускается (текущий сеанс). Доступность сети не проверялась."
                        } else {
                            "ZeroGate не запущен в текущем сеансе."
                        }
                    )
                },
            );
            Ok(0)
        }
        "config" if args.get(1).map(String::as_str) == Some("validate") => {
            let o = Options::parse(&args[2..], &["--config"])?;
            let c = Config::load(&PathBuf::from(o.required("--config")?))
                .map_err(|e| CliError::new(3, e))?;
            emit(
                o.json,
                json!({"schema_version":1,"valid":true,"config":c}),
                || println!("Конфигурация корректна."),
            );
            Ok(0)
        }
        "strategy" if args.get(1).map(String::as_str) == Some("validate") => {
            let o = Options::parse(&args[2..], &["--strategy"])?;
            let strategy = load_strategy(o.required("--strategy")?)?;
            emit(
                o.json,
                json!({"schema_version":1,"valid":true,"engine_version":VERSION,"strategy":strategy,"live_allowed":strategy.live_allowed()}),
                || {
                    println!(
                        "ZGS {} {}: совместима с ядром {}",
                        strategy.id, strategy.version, VERSION
                    )
                },
            );
            Ok(0)
        }
        "config" if args.get(1).map(String::as_str) == Some("plan") => {
            let o = Options::parse(&args[2..], &["--config", "--strategy"])?;
            let c = Config::load(&PathBuf::from(o.required("--config")?))
                .map_err(|e| CliError::new(3, e))?;
            let strategy = selected_strategy(&o, &c, false)?;
            let filter = c.filter().map_err(|e| CliError::new(3, e))?;
            let targets = c.targets().collect::<Vec<_>>();
            let process_scope_enabled = !c.applications.is_empty();
            let process_flow_filter = if process_scope_enabled {
                Some(c.flow_filter().map_err(|e| CliError::new(3, e))?)
            } else {
                None
            };
            let process_socket_filter = if c.socket_evidence {
                Some(c.socket_filter().map_err(|e| CliError::new(3, e))?)
            } else {
                None
            };
            let application_targets = c
                .applications
                .iter()
                .map(|app| app.executable.as_str())
                .collect::<Vec<_>>();
            let operation = strategy.as_ref().map_or("direct", |s| s.operation_name());
            let live_allowed = strategy.as_ref().is_none_or(|s| s.live_allowed());
            emit(
                o.json,
                json!({"schema_version":1,"filter":filter,"targets":targets,"mode":c.mode,"strategy":strategy,"operation":operation,"live_allowed":live_allowed,"tcp_reassembly":c.tcp_reassembly,"capture_visibility":c.capture_visibility(),"bidirectional_observe":c.bidirectional_observe,"process_scope_enabled":process_scope_enabled,"process_flow_filter":process_flow_filter,"socket_evidence":c.socket_evidence,"independent_evidence":c.independent_evidence,"independent_source":if c.independent_evidence {Some("ip_helper_ipv4_tcp_snapshot")} else {None},"process_socket_filter":process_socket_filter,"application_targets":application_targets,"unknown_process_policy":"direct","driver_loaded":false}),
                || {
                    println!("Capture visibility: {}", c.capture_visibility());
                    if c.independent_evidence {
                        println!("Independent evidence: IP Helper IPv4 TCP (diagnostic only)");
                    }
                    if let Some(filter) = &process_socket_filter {
                        println!("SOCKET evidence (diagnostic only): {filter}");
                    }
                    println!("План (без загрузки драйвера): {:?}, целей: {}\nФильтр пакетов: {filter}\nApp scope: {}; FLOW filter: {}\nОперация: {operation}; живой режим разрешён схемой: {live_allowed}",c.mode,targets.len(),if process_scope_enabled{"включён"}else{"выключен"},process_flow_filter.as_deref().unwrap_or("не требуется"));
                },
            );
            Ok(0)
        }
        "lab" if args.get(1).map(String::as_str) == Some("run") => {
            let o = Options::parse(&args[2..], &["--strategy", "--scenario"])?;
            let s = load_strategy(o.required("--strategy")?)?;
            let sc = zerogate_lab::Scenario::from_name(o.get("--scenario").unwrap_or("tcp4"))
                .map_err(|e| CliError::new(2, e))?;
            let report = zerogate_lab::run(&s, sc).map_err(|e| CliError::new(3, e))?;
            emit(o.json, json!(report), || {
                println!("Автономная лаборатория: {:?}; операция {}; результат {:?}\nПакеты: {} -> {}; байты: {} -> {}\nКонтрольные суммы: {}; реконструкция: {}; обратный порядок: {}; проверка: {}",report.scenario,report.operation,report.outcome,report.input_packets,report.output_packets,report.input_payload_bytes,report.output_payload_bytes,report.checksums_valid,report.reassembly_in_order,report.reassembly_reversed_with_duplicate,report.passed);
            });
            Ok(if report.passed { 0 } else { 10 })
        }
        "lab" if args.get(1).map(String::as_str) == Some("compare") => {
            let o = Options::parse(&args[2..], &["--suite"])?;
            let report = zerogate_lab::compare(&PathBuf::from(o.required("--suite")?))
                .map_err(|e| CliError::new(3, e))?;
            emit(o.json, json!(report), || {
                println!(
                    "Автономное сравнение: {} из {} проверок; реальная сеть не тестировалась.",
                    report.passed_cases, report.total_cases
                );
                for r in &report.results {
                    println!("{} {} ({}): {}/{}; сегментаций {}; fallback {}; пакеты {}; IP-байты {}; разница с baseline {:+}",r.strategy_id,r.strategy_version,r.operation,r.cases_passed,report.scenarios,r.split_cases,r.fallback_cases,r.output_packets,r.output_wire_bytes,r.wire_bytes_delta_vs_baseline);
                }
            });
            Ok(if report.passed { 0 } else { 10 })
        }
        "research" if args.get(1).map(String::as_str) == Some("etw-compare") => {
            let o = Options::parse(&args[2..], &["--manifest-report", "--trace-report"])?;
            let report = etw_research::compare(
                &PathBuf::from(o.required("--manifest-report")?),
                &PathBuf::from(o.required("--trace-report")?),
            )
            .map_err(|e| CliError::new(3, e))?;
            println!(
                "{}",
                if o.json {
                    report.to_string()
                } else {
                    serde_json::to_string_pretty(&report)
                        .map_err(|e| CliError::new(3, e.to_string()))?
                }
            );
            Ok(0)
        }
        "research" if args.get(1).map(String::as_str) == Some("compare") => {
            let o = Options::parse(&args[2..], &["--observe-report", "--passthrough-report"])?;
            let report = research::compare(
                &PathBuf::from(o.required("--observe-report")?),
                &PathBuf::from(o.required("--passthrough-report")?),
            )
            .map_err(|e| CliError::new(3, e))?;
            // Same structured result in human and machine modes; no network access.
            println!(
                "{}",
                if o.json {
                    report.to_string()
                } else {
                    serde_json::to_string_pretty(&report)
                        .map_err(|e| CliError::new(3, e.to_string()))?
                }
            );
            Ok(0)
        }
        "run" => {
            let o = Options::parse(
                &args[1..],
                &[
                    "--config",
                    "--target",
                    "--port",
                    "--transport",
                    "--mode",
                    "--seconds",
                    "--driver-dir",
                    "--strategy",
                ],
            )?;
            let c = o.config()?;
            let strategy = selected_strategy(&o, &c, true)?;
            let dir = o.driver_dir()?;
            if !zerogate_windivert::supported() {
                return Err(CliError::new(
                    5,
                    "Живой перехват доступен только на Windows x64",
                ));
            }
            if !zerogate_windivert::is_elevated().map_err(|e| CliError::new(5, e.to_string()))? {
                return Err(CliError::new(
                    5,
                    "WinDivert requires an elevated terminal (Run as administrator)",
                ));
            }
            zerogate_windivert::verify_driver_dir(&dir)
                .map_err(|e| CliError::new(5, e.to_string()))?;
            eprintln!(
                "Запуск {:?}: целей {}, ZGS {}; Ctrl+C для остановки.",
                c.mode,
                c.targets().count(),
                strategy.as_ref().map_or("direct", |s| s.id.as_str())
            );
            let s =
                zerogate_windivert::run(&c, &dir).map_err(|e| CliError::new(10, e.to_string()))?;
            emit(
                o.json,
                json!({"schema_version":1,"version":VERSION,"mode":c.mode,"research_profile":{"seconds":c.seconds,"target_count":c.targets().count(),"application_count":c.applications.len(),"capture_visibility":c.capture_visibility(),"socket_evidence":c.socket_evidence,"independent_evidence":c.independent_evidence},"status":"stopped","strategy":strategy.as_ref().map(|s|&s.id),"stats":s}),
                || {
                    println!("Перехват остановлен. Пакеты: {}; байты: {}; отправлено: {}; разобрано: {}; не разобрано: {}; активные потоки: {}; лимит потоков: {}",s.packets,s.bytes,s.forwarded,s.parsed,s.unparsed,s.active_flows,s.flow_limit_hits);
                    println!("HTTP: {}; TLS ClientHello: {}; DNS: запросы {}, ответы {}, ошибки {}, truncated {}; QUIC: кандидаты {}, Initial {}, 0-RTT {}, Handshake {}, Retry {}, VN {}; вне области: {}; остановка: {:?}",s.protocols.http_requests,s.protocols.tls_client_hellos,s.protocols.dns_queries,s.protocols.dns_responses,s.protocols.dns_errors,s.protocols.dns_truncated,s.protocols.quic_candidates,s.protocols.quic_initial,s.protocols.quic_zero_rtt,s.protocols.quic_handshake,s.protocols.quic_retry,s.protocols.quic_version_negotiation,s.out_of_scope,s.stop_reason);
                    println!(
                        "App scope: {}; совпадения {}; исключено {}; unknown {}",
                        if s.application_scope_enabled {
                            "включён"
                        } else {
                            "выключен"
                        },
                        s.app_scope_matched,
                        s.app_scope_excluded,
                        s.app_scope_unknown
                    );
                    println!(
                        "Capture visibility: {}; protocol counters above are outbound-only.",
                        c.capture_visibility()
                    );
                    if let Some(d) = &s.directional {
                        println!(
                            "Captured: outbound {}; inbound {}; unknown direction {}; inbound DNS queries {}; responses {}; QUIC candidates {}",
                            d.outbound_packets,
                            d.inbound_packets,
                            d.unknown_direction_packets,
                            d.inbound_protocols.dns_queries,
                            d.inbound_protocols.dns_responses,
                            d.inbound_protocols.quic_candidates
                        );
                        if let Some(r) = &d.inbound_reassembly {
                            println!(
                                "Inbound DNS/TCP: queries {}; responses {}; malformed {}; partial FIN {}",
                                r.dns_tcp_queries, r.dns_tcp_responses, r.dns_tcp_malformed, r.dns_tcp_partial_fin
                            );
                        }
                    }
                    if let Some(r) = &s.reassembly {
                        println!(
                            "TCP-префиксы: HTTP {}; TLS {}; конфликты {}; лимит потоков {}",
                            r.http_requests,
                            r.tls_client_hellos,
                            r.overlap_conflicts,
                            r.capacity_hits
                        );
                        println!(
                            "DNS/TCP: запросы {}; ответы {}; ошибки {}; malformed {}; лимиты {}",
                            r.dns_tcp_queries,
                            r.dns_tcp_responses,
                            r.dns_tcp_errors,
                            r.dns_tcp_malformed,
                            r.dns_tcp_limit_hits
                        );
                    }
                },
            );
            Ok(0)
        }
        _ => Err(CliError::new(
            2,
            format!("Неизвестная команда: {command}. Используйте --help"),
        )),
    }
}
fn main() -> ExitCode {
    let args = env::args().skip(1).collect::<Vec<_>>();
    match execute(&args) {
        Ok(code) => ExitCode::from(code),
        Err(e) => {
            eprintln!("Ошибка: {}", e.message);
            ExitCode::from(e.code)
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    fn args(s: &[&str]) -> Vec<String> {
        s.iter().map(|x| x.to_string()).collect()
    }
    #[test]
    fn default_observe() {
        let a = args(&["--target", "192.0.2.1", "--port", "443"]);
        let o = Options::parse(&a, &["--target", "--port"]).unwrap();
        assert_eq!(o.config().unwrap().mode, RunMode::Observe);
    }
    #[test]
    fn invalid_option() {
        assert!(Options::parse(&args(&["--port", "--json"]), &["--port"]).is_err());
        assert!(Options::parse(&args(&["--json", "--json"]), &[]).is_err());
    }
    #[test]
    fn missing_target() {
        let o = Options::parse(&args(&["--port", "80"]), &["--port"]).unwrap();
        assert_eq!(o.config().unwrap_err().code, 2);
    }
    #[test]
    fn config_and_override_rejected() {
        let o = Options::parse(
            &args(&["--config", "a.toml", "--target", "192.0.2.1"]),
            &["--config", "--target"],
        )
        .unwrap();
        assert!(o.config().is_err());
    }
}

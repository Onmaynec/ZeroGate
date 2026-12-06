//! Командный интерфейс ZeroGate. Сообщения stderr, результат stdout.
#![forbid(unsafe_code)]
use serde_json::{json, Value};
use std::{collections::BTreeMap, env, path::PathBuf, process::ExitCode};
use zerogate_core::{Config, RunMode, Transport};
const VERSION: &str = env!("CARGO_PKG_VERSION");
const HELP: &str = r#"ZeroGate — Network Foundation

Использование:
  zerogate --version
  zerogate doctor [--driver-dir ПУТЬ] [--json]
  zerogate status [--json]
  zerogate config validate --config ФАЙЛ [--json]
  zerogate run --target IP --port ПОРТ [--transport tcp|udp]
               [--mode observe|passthrough] [--seconds 1..3600]
               [--driver-dir ПУТЬ] [--json]
  zerogate run --config ФАЙЛ [--driver-dir ПУТЬ] [--json]

Режим observe только наблюдает. Passthrough перехватывает и возвращает
байты без изменения. Обход DPI в этой версии ещё не реализован.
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
            let verify = zerogate_windivert::verify_driver_dir(&path);
            let verified = verify.is_ok();
            let error = verify.err().map(|e| e.to_string());
            emit(
                o.json,
                json!({"schema_version":1,"version":VERSION,"platform":env::consts::OS,"arch":env::consts::ARCH,"platform_supported":os,"driver_files_verified":verified,"driver_error":error,"live_driver_tested":false}),
                || {
                    println!("ZeroGate {VERSION}\nПлатформа: {} {}\nПоддержка живого режима: {}\nФайлы WinDivert: {}\nДрайвер не загружался, живой тест не выполнялся.",env::consts::OS,env::consts::ARCH,if os{"да"}else{"нет"},if verified{"хеши совпадают"}else{"не подтверждены"});
                    if let Some(e) = &error {
                        eprintln!("{e}");
                    }
                },
            );
            Ok(if os && verified { 0 } else { 5 })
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
                ],
            )?;
            let c = o.config()?;
            let dir = o.driver_dir()?;
            if !zerogate_windivert::supported() {
                return Err(CliError::new(
                    5,
                    "Живой перехват доступен только на Windows x64",
                ));
            }
            zerogate_windivert::verify_driver_dir(&dir)
                .map_err(|e| CliError::new(5, e.to_string()))?;
            eprintln!(
                "Запуск {:?}: {}:{}, {:?}; Ctrl+C для остановки.",
                c.mode, c.target, c.port, c.transport
            );
            let s =
                zerogate_windivert::run(&c, &dir).map_err(|e| CliError::new(10, e.to_string()))?;
            emit(
                o.json,
                json!({"schema_version":1,"status":"stopped","stats":s}),
                || {
                    println!("Перехват остановлен. Пакеты: {}; байты: {}; отправлено: {}; разобрано: {}; не разобрано: {}; активные потоки: {}; лимит потоков: {}",s.packets,s.bytes,s.forwarded,s.parsed,s.unparsed,s.active_flows,s.flow_limit_hits)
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

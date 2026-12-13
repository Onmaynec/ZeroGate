//! Explicit, bounded OS resolver / TCP / optional HTTPS diagnostics.
use serde::Serialize;
use std::{
    io::{self, Read},
    net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream, ToSocketAddrs},
    path::PathBuf,
    process::{Command, Stdio},
    sync::mpsc,
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

const PORT: u16 = 443;
const MAX_RESULTS: usize = 64;
const MAX_ATTEMPTS: usize = 2;
pub const DEFAULT_TIMEOUT_MS: u64 = 2000;
pub const PROFILE: &str = "system-route-v1";
pub const HTTPS_PROFILE: &str = "system-route-https-head-v1";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct Endpoint {
    pub service: &'static str,
    pub component: &'static str,
    pub host: &'static str,
    pub port: u16,
}

const ENDPOINTS: [Endpoint; 6] = [
    Endpoint {
        service: "youtube",
        component: "web",
        host: "www.youtube.com",
        port: PORT,
    },
    Endpoint {
        service: "youtube",
        component: "thumbnail_host",
        host: "i.ytimg.com",
        port: PORT,
    },
    Endpoint {
        service: "discord",
        component: "web_api_host",
        host: "discord.com",
        port: PORT,
    },
    Endpoint {
        service: "discord",
        component: "gateway_host",
        host: "gateway.discord.gg",
        port: PORT,
    },
    Endpoint {
        service: "telegram",
        component: "public_link_host",
        host: "t.me",
        port: PORT,
    },
    Endpoint {
        service: "telegram",
        component: "bot_api_host",
        host: "api.telegram.org",
        port: PORT,
    },
];

pub fn endpoints(service: &str) -> Result<Vec<Endpoint>, &'static str> {
    if !matches!(service, "all" | "youtube" | "discord" | "telegram") {
        return Err("Сервис: youtube, discord, telegram или all");
    }
    Ok(ENDPOINTS
        .into_iter()
        .filter(|e| service == "all" || e.service == service)
        .collect())
}

pub fn timeout(value: Option<&str>) -> Result<Duration, &'static str> {
    let ms = match value {
        None => DEFAULT_TIMEOUT_MS,
        Some(s) => s.parse::<u64>().map_err(|_| "Некорректный timeout-ms")?,
    };
    if !(100..=5000).contains(&ms) {
        return Err("timeout-ms должен быть в диапазоне 100..5000");
    }
    Ok(Duration::from_millis(ms))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    Ok,
    Timeout,
    ResolutionError,
    NoEligibleAddress,
    NoAddressForFamily,
    Refused,
    NetworkError,
    Skipped,
    NotTested,
    ToolUnavailable,
    TlsError,
    CertificateError,
    HttpError,
    Indeterminate,
}

#[derive(Debug, Serialize)]
pub struct Check {
    pub status: Status,
    pub elapsed_ms: u64,
    pub attempts: usize,
}

impl Check {
    fn new(status: Status, started: Instant, attempts: usize) -> Self {
        Self {
            status,
            elapsed_ms: started.elapsed().as_millis().min(u128::from(u64::MAX)) as u64,
            attempts,
        }
    }

    fn skipped(status: Status) -> Self {
        Self {
            status,
            elapsed_ms: 0,
            attempts: 0,
        }
    }
}

#[derive(Debug, Serialize)]
pub struct EndpointReport {
    pub endpoint: Endpoint,
    pub system_resolution: Check,
    pub tcp_ipv4: Check,
    pub tcp_ipv6: Check,
    pub https_ipv4: HttpsCheck,
    pub https_ipv6: HttpsCheck,
    pub http_api: Check,
    pub quic: Check,
    pub user_function: Check,
}

#[derive(Debug, Serialize)]
pub struct Report {
    pub schema_version: u32,
    pub version: &'static str,
    pub network_profile: &'static str,
    pub started_unix_ms: u64,
    pub timeout_ms: u64,
    pub elapsed_ms: u64,
    pub driver_loaded_by_probe: bool,
    pub strategy_changed: bool,
    pub all_endpoints_tcp_reachable: bool,
    pub all_endpoints_https_responded: Option<bool>,
    pub https_enabled: bool,
    pub service_functionality_verified: bool,
    pub endpoints: Vec<EndpointReport>,
}

fn eligible_v4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    // Reject local, shared, documentation, multicast and special-use ranges.
    a != 0
        && a != 10
        && a != 127
        && a < 224
        && !(a == 100 && (64..=127).contains(&b))
        && !(a == 169 && b == 254)
        && !(a == 172 && (16..=31).contains(&b))
        && !(a == 192 && (b == 168 || (b == 0 && (c == 0 || c == 2))))
        && !(a == 198 && (b == 18 || b == 19 || (b == 51 && c == 100)))
        && !(a == 203 && b == 0 && c == 113)
}

fn eligible(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => eligible_v4(ip),
        IpAddr::V6(ip) => {
            let segments = ip.segments();
            // Only ordinary global-unicast candidates; mapped addresses are rejected.
            segments[0] & 0xe000 == 0x2000
                && !(segments[0] == 0x2001 && segments[1] < 0x0200)
                && !(segments[0] == 0x2001 && segments[1] == 0x0db8)
                && segments[0] != 0x2002
        }
    }
}

fn select_addresses(addrs: impl Iterator<Item = SocketAddr>) -> Vec<SocketAddr> {
    let mut selected = Vec::new();
    for addr in addrs.take(MAX_RESULTS) {
        if eligible(addr.ip()) && !selected.contains(&addr) {
            selected.push(addr);
        }
    }
    selected
}

// The platform resolver has no portable cancellation API. One short-lived CLI
// invocation starts at most six workers. A timed-out worker is not joined;
// the process exits after the report, and no background job is scheduled.
fn resolve(endpoint: Endpoint, budget: Duration) -> (Check, Vec<SocketAddr>) {
    let started = Instant::now();
    let (tx, rx) = mpsc::sync_channel(1);
    let worker = thread::Builder::new().spawn(move || {
        let result = (endpoint.host, endpoint.port)
            .to_socket_addrs()
            .map(select_addresses);
        let _ = tx.send(result);
    });
    if worker.is_err() {
        return (Check::new(Status::ResolutionError, started, 0), Vec::new());
    }
    match rx.recv_timeout(budget.saturating_sub(started.elapsed())) {
        Ok(Ok(addrs)) if !addrs.is_empty() => (Check::new(Status::Ok, started, 1), addrs),
        Ok(Ok(_)) => (
            Check::new(Status::NoEligibleAddress, started, 1),
            Vec::new(),
        ),
        Err(mpsc::RecvTimeoutError::Timeout) => {
            (Check::new(Status::Timeout, started, 1), Vec::new())
        }
        _ => (Check::new(Status::ResolutionError, started, 1), Vec::new()),
    }
}

fn classify_error(error: &io::Error) -> Status {
    match error.kind() {
        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock => Status::Timeout,
        io::ErrorKind::ConnectionRefused => Status::Refused,
        _ => Status::NetworkError,
    }
}

fn connect_family(
    addrs: &[SocketAddr],
    ipv6: bool,
    budget: Duration,
    mut connect: impl FnMut(&SocketAddr, Duration) -> io::Result<()>,
) -> Check {
    let started = Instant::now();
    let mut attempts = 0;
    let mut status = Status::NoAddressForFamily;
    for addr in addrs
        .iter()
        .filter(|addr| addr.is_ipv6() == ipv6)
        .take(MAX_ATTEMPTS)
    {
        let remaining = budget.saturating_sub(started.elapsed());
        if remaining.is_zero() {
            status = Status::Timeout;
            break;
        }
        attempts += 1;
        // The remaining family budget is shared across at most two attempts.
        let limit = if attempts == 1 {
            remaining / 2
        } else {
            remaining
        };
        if limit.is_zero() {
            status = Status::Timeout;
            break;
        }
        match connect(addr, limit) {
            Ok(()) => return Check::new(Status::Ok, started, attempts),
            Err(error) => status = classify_error(&error),
        }
    }
    Check::new(status, started, attempts)
}

#[derive(Debug, Serialize)]
pub struct HttpsCheck {
    pub tls: Status,
    pub http_head: Status,
    pub http_status: Option<u16>,
    pub elapsed_ms: u64,
}

impl HttpsCheck {
    fn unavailable(status: Status) -> Self {
        Self {
            tls: status,
            http_head: status,
            http_status: None,
            elapsed_ms: 0,
        }
    }
}

pub fn https_enabled(value: Option<&str>) -> Result<bool, &'static str> {
    match value {
        None | Some("off") => Ok(false),
        Some("on") => Ok(true),
        _ => Err("https должен быть on или off"),
    }
}

// Only an installed system curl is used; no PATH or user-supplied executable.
fn curl_path() -> Option<PathBuf> {
    #[cfg(windows)]
    let path = PathBuf::from(std::env::var_os("SystemRoot")?)
        .join("System32")
        .join("curl.exe");
    #[cfg(unix)]
    let path = PathBuf::from("/usr/bin/curl");
    #[cfg(not(any(windows, unix)))]
    let path = PathBuf::new();
    (path.is_absolute() && path.is_file()).then_some(path)
}

fn curl_args(endpoint: Endpoint, addr: SocketAddr, budget: Duration) -> Vec<String> {
    let address = match addr.ip() {
        IpAddr::V4(ip) => ip.to_string(),
        IpAddr::V6(ip) => format!("[{ip}]"),
    };
    let seconds = format!("{:.3}", budget.as_secs_f64());
    let sink = if cfg!(windows) { "NUL" } else { "/dev/null" };
    let mut args: Vec<String> = [
        "--disable",
        "--silent",
        "--noproxy",
        "*",
        "--proto",
        "=https",
        "--http1.1",
        "--tlsv1.2",
        "--head",
        "--output",
        sink,
        "--write-out",
        "%{http_code}",
        "--connect-timeout",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect();
    args.extend([
        seconds.clone(),
        "--max-time".into(),
        seconds,
        "--resolve".into(),
        format!("{}:{}:{address}", endpoint.host, endpoint.port),
        format!("https://{}:{}/", endpoint.host, endpoint.port),
    ]);
    args
}

fn classify_https(code: Option<i32>, output: &[u8], elapsed_ms: u64) -> HttpsCheck {
    let mut check = HttpsCheck::unavailable(Status::Indeterminate);
    check.elapsed_ms = elapsed_ms;
    if code == Some(0) && output.len() == 3 && output.iter().all(u8::is_ascii_digit) {
        if let Some(status) = std::str::from_utf8(output)
            .ok()
            .and_then(|s| s.parse::<u16>().ok())
            .filter(|n| (200..=599).contains(n))
        {
            check.tls = Status::Ok;
            check.http_head = if status < 400 {
                Status::Ok
            } else {
                Status::HttpError
            };
            check.http_status = Some(status);
            return check;
        }
    }
    check.tls = match code {
        Some(28) => Status::Timeout,
        Some(35) => Status::TlsError,
        Some(51 | 58 | 60 | 77 | 82 | 83 | 90 | 91) => Status::CertificateError,
        Some(1 | 2 | 4) => Status::ToolUnavailable,
        Some(6 | 7) => Status::NetworkError,
        _ => Status::Indeterminate,
    };
    check.http_head = Status::Skipped;
    check
}

fn https_probe(endpoint: Endpoint, addr: SocketAddr, budget: Duration) -> HttpsCheck {
    let Some(path) = curl_path() else {
        return HttpsCheck::unavailable(Status::ToolUnavailable);
    };
    let started = Instant::now();
    let mut command = Command::new(&path);
    if let Some(directory) = path.parent() {
        command.current_dir(directory);
    }
    command
        .args(curl_args(endpoint, addr, budget))
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    for variable in [
        "SSLKEYLOGFILE",
        "QLOGDIR",
        "CURL_CA_BUNDLE",
        "SSL_CERT_FILE",
        "SSL_CERT_DIR",
        "CURL_SSL_BACKEND",
    ] {
        command.env_remove(variable);
    }
    let Ok(mut child) = command.spawn() else {
        return HttpsCheck::unavailable(Status::ToolUnavailable);
    };
    let elapsed = || started.elapsed().as_millis().min(u128::from(u64::MAX)) as u64;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                let mut output = Vec::new();
                if let Some(stdout) = child.stdout.take() {
                    if stdout.take(16).read_to_end(&mut output).is_err() {
                        return classify_https(None, &[], elapsed());
                    }
                }
                return classify_https(status.code(), &output, elapsed());
            }
            Ok(None) if started.elapsed() < budget + Duration::from_millis(250) => {
                thread::sleep(Duration::from_millis(10));
            }
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return classify_https(Some(28), &[], elapsed());
            }
        }
    }
}

fn probe_endpoint(endpoint: Endpoint, budget: Duration, https: bool) -> EndpointReport {
    let (system_resolution, addrs) = resolve(endpoint, budget);
    let family = |ipv6| {
        if system_resolution.status != Status::Ok {
            return Check::skipped(Status::Skipped);
        }
        connect_family(&addrs, ipv6, budget, |addr, timeout| {
            TcpStream::connect_timeout(addr, timeout).map(drop)
        })
    };
    let tcp_ipv4 = family(false);
    let tcp_ipv6 = family(true);
    let probe = |ipv6| {
        if !https {
            return HttpsCheck::unavailable(Status::NotTested);
        }
        if system_resolution.status != Status::Ok {
            return HttpsCheck::unavailable(Status::Skipped);
        }
        match addrs.iter().find(|addr| addr.is_ipv6() == ipv6) {
            Some(addr) => https_probe(endpoint, *addr, budget),
            None => HttpsCheck::unavailable(Status::NoAddressForFamily),
        }
    };
    let https_ipv4 = probe(false);
    let https_ipv6 = probe(true);
    EndpointReport {
        endpoint,
        system_resolution,
        tcp_ipv4,
        tcp_ipv6,
        https_ipv4,
        https_ipv6,
        http_api: Check::skipped(Status::NotTested),
        quic: Check::skipped(Status::NotTested),
        user_function: Check::skipped(Status::NotTested),
    }
}

pub fn run(endpoints: &[Endpoint], budget: Duration, version: &'static str, https: bool) -> Report {
    let started = Instant::now();
    let started_unix_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        .min(u128::from(u64::MAX)) as u64;
    let endpoints: Vec<_> = endpoints
        .iter()
        .copied()
        .map(|endpoint| probe_endpoint(endpoint, budget, https))
        .collect();
    let all_endpoints_tcp_reachable = !endpoints.is_empty()
        && endpoints.iter().all(|e| {
            e.system_resolution.status == Status::Ok
                && (e.tcp_ipv4.status == Status::Ok || e.tcp_ipv6.status == Status::Ok)
        });
    let all_endpoints_https_responded = https.then(|| {
        !endpoints.is_empty()
            && endpoints
                .iter()
                .all(|e| e.https_ipv4.http_status.is_some() || e.https_ipv6.http_status.is_some())
    });
    Report {
        schema_version: 2,
        version,
        network_profile: if https { HTTPS_PROFILE } else { PROFILE },
        started_unix_ms,
        timeout_ms: budget.as_millis() as u64,
        elapsed_ms: started.elapsed().as_millis().min(u128::from(u64::MAX)) as u64,
        driver_loaded_by_probe: false,
        strategy_changed: false,
        all_endpoints_tcp_reachable,
        all_endpoints_https_responded,
        https_enabled: https,
        service_functionality_verified: false,
        endpoints,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn https_classification_is_conservative() {
        let ok = classify_https(Some(0), b"204", 20);
        assert_eq!(ok.tls, Status::Ok);
        assert_eq!(ok.http_head, Status::Ok);
        assert_eq!(ok.http_status, Some(204));
        let forbidden = classify_https(Some(0), b"403", 20);
        assert_eq!(forbidden.tls, Status::Ok);
        assert_eq!(forbidden.http_head, Status::HttpError);
        assert_eq!(forbidden.http_status, Some(403));
        assert_eq!(
            classify_https(Some(60), b"200", 20).tls,
            Status::CertificateError
        );
        assert_eq!(classify_https(Some(35), b"000", 20).tls, Status::TlsError);
        assert_eq!(classify_https(Some(28), b"000", 20).tls, Status::Timeout);
        assert_eq!(
            classify_https(Some(0), b"000", 20).tls,
            Status::Indeterminate
        );
        assert_eq!(classify_https(Some(0), b"200extra", 20).http_status, None);
    }

    #[test]
    fn https_arguments_are_fixed_and_no_redirects_or_insecure_mode() {
        let endpoint = endpoints("discord").unwrap()[0];
        let args = curl_args(
            endpoint,
            "[2606:4700::1]:443".parse().unwrap(),
            Duration::from_millis(500),
        );
        assert_eq!(args[0], "--disable");
        assert!(args.contains(&"--head".to_string()));
        assert!(args.contains(&"discord.com:443:[2606:4700::1]".to_string()));
        assert!(args.contains(&"https://discord.com:443/".to_string()));
        assert!(!args.contains(&"--insecure".to_string()));
        assert!(!args.contains(&"--location".to_string()));
        assert!(!https_enabled(None).unwrap());
        assert!(https_enabled(Some("on")).unwrap());
        assert!(https_enabled(Some("true")).is_err());
    }

    #[test]
    fn presets_are_closed_and_timeout_is_bounded() {
        assert_eq!(endpoints("all").unwrap().len(), 6);
        for service in ["youtube", "discord", "telegram"] {
            let selected = endpoints(service).unwrap();
            assert_eq!(selected.len(), 2);
            assert!(selected
                .iter()
                .all(|e| e.service == service && e.port == 443));
        }
        assert!(endpoints("example.org").is_err());
        assert!(timeout(Some("0")).is_err());
        assert!(timeout(Some("5001")).is_err());
        assert_eq!(timeout(None).unwrap(), Duration::from_secs(2));
    }

    #[test]
    fn resolution_candidates_are_bounded_deduplicated_and_nonlocal() {
        let values = [
            "127.0.0.1:443",
            "10.0.0.1:443",
            "[::1]:443",
            "[fc00::1]:443",
            "[::ffff:127.0.0.1]:443",
            "192.0.2.1:443",
            "[2001:db8::1]:443",
            "8.8.8.8:443",
            "8.8.8.8:443",
            "[2606:4700::1]:443",
        ];
        let selected = select_addresses(values.into_iter().map(|s| s.parse().unwrap()));
        assert_eq!(selected.len(), 2);
        assert!(selected[0].is_ipv4());
        assert!(selected[1].is_ipv6());
    }

    #[test]
    fn tcp_family_limits_and_error_classification() {
        let addresses = [
            "8.8.8.8:443".parse().unwrap(),
            "8.8.4.4:443".parse().unwrap(),
            "1.1.1.1:443".parse().unwrap(),
        ];
        let budget = Duration::from_secs(1);
        let check = connect_family(&addresses, false, budget, |_, _| {
            Err(io::Error::from(io::ErrorKind::ConnectionRefused))
        });
        assert_eq!(check.status, Status::Refused);
        assert_eq!(check.attempts, 2);
        let check = connect_family(&addresses, true, budget, |_, _| {
            panic!("must not connect to a different address family")
        });
        assert_eq!(check.status, Status::NoAddressForFamily);
        assert_eq!(check.attempts, 0);
        let check = connect_family(&addresses, false, budget, |_, _| Ok(()));
        assert_eq!(check.status, Status::Ok);
        assert_eq!(check.attempts, 1);
        assert_eq!(
            classify_error(&io::Error::from(io::ErrorKind::TimedOut)),
            Status::Timeout
        );
    }

    #[test]
    fn loopback_tcp_connect_without_payload() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let result = connect_family(&[addr], false, Duration::from_secs(2), |addr, limit| {
            TcpStream::connect_timeout(addr, limit).map(drop)
        });
        assert_eq!(result.status, Status::Ok);
        let (mut peer, _) = listener.accept().unwrap();
        peer.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
        let mut byte = [0];
        assert_eq!(io::Read::read(&mut peer, &mut byte).unwrap(), 0);
    }
}

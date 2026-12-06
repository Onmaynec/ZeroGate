//! Управление конфигурацией, потоками и прозрачным сетевым циклом.
#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    net::IpAddr,
    path::Path,
    time::{Duration, Instant},
};
use zerogate_packet::{parse, FlowKey, MAX_PACKET_SIZE};
use zerogate_platform::{BackendError, Mode, PacketBackend, Received};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RunMode {
    Observe,
    Passthrough,
}
impl From<RunMode> for Mode {
    fn from(m: RunMode) -> Self {
        match m {
            RunMode::Observe => Self::Observe,
            RunMode::Passthrough => Self::Passthrough,
        }
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Transport {
    Tcp,
    Udp,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub schema_version: u32,
    pub target: IpAddr,
    pub port: u16,
    pub transport: Transport,
    pub mode: RunMode,
    pub seconds: u32,
    pub max_flows: usize,
    pub flow_timeout_seconds: u32,
}
impl Config {
    pub fn new(
        target: IpAddr,
        port: u16,
        transport: Transport,
        mode: RunMode,
        seconds: u32,
    ) -> Self {
        Self {
            schema_version: 1,
            target,
            port,
            transport,
            mode,
            seconds,
            max_flows: 1024,
            flow_timeout_seconds: 60,
        }
    }
    pub fn load(path: &Path) -> Result<Self, String> {
        use std::io::Read;
        let file = std::fs::File::open(path)
            .map_err(|e| format!("Не удалось открыть конфигурацию: {e}"))?;
        let mut bytes = Vec::new();
        file.take(65_537)
            .read_to_end(&mut bytes)
            .map_err(|e| format!("Ошибка чтения конфигурации: {e}"))?;
        if bytes.len() > 65_536 {
            return Err("Конфигурация больше 64 КиБ".into());
        }
        let text = std::str::from_utf8(&bytes).map_err(|_| "Конфигурация должна быть UTF-8")?;
        let config: Self = toml::from_str(text).map_err(|e| format!("Ошибка TOML: {e}"))?;
        config.validate()?;
        Ok(config)
    }
    pub fn validate(&self) -> Result<(), String> {
        if self.schema_version != 1 {
            return Err("Неподдерживаемая версия конфигурации".into());
        }
        let special = match self.target {
            IpAddr::V4(a) => {
                a.is_unspecified()
                    || a.is_loopback()
                    || a.is_multicast()
                    || a.is_broadcast()
                    || a.is_link_local()
            }
            IpAddr::V6(a) => {
                a.is_unspecified()
                    || a.is_loopback()
                    || a.is_multicast()
                    || a.is_unicast_link_local()
                    || a.to_ipv4_mapped().is_some()
            }
        };
        if special {
            return Err("Служебные, loopback и multicast адреса запрещены".into());
        }
        if self.port == 0 {
            return Err("Порт должен быть в диапазоне 1–65535".into());
        }
        if !(1..=3600).contains(&self.seconds) {
            return Err("Время работы: 1–3600 секунд".into());
        }
        if !(1..=4096).contains(&self.max_flows) {
            return Err("max_flows: 1–4096".into());
        }
        if !(1..=3600).contains(&self.flow_timeout_seconds) {
            return Err("flow_timeout_seconds: 1–3600".into());
        }
        Ok(())
    }
    /// Фильтр формируется только из типизированных значений; произвольные выражения запрещены.
    pub fn filter(&self) -> Result<String, String> {
        self.validate()?;
        let (family, field) = match self.target {
            IpAddr::V4(_) => ("ip", "ip.DstAddr"),
            IpAddr::V6(_) => ("ipv6", "ipv6.DstAddr"),
        };
        let (proto, port) = match self.transport {
            Transport::Tcp => ("tcp", "tcp.DstPort"),
            Transport::Udp => ("udp", "udp.DstPort"),
        };
        Ok(format!("outbound and !loopback and !impostor and {family} and {proto} and {field} == {} and {port} == {}",self.target,self.port))
    }
}

#[derive(Debug)]
pub struct FlowTracker {
    entries: HashMap<FlowKey, Instant>,
    max: usize,
    ttl: Duration,
    last_cleanup: Instant,
}
impl FlowTracker {
    pub fn new(max: usize, ttl: Duration, now: Instant) -> Self {
        Self {
            entries: HashMap::with_capacity(max.min(4096)),
            max: max.min(4096),
            ttl,
            last_cleanup: now,
        }
    }
    pub fn len(&self) -> usize {
        self.entries.len()
    }
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
    pub fn prune(&mut self, now: Instant) {
        self.entries
            .retain(|_, last| now.saturating_duration_since(*last) < self.ttl);
        self.last_cleanup = now;
    }
    /// При заполнении таблицы новые потоки не вытесняют действующие; они всё равно передаются.
    pub fn record(&mut self, key: FlowKey, finished: bool, now: Instant) -> bool {
        if now.saturating_duration_since(self.last_cleanup) >= Duration::from_secs(1) {
            self.prune(now);
        }
        if finished {
            self.entries.remove(&key);
            return true;
        }
        if let Some(last) = self.entries.get_mut(&key) {
            *last = now;
            return true;
        }
        if self.entries.len() >= self.max {
            return false;
        }
        self.entries.insert(key, now);
        true
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Stats {
    pub packets: u64,
    pub bytes: u64,
    pub forwarded: u64,
    pub parsed: u64,
    pub unparsed: u64,
    pub flow_limit_hits: u64,
    pub active_flows: usize,
}

/// Прозрачная передача выполняется ДО разбора: ошибка парсера не уничтожает пакет.
/// Проверка остановки backend происходит и при отсутствии пакетов.
pub fn pump<B: PacketBackend>(
    backend: &mut B,
    config: &Config,
    mut stop: impl FnMut() -> bool,
) -> Result<Stats, BackendError> {
    config.validate().map_err(BackendError)?;
    let mut buffer = vec![0; MAX_PACKET_SIZE];
    let started = Instant::now();
    let duration = Duration::from_secs(config.seconds.into());
    let mut flows = FlowTracker::new(
        config.max_flows,
        Duration::from_secs(config.flow_timeout_seconds.into()),
        started,
    );
    let mut stats = Stats::default();
    let mut draining = false;
    let result = (|| {
        loop {
            if !draining && (stop() || started.elapsed() >= duration) {
                backend.stop_receiving()?;
                draining = true;
            }
            match backend.receive(&mut buffer)? {
                Received::End => break,
                Received::Timeout => {
                    flows.prune(Instant::now());
                    if draining {
                        return Err(BackendError(
                            "Backend не завершил приём после остановки".into(),
                        ));
                    }
                }
                Received::Packet(len) => {
                    if len == 0 || len > buffer.len() {
                        return Err(BackendError("Некорректная длина пакета backend".into()));
                    }
                    let packet = &buffer[..len];
                    if config.mode == RunMode::Passthrough {
                        backend.forward(packet)?;
                        stats.forwarded = stats.forwarded.saturating_add(1);
                    }
                    stats.packets = stats.packets.saturating_add(1);
                    stats.bytes = stats.bytes.saturating_add(len as u64);
                    match parse(packet) {
                        Ok(info) => {
                            stats.parsed = stats.parsed.saturating_add(1);
                            if !flows.record(info.flow, info.finished, Instant::now()) {
                                stats.flow_limit_hits = stats.flow_limit_hits.saturating_add(1);
                            }
                        }
                        Err(_) => stats.unparsed = stats.unparsed.saturating_add(1),
                    }
                }
            }
        }
        Ok(())
    })();
    if result.is_err() {
        let _ = backend.stop_receiving();
    }
    result?;
    flows.prune(Instant::now());
    stats.active_flows = flows.len();
    Ok(stats)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;
    use zerogate_packet::Transport as PTransport;
    struct Fake {
        input: VecDeque<Vec<u8>>,
        sent: Vec<Vec<u8>>,
        stopped: bool,
        fail: bool,
    }
    impl PacketBackend for Fake {
        fn receive(&mut self, b: &mut [u8]) -> Result<Received, BackendError> {
            if let Some(p) = self.input.pop_front() {
                b[..p.len()].copy_from_slice(&p);
                Ok(Received::Packet(p.len()))
            } else {
                Ok(Received::End)
            }
        }
        fn forward(&mut self, p: &[u8]) -> Result<(), BackendError> {
            if self.fail {
                return Err(BackendError("send".into()));
            }
            self.sent.push(p.to_vec());
            Ok(())
        }
        fn stop_receiving(&mut self) -> Result<(), BackendError> {
            self.stopped = true;
            Ok(())
        }
    }
    fn config(mode: RunMode) -> Config {
        Config::new("192.0.2.1".parse().unwrap(), 443, Transport::Tcp, mode, 10)
    }
    fn fake() -> Fake {
        Fake {
            input: VecDeque::from([vec![0xff, 1], vec![0x45]]),
            sent: vec![],
            stopped: false,
            fail: false,
        }
    }
    #[test]
    fn exact_filter() {
        let c = config(RunMode::Observe);
        assert_eq!(c.filter().unwrap(),"outbound and !loopback and !impostor and ip and tcp and ip.DstAddr == 192.0.2.1 and tcp.DstPort == 443");
    }
    #[test]
    fn ipv6_filter() {
        let c = Config::new(
            "2001:db8::1".parse().unwrap(),
            53,
            Transport::Udp,
            RunMode::Observe,
            10,
        );
        assert!(c
            .filter()
            .unwrap()
            .contains("ipv6.DstAddr == 2001:db8::1 and udp.DstPort == 53"));
    }
    #[test]
    fn rejects_special_targets_and_limits() {
        let mut c = config(RunMode::Observe);
        for a in [
            "127.0.0.1",
            "::1",
            "224.0.0.1",
            "::ffff:192.0.2.1",
            "169.254.1.1",
        ] {
            c.target = a.parse().unwrap();
            assert!(c.validate().is_err());
        }
        c = config(RunMode::Observe);
        c.max_flows = 4097;
        assert!(c.validate().is_err());
    }
    #[test]
    fn observe_never_injects() {
        let mut m = fake();
        let s = pump(&mut m, &config(RunMode::Observe), || false).unwrap();
        assert_eq!(s.packets, 2);
        assert_eq!(s.unparsed, 2);
        assert!(m.sent.is_empty());
    }
    #[test]
    fn passthrough_bytes_even_on_bad_parse() {
        let mut m = fake();
        let s = pump(&mut m, &config(RunMode::Passthrough), || false).unwrap();
        assert_eq!(s.forwarded, 2);
        assert_eq!(m.sent, vec![vec![0xff, 1], vec![0x45]]);
    }
    #[test]
    fn stop_drains() {
        let mut m = fake();
        let s = pump(&mut m, &config(RunMode::Passthrough), || true).unwrap();
        assert!(m.stopped);
        assert_eq!(s.forwarded, 2);
    }
    #[test]
    fn forwarding_error_stops() {
        let mut m = fake();
        m.fail = true;
        assert!(pump(&mut m, &config(RunMode::Passthrough), || false).is_err());
        assert!(m.stopped);
    }
    #[test]
    fn bounded_flow_tracker() {
        let t = Instant::now();
        let mut f = FlowTracker::new(1, Duration::from_secs(1), t);
        let a = FlowKey {
            source: "192.0.2.2".parse().unwrap(),
            destination: "192.0.2.1".parse().unwrap(),
            source_port: 1000,
            destination_port: 443,
            transport: PTransport::Tcp,
        };
        let b = FlowKey {
            source_port: 1001,
            ..a
        };
        assert!(f.record(a, false, t));
        assert!(!f.record(b, false, t));
        assert!(f.record(b, false, t + Duration::from_secs(2)));
        assert!(f.record(b, true, t + Duration::from_secs(2)));
        assert!(f.is_empty());
    }
    #[test]
    fn unknown_config_field() {
        let x="schema_version=1\ntarget='192.0.2.1'\nport=443\ntransport='tcp'\nmode='observe'\nseconds=10\nmax_flows=10\nflow_timeout_seconds=60\nextra=true";
        assert!(toml::from_str::<Config>(x).is_err());
    }
}

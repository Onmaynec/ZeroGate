//! Управление конфигурацией, потоками и прозрачным сетевым циклом.
#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};
use std::{
    collections::{HashMap, HashSet},
    net::IpAddr,
    path::Path,
    time::{Duration, Instant},
};
use zerogate_packet::{parse, FlowKey, MAX_PACKET_SIZE};
use zerogate_platform::{
    normalize_executable_path, BackendError, Mode, PacketBackend, PacketDirection, ProcessIdentity,
    Received,
};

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
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Transport {
    Tcp,
    Udp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ScopeTarget {
    pub target: IpAddr,
    pub port: u16,
    pub transport: Transport,
}

impl ScopeTarget {
    fn validate(&self) -> Result<(), String> {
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
        Ok(())
    }
    fn matches(self, key: FlowKey) -> bool {
        self.target == key.destination
            && self.port == key.destination_port
            && matches!(
                (self.transport, key.transport),
                (Transport::Tcp, zerogate_packet::Transport::Tcp)
                    | (Transport::Udp, zerogate_packet::Transport::Udp)
            )
    }
    fn clause(self, inbound: bool) -> String {
        let family = match self.target {
            IpAddr::V4(_) => "ip",
            IpAddr::V6(_) => "ipv6",
        };
        let proto = match self.transport {
            Transport::Tcp => "tcp",
            Transport::Udp => "udp",
        };
        let side = if inbound { "Src" } else { "Dst" };
        format!(
            "{family} and {proto} and {family}.{side}Addr == {} and {proto}.{side}Port == {}",
            self.target, self.port
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ApplicationTarget {
    /// Полный абсолютный Windows-путь к EXE; basename и wildcard запрещены.
    pub executable: String,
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
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub additional_targets: Vec<ScopeTarget>,
    /// Диагностика начального TCP-префикса в оперативной памяти.
    #[serde(default)]
    pub tcp_reassembly: bool,
    /// Read-only, explicitly opted-in coverage of both directions (FR-008).
    #[serde(default, skip_serializing_if = "is_false")]
    pub bidirectional_observe: bool,
    /// Opt-in read-only TCP SOCKET evidence; never changes attribution.
    #[serde(default)]
    pub socket_evidence: bool,
    /// Opt-in independent IPv4 TCP owner-table research (diagnostic only).
    #[serde(default)]
    pub independent_evidence: bool,
    /// Пустой список сохраняет прежний режим без app-фильтра.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub applications: Vec<ApplicationTarget>,
}
fn is_false(value: &bool) -> bool {
    !*value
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
            additional_targets: Vec::new(),
            tcp_reassembly: false,
            bidirectional_observe: false,
            socket_evidence: false,
            independent_evidence: false,
            applications: Vec::new(),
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
        if self.additional_targets.len() >= 16 {
            return Err("Не более 16 целей".into());
        }
        if self.applications.len() > 32 {
            return Err("Не более 32 приложений в allowlist".into());
        }
        self.compile_application_scope()?;
        if self.bidirectional_observe
            && (self.mode != RunMode::Observe
                || !self.applications.is_empty()
                || self.targets().any(|t| {
                    t.port != 53 && (t.port != 443 || t.transport != Transport::Udp)
                }))
        {
            return Err(
                "bidirectional_observe requires Observe, no application scope, and DNS/53 or UDP/443 targets"
                    .into(),
            );
        }
        if self.socket_evidence
            && (self.applications.is_empty()
                || !self.targets().any(|t| t.transport == Transport::Tcp))
        {
            return Err("socket_evidence requires an application scope and a TCP target".into());
        }
        if self.independent_evidence
            && (self.applications.is_empty()
                || self
                    .targets()
                    .any(|t| !t.target.is_ipv4() || t.transport != Transport::Tcp))
        {
            return Err("independent_evidence requires app scope and only IPv4 TCP targets".into());
        }
        let mut seen = HashSet::new();
        for target in self.targets() {
            target.validate()?;
            if !seen.insert(target) {
                return Err("Повтор сетевой цели".into());
            }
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
    pub fn targets(&self) -> impl Iterator<Item = ScopeTarget> + '_ {
        std::iter::once(ScopeTarget {
            target: self.target,
            port: self.port,
            transport: self.transport,
        })
        .chain(self.additional_targets.iter().copied())
    }
    pub fn matches_flow(&self, key: FlowKey) -> bool {
        self.targets().any(|t| t.matches(key))
    }
    fn matches_inbound_flow(&self, key: FlowKey) -> bool {
        self.matches_flow(FlowKey {
            source: key.destination,
            destination: key.source,
            source_port: key.destination_port,
            destination_port: key.source_port,
            transport: key.transport,
        })
    }

    pub fn capture_visibility(&self) -> &'static str {
        if self.bidirectional_observe {
            "bidirectional_partial"
        } else {
            "outbound_only"
        }
    }

    fn compile_application_scope(&self) -> Result<HashSet<String>, String> {
        if self.applications.len() > 32 {
            return Err("Не более 32 приложений в allowlist".into());
        }
        let mut paths = HashSet::with_capacity(self.applications.len());
        for app in &self.applications {
            let normalized = normalize_executable_path(&app.executable)?;
            if !paths.insert(normalized) {
                return Err(
                    "Повтор приложения в allowlist (пути сравниваются без учёта регистра)".into(),
                );
            }
        }
        Ok(paths)
    }

    pub fn matches_application(&self, identity: &ProcessIdentity) -> bool {
        self.compile_application_scope()
            .is_ok_and(|scope| application_matches(&scope, identity))
    }
    /// FLOW-layer filter: ограничивает сбор process metadata портами/протоколами
    /// выбранных сетевых целей. Точный IP дополнительно проверяется в user mode.
    pub fn flow_filter(&self) -> Result<String, String> {
        self.validate()?;
        let mut pairs = HashSet::new();
        for target in self.targets() {
            let protocol = match target.transport {
                Transport::Tcp => 6,
                Transport::Udp => 17,
            };
            pairs.insert((target.port, protocol));
        }
        let mut pairs = pairs.into_iter().collect::<Vec<_>>();
        pairs.sort_unstable();
        let clauses = pairs
            .into_iter()
            .map(|(port, protocol)| format!("(remotePort == {port} and protocol == {protocol})"))
            .collect::<Vec<_>>()
            .join(" or ");
        Ok(format!("({clauses})"))
    }

    /// Metadata-only CONNECT filter, only for explicitly enabled TCP evidence.
    pub fn socket_filter(&self) -> Result<String, String> {
        self.validate()?;
        if !self.socket_evidence {
            return Err("socket_evidence is disabled".into());
        }
        let mut ports = self
            .targets()
            .filter(|target| target.transport == Transport::Tcp)
            .map(|target| target.port)
            .collect::<Vec<_>>();
        ports.sort_unstable();
        ports.dedup();
        let clauses = ports
            .iter()
            .map(|port| format!("remotePort == {port}"))
            .collect::<Vec<_>>()
            .join(" or ");
        Ok(format!(
            "event == CONNECT and outbound and !loopback and protocol == 6 and ({clauses})"
        ))
    }

    /// Каждая цель — неделимая тройка IP, порт и транспорт.
    pub fn filter(&self) -> Result<String, String> {
        self.validate()?;
        if self.bidirectional_observe {
            let clauses = |inbound| {
                self.targets()
                    .map(|t| format!("({})", t.clause(inbound)))
                    .collect::<Vec<_>>()
                    .join(" or ")
            };
            return Ok(format!(
                "!loopback and !impostor and ((outbound and ({})) or (inbound and ({})))",
                clauses(false),
                clauses(true)
            ));
        }
        let prefix = "outbound and !loopback and !impostor and ";
        if self.additional_targets.is_empty() {
            return Ok(format!(
                "{prefix}{}",
                self.targets().next().unwrap().clause(false)
            ));
        }
        let clauses = self
            .targets()
            .map(|t| format!("({})", t.clause(false)))
            .collect::<Vec<_>>()
            .join(" or ");
        Ok(format!("{prefix}({clauses})"))
    }
}

fn application_matches(scope: &HashSet<String>, identity: &ProcessIdentity) -> bool {
    identity.pid != 0 && identity.created_at != 0 && scope.contains(identity.executable.as_ref())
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

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum StopReason {
    #[default]
    BackendEnded,
    UserRequest,
    DurationElapsed,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct ProtocolStats {
    pub empty: u64,
    pub http_requests: u64,
    pub http_host_present: u64,
    pub tls_client_hellos: u64,
    pub tls_sni_present: u64,
    pub tls_ech_present: u64,
    pub dns_queries: u64,
    pub dns_responses: u64,
    pub dns_errors: u64,
    pub dns_truncated: u64,
    pub quic_candidates: u64,
    pub quic_initial: u64,
    pub quic_zero_rtt: u64,
    pub quic_handshake: u64,
    pub quic_retry: u64,
    pub quic_version_negotiation: u64,
    pub incomplete: u64,
    pub malformed: u64,
    pub unknown: u64,
}
impl ProtocolStats {
    fn record(&mut self, o: zerogate_protocol::Observation) {
        use zerogate_protocol::Observation::*;
        fn inc(n: &mut u64) {
            *n = n.saturating_add(1);
        }
        match o {
            Empty => inc(&mut self.empty),
            HttpRequest { host } => {
                inc(&mut self.http_requests);
                if host {
                    inc(&mut self.http_host_present);
                }
            }
            TlsClientHello { sni, ech } => {
                inc(&mut self.tls_client_hellos);
                if sni {
                    inc(&mut self.tls_sni_present);
                }
                if ech {
                    inc(&mut self.tls_ech_present);
                }
            }
            DnsQuery => inc(&mut self.dns_queries),
            DnsResponse { rcode, truncated } => {
                inc(&mut self.dns_responses);
                if rcode != 0 {
                    inc(&mut self.dns_errors);
                }
                if truncated {
                    inc(&mut self.dns_truncated);
                }
            }
            QuicInitial => {
                inc(&mut self.quic_candidates);
                inc(&mut self.quic_initial);
            }
            QuicZeroRtt => {
                inc(&mut self.quic_candidates);
                inc(&mut self.quic_zero_rtt);
            }
            QuicHandshake => {
                inc(&mut self.quic_candidates);
                inc(&mut self.quic_handshake);
            }
            QuicRetry => {
                inc(&mut self.quic_candidates);
                inc(&mut self.quic_retry);
            }
            QuicVersionNegotiation => {
                inc(&mut self.quic_candidates);
                inc(&mut self.quic_version_negotiation);
            }
            Incomplete => inc(&mut self.incomplete),
            Malformed => inc(&mut self.malformed),
            Unknown => inc(&mut self.unknown),
        }
    }
}

/// Aggregate FLOW collector diagnostics; no PIDs, addresses or executable paths.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct FlowDiagnostics {
    pub received: u64,
    pub rejected_address: u64,
    pub outside_scope: u64,
    pub established: u64,
    pub deleted: u64,
    pub snapshot_failed: u64,
    pub snapshot_clock_failed: u64,
    pub snapshot_pid_zero: u64,
    pub snapshot_open_failed: u64,
    pub snapshot_times_failed: u64,
    pub snapshot_creation_invalid: u64,
    pub snapshot_path_failed: u64,
    pub snapshot_path_query_failed: u64,
    pub snapshot_path_query_access_denied: u64,
    pub snapshot_path_query_other_error: u64,
    pub snapshot_path_query_first_error: Option<u32>,
    pub snapshot_path_query_multiple_errors: bool,
    pub snapshot_path_length_invalid: u64,
    pub snapshot_path_utf16_invalid: u64,
    pub snapshot_path_validation_failed: u64,
    pub snapshot_path_system_label: u64,
    pub established_pid4: u64,
    pub failed_pid4: u64,
    pub inserted_pid4: u64,
    pub inserted_pid4_failed: u64,
    pub parent_none: u64,
    pub parent_self: u64,
    pub parent_observed: u64,
    pub child_observed: u64,
    pub parent_shared: u64,
    pub parent_unobserved: u64,
    pub additional_snapshot_failed: u64,
    pub additional_pid4: u64,
    pub additional_parent_linked: u64,
    pub duplicate_endpoint: u64,
    pub conflicting_endpoint: u64,
    pub additional_endpoint: u64,
    pub lookup_known: u64,
    pub lookup_missing: u64,
    pub lookup_unknown_owner: u64,
    pub lookup_ambiguous: u64,
    pub lookup_overflow: u64,
    pub lookup_invalid_endpoint: u64,
    pub lookup_pid4_only: u64,
    pub lookup_pid4_mixed_verified: u64,
    pub lookup_pid4_mixed_other: u64,
    pub lookup_unavailable: u64,
    pub table_rejected: u64,
    pub delete_miss: u64,
    pub receive_error: Option<u32>,
    pub socket_agree: u64,
    pub socket_conflict: u64,
    pub socket_missing: u64,
    pub socket_unverified: u64,
    pub socket_later_than_flow: u64,
    pub socket_unavailable: u64,
    pub evidence_corroborated: u64,
    pub evidence_mixed_candidate_corroborated: u64,
    pub evidence_disagreement: u64,
    pub evidence_independent_only: u64,
    pub evidence_flow_only: u64,
    pub evidence_no_evidence: u64,
    pub evidence_unresolved_conflict: u64,
    pub evidence_independent_unavailable: u64,
    pub evidence_flow_unavailable: u64,
    pub independent_known: u64,
    pub independent_missing: u64,
    pub independent_unverified: u64,
    pub independent_conflict: u64,
    pub independent_unavailable: u64,
    pub independent_not_ready: u64,
    pub independent_sample_failed: u64,
    pub independent_sample_expired: u64,
    pub independent_lock_busy: u64,
    pub independent_worker_unavailable: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct SocketDiagnostics {
    pub received: u64,
    pub rejected_address: u64,
    pub outside_scope: u64,
    pub connect: u64,
    pub snapshot_failed: u64,
    pub record_rejected: u64,
    pub receive_error: Option<u32>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct IndependentDiagnostics {
    pub samples: u64,
    pub successful_samples: u64,
    pub failed_samples: u64,
    pub scoped_rows: u64,
    pub snapshot_failed: u64,
    pub rejected_samples: u64,
    pub last_api_error: Option<u32>,
    pub worker_failed: bool,
    pub nonempty_samples: u64,
    pub empty_samples: u64,
    pub expired_samples: u64,
    pub collection_total_us: u64,
    pub collection_max_us: u64,
    pub sampler_elapsed_ms: u64,
}

/// Captured packets are directional observations, never full sessions.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct DirectionalStats {
    pub outbound_packets: u64,
    pub inbound_packets: u64,
    pub unknown_direction_packets: u64,
    pub inbound_protocols: ProtocolStats,
    pub inbound_reassembly: Option<zerogate_stream::StreamStats>,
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
    pub out_of_scope: u64,
    pub application_scope_enabled: bool,
    pub app_scope_matched: u64,
    pub app_scope_excluded: u64,
    pub app_scope_unknown: u64,
    pub flow_diagnostics: Option<FlowDiagnostics>,
    pub socket_diagnostics: Option<SocketDiagnostics>,
    pub independent_diagnostics: Option<IndependentDiagnostics>,
    pub protocols: ProtocolStats,
    pub stop_reason: StopReason,
    pub drain_packets: u64,
    pub reassembly: Option<zerogate_stream::StreamStats>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub directional: Option<DirectionalStats>,
}

/// Прозрачная передача выполняется ДО разбора: ошибка парсера не уничтожает пакет.
/// Проверка остановки backend происходит и при отсутствии пакетов.
pub fn pump<B: PacketBackend>(
    backend: &mut B,
    config: &Config,
    mut stop: impl FnMut() -> bool,
) -> Result<Stats, BackendError> {
    config.validate().map_err(BackendError)?;
    let application_scope = config.compile_application_scope().map_err(BackendError)?;
    let mut buffer = vec![0; MAX_PACKET_SIZE];
    let started = Instant::now();
    let duration = Duration::from_secs(config.seconds.into());
    let mut flows = FlowTracker::new(
        config.max_flows,
        Duration::from_secs(config.flow_timeout_seconds.into()),
        started,
    );
    let mut streams = config.tcp_reassembly.then(|| {
        zerogate_stream::StreamTable::new(
            config.max_flows,
            Duration::from_secs(config.flow_timeout_seconds.into()),
            started,
        )
    });
    // Use independent directional prefix tables: a SYN/sequence in one
    // direction must never anchor or extend the opposite direction.
    let mut inbound_streams = (config.bidirectional_observe && config.tcp_reassembly).then(|| {
        zerogate_stream::StreamTable::new(
            config.max_flows,
            Duration::from_secs(config.flow_timeout_seconds.into()),
            started,
        )
    });
    let mut stats = Stats {
        directional: config.bidirectional_observe.then(DirectionalStats::default),
        application_scope_enabled: !application_scope.is_empty(),
        ..Stats::default()
    };
    let mut drain_started: Option<Instant> = None;
    let result = (|| {
        loop {
            if drain_started.is_none() {
                let reason = if stop() {
                    Some(StopReason::UserRequest)
                } else if started.elapsed() >= duration {
                    Some(StopReason::DurationElapsed)
                } else {
                    None
                };
                if let Some(reason) = reason {
                    backend.stop_receiving()?;
                    stats.stop_reason = reason;
                    drain_started = Some(Instant::now());
                }
            }
            if drain_started.is_some_and(|t| t.elapsed() >= Duration::from_secs(2)) {
                return Err(BackendError(
                    "Превышено время завершения очереди backend".into(),
                ));
            }
            match backend.receive(&mut buffer)? {
                Received::End => break,
                Received::Timeout => {
                    flows.prune(Instant::now());
                    if let Some(streams) = streams.as_mut() {
                        streams.prune(Instant::now());
                    }
                    if let Some(streams) = inbound_streams.as_mut() {
                        streams.prune(Instant::now());
                    }
                    if drain_started.is_some() {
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
                    if drain_started.is_some() {
                        stats.drain_packets = stats.drain_packets.saturating_add(1);
                        if stats.drain_packets > 1024 {
                            return Err(BackendError(
                                "Превышен лимит завершения очереди backend".into(),
                            ));
                        }
                    }
                    stats.packets = stats.packets.saturating_add(1);
                    stats.bytes = stats.bytes.saturating_add(len as u64);
                    let inbound = if let Some(directional) = stats.directional.as_mut() {
                        match backend.packet_direction() {
                            PacketDirection::Outbound => {
                                directional.outbound_packets =
                                    directional.outbound_packets.saturating_add(1);
                                false
                            }
                            PacketDirection::Inbound => {
                                directional.inbound_packets =
                                    directional.inbound_packets.saturating_add(1);
                                true
                            }
                            PacketDirection::Unknown => {
                                directional.unknown_direction_packets =
                                    directional.unknown_direction_packets.saturating_add(1);
                                continue;
                            }
                        }
                    } else {
                        false
                    };
                    match parse(packet) {
                        Ok(info) => {
                            stats.parsed = stats.parsed.saturating_add(1);
                            if inbound {
                                if !config.matches_inbound_flow(info.flow) {
                                    stats.out_of_scope = stats.out_of_scope.saturating_add(1);
                                    continue;
                                }
                                if let Some(directional) = stats.directional.as_mut() {
                                    directional
                                        .inbound_protocols
                                        .record(zerogate_protocol::inspect(&info, packet));
                                }
                                if let Some(streams) = inbound_streams.as_mut() {
                                    streams.observe(&info, packet, Instant::now());
                                }
                                // Outbound process/flow and legacy protocol metrics
                                // must never be populated with an inbound packet.
                                continue;
                            }
                            if !config.matches_flow(info.flow) {
                                stats.out_of_scope = stats.out_of_scope.saturating_add(1);
                                continue;
                            }
                            if !application_scope.is_empty() {
                                match backend.process_identity(info.flow) {
                                    Some(identity)
                                        if application_matches(&application_scope, &identity) =>
                                    {
                                        stats.app_scope_matched =
                                            stats.app_scope_matched.saturating_add(1);
                                    }
                                    Some(_) => {
                                        stats.app_scope_excluded =
                                            stats.app_scope_excluded.saturating_add(1);
                                        continue;
                                    }
                                    None => {
                                        stats.app_scope_unknown =
                                            stats.app_scope_unknown.saturating_add(1);
                                        continue;
                                    }
                                }
                            }
                            stats
                                .protocols
                                .record(zerogate_protocol::inspect(&info, packet));
                            if let Some(streams) = streams.as_mut() {
                                streams.observe(&info, packet, Instant::now());
                            }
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
    if let Some(mut streams) = streams {
        streams.prune(Instant::now());
        stats.reassembly = Some(streams.stats());
    }
    if let (Some(mut streams), Some(directional)) = (inbound_streams, stats.directional.as_mut()) {
        streams.prune(Instant::now());
        directional.inbound_reassembly = Some(streams.stats());
    }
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
        identity: Option<ProcessIdentity>,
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
        fn process_identity(&mut self, _flow: FlowKey) -> Option<ProcessIdentity> {
            self.identity.clone()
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
            identity: None,
        }
    }
    #[test]
    fn application_scope_requires_absolute_exact_executable_paths() {
        let mut c = config(RunMode::Observe);
        c.applications.push(ApplicationTarget {
            executable: r"C:\Program Files\Browser\browser.exe".into(),
        });
        c.validate().unwrap();
        let matching = ProcessIdentity {
            pid: 42,
            created_at: 100,
            executable: normalize_executable_path(r"c:\program files\browser\BROWSER.EXE")
                .unwrap()
                .into(),
        };
        assert!(c.matches_application(&matching));
        let other = ProcessIdentity {
            executable: normalize_executable_path(r"C:\Program Files\Browser\helper.exe")
                .unwrap()
                .into(),
            ..matching.clone()
        };
        assert!(!c.matches_application(&other));
        assert!(normalize_executable_path("browser.exe").is_err());
        c.applications.push(ApplicationTarget {
            executable: r"c:\PROGRAM FILES\BROWSER\browser.exe".into(),
        });
        assert!(c.validate().is_err());
    }

    #[test]
    fn application_scope_never_uses_stale_or_invalid_allowlist() {
        let mut c = Config::new(
            "192.0.2.1".parse().unwrap(),
            443,
            Transport::Tcp,
            RunMode::Observe,
            1,
        );
        let first = ProcessIdentity {
            pid: 10,
            created_at: 100,
            executable: r"c:\apps\first.exe".into(),
        };
        c.applications.push(ApplicationTarget {
            executable: r"C:\Apps\First.exe".into(),
        });
        let path = std::env::temp_dir().join(format!(
            "zerogate-allowlist-regression-{}.toml",
            std::process::id()
        ));
        std::fs::write(&path, toml::to_string(&c).unwrap()).unwrap();
        let loaded = Config::load(&path);
        std::fs::remove_file(&path).unwrap();
        let mut loaded = loaded.unwrap();
        assert!(loaded.matches_application(&first));
        loaded.applications[0].executable = r"C:\Apps\Second.exe".into();
        assert!(!loaded.matches_application(&first));
        loaded.applications[0].executable = r"C:\Apps\First.exe".into();
        loaded.applications.push(ApplicationTarget {
            executable: "invalid.exe".into(),
        });
        assert!(!loaded.matches_application(&first));
    }

    #[test]
    fn application_scope_fails_open_for_unknown_or_unselected_processes() {
        let mut c = config(RunMode::Passthrough);
        c.applications.push(ApplicationTarget {
            executable: r"C:\Apps\selected.exe".into(),
        });
        let packet = http_packet(443);
        let mut m = fake();
        m.input = VecDeque::from([packet.clone()]);
        m.identity = Some(ProcessIdentity {
            pid: 100,
            created_at: 1,
            executable: normalize_executable_path(r"C:\Apps\other.exe")
                .unwrap()
                .into(),
        });
        let stats = pump(&mut m, &c, || false).unwrap();
        assert_eq!(stats.forwarded, 1);
        assert_eq!(m.sent, vec![packet.clone()]);
        assert_eq!(stats.app_scope_excluded, 1);
        assert_eq!(stats.app_scope_matched, 0);
        assert_eq!(stats.protocols.http_requests, 0);

        let mut m = fake();
        m.input = VecDeque::from([packet.clone()]);
        let stats = pump(&mut m, &c, || false).unwrap();
        assert_eq!(stats.forwarded, 1);
        assert_eq!(m.sent, vec![packet]);
        assert_eq!(stats.app_scope_unknown, 1);
        assert_eq!(stats.protocols.http_requests, 0);
    }

    #[test]
    fn selected_application_is_the_only_one_included_in_protocol_metrics() {
        let mut c = config(RunMode::Observe);
        c.applications.push(ApplicationTarget {
            executable: r"C:\Apps\browser.exe".into(),
        });
        let mut m = fake();
        m.input = VecDeque::from([http_packet(443)]);
        m.identity = Some(ProcessIdentity {
            pid: 101,
            created_at: 200,
            executable: normalize_executable_path(r"c:\apps\BROWSER.exe")
                .unwrap()
                .into(),
        });
        let stats = pump(&mut m, &c, || false).unwrap();
        assert!(stats.application_scope_enabled);
        assert_eq!(stats.app_scope_matched, 1);
        assert_eq!(stats.app_scope_excluded, 0);
        assert_eq!(stats.app_scope_unknown, 0);
        assert_eq!(stats.protocols.http_requests, 1);
    }

    #[test]
    fn exact_filter() {
        let c = config(RunMode::Observe);
        assert_eq!(c.filter().unwrap(),"outbound and !loopback and !impostor and ip and tcp and ip.DstAddr == 192.0.2.1 and tcp.DstPort == 443");
    }
    #[test]
    fn independent_evidence_is_opt_in_and_limited_to_ipv4_tcp() {
        let mut c = config(RunMode::Observe);
        assert!(!c.independent_evidence);
        c.independent_evidence = true;
        assert!(c.validate().is_err());
        c.applications.push(ApplicationTarget {
            executable: r"C:\Apps\One.exe".into(),
        });
        c.target = "192.0.2.1".parse().unwrap();
        c.transport = Transport::Tcp;
        assert!(c.validate().is_ok());
        c.target = "2001:db8::1".parse().unwrap();
        assert!(c.validate().is_err());
        c.target = "192.0.2.1".parse().unwrap();
        c.transport = Transport::Udp;
        assert!(c.validate().is_err());
    }

    #[test]
    fn socket_evidence_is_opt_in_and_requires_tcp_application_scope() {
        let mut c = config(RunMode::Observe);
        assert!(!c.socket_evidence);
        assert!(c.socket_filter().is_err());
        c.socket_evidence = true;
        assert!(c.validate().is_err());
        c.applications.push(ApplicationTarget {
            executable: r"C:\Apps\One.exe".into(),
        });
        c.transport = Transport::Tcp;
        assert!(c.validate().is_ok());
        assert_eq!(
            c.socket_filter().unwrap(),
            format!("event == CONNECT and outbound and !loopback and protocol == 6 and (remotePort == {})", c.port)
        );
        c.transport = Transport::Udp;
        assert!(c.validate().is_err());
    }

    #[test]
    fn flow_filter_is_limited_to_selected_remote_ports_and_protocols() {
        let mut c = config(RunMode::Observe);
        c.additional_targets.push(ScopeTarget {
            target: "2001:db8::1".parse().unwrap(),
            port: 53,
            transport: Transport::Udp,
        });
        assert_eq!(
            c.flow_filter().unwrap(),
            "((remotePort == 53 and protocol == 17) or (remotePort == 443 and protocol == 6))"
        );
    }

    #[test]
    fn exact_multi_target_filter_and_no_cross_product() {
        let mut c = config(RunMode::Observe);
        c.additional_targets.push(ScopeTarget {
            target: "2001:db8::1".parse().unwrap(),
            port: 53,
            transport: Transport::Udp,
        });
        assert_eq!(c.filter().unwrap(), "outbound and !loopback and !impostor and ((ip and tcp and ip.DstAddr == 192.0.2.1 and tcp.DstPort == 443) or (ipv6 and udp and ipv6.DstAddr == 2001:db8::1 and udp.DstPort == 53))");
        let flow = FlowKey {
            source: "192.0.2.2".parse().unwrap(),
            destination: c.target,
            source_port: 1000,
            destination_port: 443,
            transport: PTransport::Tcp,
        };
        assert!(c.matches_flow(flow));
        assert!(!c.matches_flow(FlowKey {
            destination_port: 53,
            ..flow
        }));
        assert!(!c.matches_flow(FlowKey {
            transport: PTransport::Udp,
            ..flow
        }));
        assert!(c.matches_flow(FlowKey {
            destination: "2001:db8::1".parse().unwrap(),
            destination_port: 53,
            transport: PTransport::Udp,
            ..flow
        }));
    }
    #[test]
    fn scope_rejects_duplicate_and_limit() {
        let mut c = config(RunMode::Observe);
        let duplicate = c.targets().next().unwrap();
        c.additional_targets.push(duplicate);
        assert!(c.validate().is_err());
        c.additional_targets = (1..=16)
            .map(|p| ScopeTarget {
                target: c.target,
                port: p,
                transport: Transport::Tcp,
            })
            .collect();
        assert!(c.validate().is_err());
    }
    fn http_packet(port: u16) -> Vec<u8> {
        let body = b"GET / HTTP/1.1\r\nHost: example.org\r\n\r\n";
        let mut p = vec![0u8; 40];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&((40 + body.len()) as u16).to_be_bytes());
        p[9] = 6;
        p[12..16].copy_from_slice(&[192, 0, 2, 2]);
        p[16..20].copy_from_slice(&[192, 0, 2, 1]);
        p[20..22].copy_from_slice(&1234u16.to_be_bytes());
        p[22..24].copy_from_slice(&port.to_be_bytes());
        p[32] = 0x50;
        p.extend(body);
        p
    }
    fn dns_packet(flags: u16) -> Vec<u8> {
        let mut dns = vec![0x12, 0x34];
        dns.extend(flags.to_be_bytes());
        dns.extend([0, 1, 0, 0, 0, 0, 0, 0]);
        dns.extend([7]);
        dns.extend(b"example");
        dns.extend([3]);
        dns.extend(b"com");
        dns.extend([0, 0, 1, 0, 1]);
        let mut packet = vec![0; 28 + dns.len()];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&((28 + dns.len()) as u16).to_be_bytes());
        packet[9] = 17;
        packet[12..16].copy_from_slice(&[192, 0, 2, 2]);
        packet[16..20].copy_from_slice(&[192, 0, 2, 1]);
        packet[20..22].copy_from_slice(&53000u16.to_be_bytes());
        packet[22..24].copy_from_slice(&53u16.to_be_bytes());
        packet[24..26].copy_from_slice(&((8 + dns.len()) as u16).to_be_bytes());
        packet[28..].copy_from_slice(&dns);
        packet
    }

    struct DirectionalFake {
        input: VecDeque<(PacketDirection, Vec<u8>)>,
        direction: PacketDirection,
    }

    impl PacketBackend for DirectionalFake {
        fn receive(&mut self, buffer: &mut [u8]) -> Result<Received, BackendError> {
            if let Some((direction, packet)) = self.input.pop_front() {
                self.direction = direction;
                buffer[..packet.len()].copy_from_slice(&packet);
                Ok(Received::Packet(packet.len()))
            } else {
                Ok(Received::End)
            }
        }

        fn packet_direction(&self) -> PacketDirection {
            self.direction
        }

        fn forward(&mut self, _: &[u8]) -> Result<(), BackendError> {
            panic!("bidirectional observation must never reinject")
        }

        fn stop_receiving(&mut self) -> Result<(), BackendError> {
            Ok(())
        }
    }

    fn directional_packet(
        ipv6: bool,
        tcp: bool,
        inbound: bool,
        flags: u8,
        sequence: u32,
        payload: &[u8],
    ) -> Vec<u8> {
        let ip_len = if ipv6 { 40 } else { 20 };
        let transport_len = if tcp { 20 } else { 8 };
        let mut packet = vec![0; ip_len + transport_len + payload.len()];
        let protocol = if tcp { 6 } else { 17 };
        if ipv6 {
            packet[0] = 0x60;
            packet[4..6].copy_from_slice(&((transport_len + payload.len()) as u16).to_be_bytes());
            packet[6] = protocol;
            let remote = "2001:db8::1".parse::<std::net::Ipv6Addr>().unwrap();
            let local = "2001:db8::2".parse::<std::net::Ipv6Addr>().unwrap();
            let (src, dst) = if inbound {
                (remote, local)
            } else {
                (local, remote)
            };
            packet[8..24].copy_from_slice(&src.octets());
            packet[24..40].copy_from_slice(&dst.octets());
        } else {
            packet[0] = 0x45;
            let total = packet.len() as u16;
            packet[2..4].copy_from_slice(&total.to_be_bytes());
            packet[9] = protocol;
            let remote = [192, 0, 2, 1];
            let local = [192, 0, 2, 2];
            let (src, dst) = if inbound {
                (remote, local)
            } else {
                (local, remote)
            };
            packet[12..16].copy_from_slice(&src);
            packet[16..20].copy_from_slice(&dst);
        }
        let (src, dst) = if inbound {
            (53u16, 53000u16)
        } else {
            (53000u16, 53u16)
        };
        packet[ip_len..ip_len + 2].copy_from_slice(&src.to_be_bytes());
        packet[ip_len + 2..ip_len + 4].copy_from_slice(&dst.to_be_bytes());
        if tcp {
            packet[ip_len + 4..ip_len + 8].copy_from_slice(&sequence.to_be_bytes());
            packet[ip_len + 12] = 0x50;
            packet[ip_len + 13] = flags;
        } else {
            packet[ip_len + 4..ip_len + 6]
                .copy_from_slice(&((transport_len + payload.len()) as u16).to_be_bytes());
        }
        packet[ip_len + transport_len..].copy_from_slice(payload);
        packet
    }

    #[test]
    fn bidirectional_filter_is_opt_in_read_only_and_exact() {
        let mut c = Config::new(
            "192.0.2.1".parse().unwrap(),
            53,
            Transport::Tcp,
            RunMode::Observe,
            10,
        );
        c.additional_targets.push(ScopeTarget {
            target: "2001:db8::1".parse().unwrap(),
            port: 443,
            transport: Transport::Udp,
        });
        assert_eq!(c.capture_visibility(), "outbound_only");
        c.bidirectional_observe = true;
        assert_eq!(c.capture_visibility(), "bidirectional_partial");
        let filter = c.filter().unwrap();
        assert!(filter.contains("outbound and"));
        assert!(filter.contains("inbound and"));
        assert!(filter.contains("ip.SrcAddr == 192.0.2.1 and tcp.SrcPort == 53"));
        assert!(filter.contains("ipv6.DstAddr == 2001:db8::1 and udp.DstPort == 443"));
        assert!(filter.contains("!loopback and !impostor"));
        c.mode = RunMode::Passthrough;
        assert!(c.validate().is_err());
        c.mode = RunMode::Observe;
        c.applications.push(ApplicationTarget {
            executable: r"C:\Apps\fixture.exe".into(),
        });
        assert!(c.validate().is_err());
        c.applications.clear();
        c.port = 853;
        assert!(c.validate().is_err());
    }

    #[test]
    fn bidirectional_dns_udp_keeps_ipv4_ipv6_directions_separate() {
        use PacketDirection::{Inbound, Outbound, Unknown};
        let query = dns_packet(0x0100);
        let response = dns_packet(0x8180);
        for ipv6 in [false, true] {
            let target = if ipv6 { "2001:db8::1" } else { "192.0.2.1" };
            let mut c = Config::new(
                target.parse().unwrap(),
                53,
                Transport::Udp,
                RunMode::Observe,
                10,
            );
            c.bidirectional_observe = true;
            let out = directional_packet(ipv6, false, false, 0, 0, &query[28..]);
            let inc = directional_packet(ipv6, false, true, 0, 0, &response[28..]);
            let mut m = DirectionalFake {
                input: VecDeque::from([
                    (Outbound, out.clone()),
                    (Inbound, inc.clone()),
                    (Unknown, inc),
                    (Inbound, out), // wrong remote source, even with inbound metadata
                ]),
                direction: Unknown,
            };
            let stats = pump(&mut m, &c, || false).unwrap();
            assert_eq!(stats.forwarded, 0);
            assert_eq!(stats.out_of_scope, 1);
            assert_eq!(stats.protocols.dns_queries, 1);
            assert_eq!(stats.protocols.dns_responses, 0);
            let d = stats.directional.unwrap();
            assert_eq!(d.outbound_packets, 1);
            assert_eq!(d.inbound_packets, 2);
            assert_eq!(d.unknown_direction_packets, 1);
            assert_eq!(d.inbound_protocols.dns_responses, 1);
            assert_eq!(d.inbound_protocols.dns_queries, 0);
        }
    }

    #[test]
    fn bidirectional_quic_long_headers_are_directional() {
        use PacketDirection::{Inbound, Outbound, Unknown};
        let initial = [0xc0, 0, 0, 0, 1, 0, 0, 0, 1, 0x01];
        for ipv6 in [false, true] {
            let target = if ipv6 { "2001:db8::1" } else { "192.0.2.1" };
            let mut c = Config::new(
                target.parse().unwrap(),
                443,
                Transport::Udp,
                RunMode::Observe,
                10,
            );
            c.bidirectional_observe = true;
            let mut out = directional_packet(ipv6, false, false, 0, 0, &initial);
            let mut inc = directional_packet(ipv6, false, true, 0, 0, &initial);
            let offset = if ipv6 { 40 } else { 20 };
            out[offset + 2..offset + 4].copy_from_slice(&443u16.to_be_bytes());
            inc[offset..offset + 2].copy_from_slice(&443u16.to_be_bytes());
            let mut m = DirectionalFake {
                input: VecDeque::from([(Outbound, out), (Inbound, inc)]),
                direction: Unknown,
            };
            let stats = pump(&mut m, &c, || false).unwrap();
            assert_eq!(stats.protocols.quic_initial, 1);
            assert_eq!(
                stats.directional.unwrap().inbound_protocols.quic_initial,
                1
            );
        }
    }

    #[test]
    fn bidirectional_dns_tcp_anchors_and_counts_each_direction_independently() {
        use PacketDirection::{Inbound, Outbound, Unknown};
        let frame = |flags| {
            let udp = dns_packet(flags);
            let data = &udp[28..];
            let mut frame = (data.len() as u16).to_be_bytes().to_vec();
            frame.extend_from_slice(data);
            frame
        };
        let query = frame(0x0100);
        let response = frame(0x8180);
        for ipv6 in [false, true] {
            let target = if ipv6 { "2001:db8::1" } else { "192.0.2.1" };
            let mut c = Config::new(
                target.parse().unwrap(),
                53,
                Transport::Tcp,
                RunMode::Observe,
                10,
            );
            c.bidirectional_observe = true;
            c.tcp_reassembly = true;
            let out = |flags, seq, bytes: &[u8]| {
                (
                    Outbound,
                    directional_packet(ipv6, true, false, flags, seq, bytes),
                )
            };
            let incoming = |flags, seq, bytes: &[u8]| {
                (
                    Inbound,
                    directional_packet(ipv6, true, true, flags, seq, bytes),
                )
            };
            let mut m = DirectionalFake {
                input: VecDeque::from([
                    out(2, 9, &[]),
                    incoming(16, 10, &response), // unanchored; must not count
                    incoming(18, 19, &[]), // SYN+ACK anchors inbound sequence space
                    out(16, 10, &query),
                    incoming(16, 20, &response[..1]),
                    incoming(16, 21, &response[1..]),
                    incoming(16, 20, &response), // retransmission
                ]),
                direction: Unknown,
            };
            let stats = pump(&mut m, &c, || false).unwrap();
            let outbound = stats.reassembly.unwrap();
            assert_eq!(outbound.dns_tcp_queries, 1);
            assert_eq!(outbound.dns_tcp_responses, 0);
            let inbound = stats.directional.unwrap().inbound_reassembly.unwrap();
            assert_eq!(inbound.unanchored_packets, 1);
            assert_eq!(inbound.dns_tcp_queries, 0);
            assert_eq!(inbound.dns_tcp_responses, 1);
        }
    }

    #[test]
    fn protocol_metrics_only_inside_scope() {
        let mut m = fake();
        m.input = VecDeque::from([http_packet(443), http_packet(80)]);
        let original = m.input.clone();
        let stats = pump(&mut m, &config(RunMode::Passthrough), || false).unwrap();
        assert_eq!(stats.forwarded, 2);
        assert_eq!(m.sent, Vec::from(original));
        assert_eq!(stats.parsed, 2);
        assert_eq!(stats.out_of_scope, 1);
        assert_eq!(stats.protocols.http_requests, 1);
        assert_eq!(stats.protocols.http_host_present, 1);
        assert_eq!(stats.active_flows, 1);
        assert_eq!(stats.stop_reason, StopReason::BackendEnded);
    }
    #[test]
    fn quic_metrics_keep_aggregate_and_type_breakdown() {
        let mut stats = ProtocolStats::default();
        stats.record(zerogate_protocol::Observation::QuicInitial);
        stats.record(zerogate_protocol::Observation::QuicRetry);
        stats.record(zerogate_protocol::Observation::QuicVersionNegotiation);
        assert_eq!(stats.quic_candidates, 3);
        assert_eq!(stats.quic_initial, 1);
        assert_eq!(stats.quic_retry, 1);
        assert_eq!(stats.quic_version_negotiation, 1);
        assert_eq!(stats.quic_zero_rtt, 0);
        assert_eq!(stats.quic_handshake, 0);
    }

    #[test]
    fn dns_metrics_and_udp_flow_tracking_are_scoped() {
        let mut c = Config::new(
            "192.0.2.1".parse().unwrap(),
            53,
            Transport::Udp,
            RunMode::Observe,
            10,
        );
        let mut m = fake();
        m.input = VecDeque::from([
            dns_packet(0x0100),
            dns_packet(0x8183),
            dns_packet(0x8380),
            http_packet(443),
        ]);
        let s = pump(&mut m, &c, || false).unwrap();
        assert_eq!(s.protocols.dns_queries, 1);
        assert_eq!(s.protocols.dns_responses, 2);
        assert_eq!(s.protocols.dns_errors, 1);
        assert_eq!(s.protocols.dns_truncated, 1);
        assert_eq!(s.out_of_scope, 1);
        assert_eq!(s.active_flows, 1);
        assert_eq!(s.protocols.quic_candidates, 0);
        c.mode = RunMode::Passthrough;
        let mut m = fake();
        m.input = VecDeque::from([dns_packet(0x0100)]);
        let s = pump(&mut m, &c, || false).unwrap();
        assert_eq!(s.forwarded, 1);
        assert_eq!(m.sent, vec![dns_packet(0x0100)]);
    }

    #[test]
    fn reassembly_is_opt_in_and_does_not_change_forwarded_packets() {
        fn fragment(port: u16, seq: u32, flags: u8, data: &[u8]) -> Vec<u8> {
            let mut p = http_packet(port);
            p.truncate(40);
            p[2..4].copy_from_slice(&((40 + data.len()) as u16).to_be_bytes());
            p[24..28].copy_from_slice(&seq.to_be_bytes());
            p[33] = flags;
            p.extend(data);
            p
        }
        let text = b"GET / HTTP/1.1\r\nHost: example.org\r\n\r\n";
        let packets = vec![
            fragment(443, 9, 2, b""),
            fragment(443, 13, 16, &text[3..]),
            fragment(443, 10, 16, &text[..3]),
            fragment(80, 9, 2, b""),
            fragment(80, 10, 16, text),
        ];
        for enabled in [false, true] {
            let mut c = config(RunMode::Passthrough);
            c.tcp_reassembly = enabled;
            let mut m = fake();
            m.input = VecDeque::from(packets.clone());
            let s = pump(&mut m, &c, || false).unwrap();
            assert_eq!(m.sent, packets);
            assert_eq!(s.out_of_scope, 2);
            assert_eq!(s.protocols.http_requests, 0);
            if enabled {
                let r = s.reassembly.unwrap();
                assert_eq!(r.http_requests, 1);
                assert_eq!(r.anchored, 1);
            } else {
                assert!(s.reassembly.is_none());
            }
        }
    }
    #[test]
    fn drain_limit_stops_overactive_backend() {
        let mut m = fake();
        m.input = std::iter::repeat_n(vec![0xff], 1026).collect();
        let err = pump(&mut m, &config(RunMode::Passthrough), || true).unwrap_err();
        assert!(err.0.contains("лимит"));
        assert!(m.stopped);
        assert_eq!(m.sent.len(), 1025);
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
        assert_eq!(s.stop_reason, StopReason::UserRequest);
        assert_eq!(s.drain_packets, 2);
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

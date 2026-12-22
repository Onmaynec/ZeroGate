//! Контракты сетевого backend и безопасная корреляция процессов с сетевыми потоками.
#![forbid(unsafe_code)]

use std::{
    collections::HashMap,
    fmt,
    sync::Arc,
    time::{Duration, Instant},
};
use zerogate_packet::FlowKey;

mod independent_evidence;
pub use independent_evidence::{
    compare_independent, EvidenceVerdict, IndependentObservation, IndependentSnapshot,
};
mod socket_evidence;
pub use socket_evidence::{SocketComparison, SocketEvidenceTable};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Observe,
    Passthrough,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PacketDirection {
    Outbound,
    Inbound,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Received {
    Packet(usize),
    Timeout,
    End,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackendError(pub String);

impl fmt::Display for BackendError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for BackendError {}

/// Минимальный снимок владельца потока. Путь нормализован и не пишется в метрики.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessIdentity {
    pub pid: u32,
    /// Windows FILETIME creation timestamp (100 ns ticks since 1601-01-01 UTC).
    pub created_at: u64,
    pub executable: Arc<str>,
}

/// Нормализует абсолютный Windows-путь к EXE без обращения к файловой системе.
/// Имя файла без полного пути намеренно не принимается.
pub fn normalize_executable_path(value: &str) -> Result<String, String> {
    let value = value.trim();
    if value.is_empty() || value.len() > 1024 || value.chars().any(char::is_control) {
        return Err(
            "Путь приложения пустой, слишком длинный или содержит управляющие символы".into(),
        );
    }
    let mut path = value.replace('/', "\\");
    if path.to_ascii_lowercase().starts_with(r"\\?\unc\") {
        path = format!(r"\\{}", &path[8..]);
    } else if path.starts_with(r"\\?\") {
        path = path[4..].to_owned();
    }
    if path.len() > 1024 || path.contains('*') || path.contains('?') {
        return Err("Маски и wildcard в пути приложения запрещены".into());
    }

    let bytes = path.as_bytes();
    let drive =
        bytes.len() >= 4 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' && bytes[2] == b'\\';
    let unc = path.starts_with(r"\\") && !path.starts_with(r"\\.\");
    if !drive && !unc {
        return Err(
            "Нужен абсолютный Windows-путь к EXE (C:\\... или \\\\server\\share\\...)".into(),
        );
    }

    let parts: Vec<&str> = if drive {
        path[3..].split('\\').collect()
    } else {
        path[2..].split('\\').collect()
    };
    if parts.len() < if drive { 1 } else { 3 }
        || parts.iter().any(|part| {
            part.is_empty()
                || *part == "."
                || *part == ".."
                || part.ends_with(' ')
                || part.ends_with('.')
                || part.contains(':')
        })
    {
        return Err("Путь приложения содержит недопустимый компонент".into());
    }
    if !path.to_ascii_lowercase().ends_with(".exe") {
        return Err("Область приложения должна указывать на полный путь к .exe".into());
    }
    Ok(path.to_lowercase())
}

#[derive(Debug, Clone)]
struct EndpointOwner {
    identity: Option<ProcessIdentity>,
    parent_id: Option<u64>,
    unresolved_pid4: bool,
}

#[derive(Debug)]
struct FlowGroup {
    owners: HashMap<u64, EndpointOwner>,
    overflow: bool,
    invalid_endpoint: bool,
    created_at: Instant,
}

/// Outcome of a single establishment observation. Conflicting evidence never wins.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EstablishOutcome {
    Inserted,
    AdditionalEndpoint,
    Duplicate,
    Conflict,
    Rejected,
}

/// Observational relationship to already recorded endpoints in the same tuple.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParentRelation {
    None,
    SelfReference,
    ObservedParent,
    ObservedChild,
    SharedParent,
    Unobserved,
}

/// Diagnostic observation only; never authorizes an application identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SystemEvidence {
    None,
    OnlyUnresolvedPid4,
    MixedWithVerified,
    MixedOther,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FlowLookup {
    Known(ProcessIdentity),
    Missing,
    UnknownOwner,
    Ambiguous,
    Overflow,
    InvalidEndpoint,
}

/// Таблица сопоставления 5-tuple -> endpoint -> process identity.
///
/// При повторном использовании tuple старое событие удаления не может удалить
/// новую запись: удаление всегда проверяет EndpointId. Если один tuple одновременно
/// принадлежит нескольким endpoint, lookup требует одинаковую проверенную identity всех владельцев.
/// TTL is an absolute group lifetime; packet lookups and events do not refresh it.
#[derive(Debug)]
pub struct ProcessFlowTable {
    entries: HashMap<FlowKey, FlowGroup>,
    max: usize,
    max_endpoints_per_tuple: usize,
    ttl: Duration,
    last_cleanup: Instant,
}

impl ProcessFlowTable {
    pub fn new(max: usize, ttl: Duration, now: Instant) -> Self {
        let max = max.clamp(1, 4096);
        Self {
            entries: HashMap::with_capacity(max),
            max,
            max_endpoints_per_tuple: 8,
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
            .retain(|_, entry| now.saturating_duration_since(entry.created_at) < self.ttl);
        self.last_cleanup = now;
    }

    fn cleanup_if_due(&mut self, now: Instant) {
        if now.saturating_duration_since(self.last_cleanup) >= Duration::from_secs(1) {
            self.prune(now);
        }
    }

    /// Добавляет FLOW_ESTABLISHED. None identity сохраняет endpoint как неизвестный,
    /// не позволяя случайно приписать tuple другому процессу.
    pub fn established(
        &mut self,
        key: FlowKey,
        endpoint_id: u64,
        identity: Option<ProcessIdentity>,
        now: Instant,
    ) -> bool {
        self.established_detail(key, endpoint_id, identity, now) != EstablishOutcome::Rejected
    }

    pub fn established_detail(
        &mut self,
        key: FlowKey,
        endpoint_id: u64,
        identity: Option<ProcessIdentity>,
        now: Instant,
    ) -> EstablishOutcome {
        self.established_with_parent(key, endpoint_id, 0, identity, now)
    }

    pub fn parent_relation(
        &self,
        key: FlowKey,
        endpoint_id: u64,
        parent_id: u64,
        now: Instant,
    ) -> ParentRelation {
        if endpoint_id != 0 && parent_id == endpoint_id {
            return ParentRelation::SelfReference;
        }
        let group = self
            .entries
            .get(&key)
            .filter(|group| now.saturating_duration_since(group.created_at) < self.ttl);
        if let Some(group) = group {
            if parent_id != 0 && group.owners.contains_key(&parent_id) {
                return ParentRelation::ObservedParent;
            }
            if endpoint_id != 0
                && group
                    .owners
                    .iter()
                    .any(|(&id, owner)| id != endpoint_id && owner.parent_id == Some(endpoint_id))
            {
                return ParentRelation::ObservedChild;
            }
            if parent_id != 0
                && group
                    .owners
                    .iter()
                    .any(|(&id, owner)| id != endpoint_id && owner.parent_id == Some(parent_id))
            {
                return ParentRelation::SharedParent;
            }
        }
        if parent_id == 0 {
            ParentRelation::None
        } else {
            ParentRelation::Unobserved
        }
    }

    pub fn established_with_parent(
        &mut self,
        key: FlowKey,
        endpoint_id: u64,
        parent_id: u64,
        identity: Option<ProcessIdentity>,
        now: Instant,
    ) -> EstablishOutcome {
        self.established_with_evidence(key, endpoint_id, parent_id, identity, false, now)
    }

    pub fn established_with_evidence(
        &mut self,
        key: FlowKey,
        endpoint_id: u64,
        parent_id: u64,
        identity: Option<ProcessIdentity>,
        unresolved_pid4: bool,
        now: Instant,
    ) -> EstablishOutcome {
        self.cleanup_if_due(now);
        let unresolved_pid4 = unresolved_pid4 && identity.is_none();
        let parent_id = (parent_id != 0 && parent_id != endpoint_id).then_some(parent_id);
        // Never revive an expired group's owners on a new establishment.
        if self
            .entries
            .get(&key)
            .is_some_and(|group| now.saturating_duration_since(group.created_at) >= self.ttl)
        {
            self.entries.remove(&key);
        }
        if !self.entries.contains_key(&key) && self.entries.len() >= self.max {
            return EstablishOutcome::Rejected;
        }
        let group = self.entries.entry(key).or_insert_with(|| FlowGroup {
            owners: HashMap::new(),
            overflow: false,
            invalid_endpoint: false,
            created_at: now,
        });
        // A malformed establishment on this tuple must not leave a known
        // owner usable. Endpoint zero cannot be tracked or deleted safely.
        if endpoint_id == 0 {
            group.invalid_endpoint = true;
            return EstablishOutcome::Rejected;
        }
        if let Some(owner) = group.owners.get_mut(&endpoint_id) {
            // Parent metadata is diagnostic only; inconsistent reports are not linked.
            if owner.parent_id != parent_id {
                owner.parent_id = None;
            }
            if owner.identity == identity && owner.unresolved_pid4 == unresolved_pid4 {
                return EstablishOutcome::Duplicate;
            }
            // The same endpoint was observed with inconsistent evidence. Do not
            // let a later event overwrite the conflict until its deletion/expiry.
            owner.identity = None;
            owner.unresolved_pid4 = false;
            return EstablishOutcome::Conflict;
        }
        if group.owners.len() >= self.max_endpoints_per_tuple {
            group.overflow = true;
            return EstablishOutcome::Rejected;
        }
        let outcome = if group.owners.is_empty() {
            EstablishOutcome::Inserted
        } else {
            EstablishOutcome::AdditionalEndpoint
        };
        group.owners.insert(
            endpoint_id,
            EndpointOwner {
                identity,
                parent_id,
                unresolved_pid4,
            },
        );
        outcome
    }

    /// FLOW_DELETED удаляет только тот endpoint, которому принадлежит событие.
    pub fn deleted(&mut self, key: FlowKey, endpoint_id: u64, now: Instant) -> bool {
        self.cleanup_if_due(now);
        if self
            .entries
            .get(&key)
            .is_some_and(|group| now.saturating_duration_since(group.created_at) >= self.ttl)
        {
            self.entries.remove(&key);
            return false;
        }
        let Some(group) = self.entries.get_mut(&key) else {
            return false;
        };
        let removed = group.owners.remove(&endpoint_id).is_some();
        if group.owners.is_empty() && !group.overflow && !group.invalid_endpoint {
            self.entries.remove(&key);
        }
        removed
    }

    /// Return an identity only if every observed endpoint agrees on the full identity.
    pub fn lookup(&mut self, key: FlowKey, now: Instant) -> Option<ProcessIdentity> {
        match self.lookup_detail(key, now) {
            FlowLookup::Known(identity) => Some(identity),
            _ => None,
        }
    }

    pub fn lookup_detail(&mut self, key: FlowKey, now: Instant) -> FlowLookup {
        self.lookup_with_evidence(key, now).0
    }

    pub fn lookup_with_evidence(
        &mut self,
        key: FlowKey,
        now: Instant,
    ) -> (FlowLookup, SystemEvidence) {
        let result = self.lookup_inner(key, now);
        let evidence = match &result {
            FlowLookup::UnknownOwner | FlowLookup::Ambiguous => {
                self.entries
                    .get(&key)
                    .map_or(SystemEvidence::None, |group| {
                        let system = group
                            .owners
                            .values()
                            .filter(|owner| owner.unresolved_pid4)
                            .count();
                        if system == 0 {
                            return SystemEvidence::None;
                        }
                        if system == group.owners.len() {
                            return SystemEvidence::OnlyUnresolvedPid4;
                        }
                        let mut other =
                            group.owners.values().filter(|owner| !owner.unresolved_pid4);
                        match other.next().and_then(|owner| owner.identity.as_ref()) {
                            Some(identity)
                                if other.all(|owner| owner.identity.as_ref() == Some(identity)) =>
                            {
                                SystemEvidence::MixedWithVerified
                            }
                            _ => SystemEvidence::MixedOther,
                        }
                    })
            }
            _ => SystemEvidence::None,
        };
        (result, evidence)
    }

    /// For research only: the candidate does not change the original lookup.
    pub fn lookup_for_research(
        &mut self,
        key: FlowKey,
        now: Instant,
    ) -> (FlowLookup, SystemEvidence, Option<ProcessIdentity>) {
        let (lookup, evidence) = self.lookup_with_evidence(key, now);
        let candidate = if evidence == SystemEvidence::MixedWithVerified {
            self.entries.get(&key).and_then(|group| {
                group
                    .owners
                    .values()
                    .find_map(|owner| {
                        (!owner.unresolved_pid4)
                            .then_some(owner.identity.as_ref())
                            .flatten()
                    })
                    .cloned()
            })
        } else {
            None
        };
        (lookup, evidence, candidate)
    }

    fn lookup_inner(&mut self, key: FlowKey, now: Instant) -> FlowLookup {
        self.cleanup_if_due(now);
        let Some(group) = self.entries.get_mut(&key) else {
            return FlowLookup::Missing;
        };
        // Check this entry's deadline even between periodic prune calls.
        if now.saturating_duration_since(group.created_at) >= self.ttl {
            self.entries.remove(&key);
            return FlowLookup::Missing;
        }
        if group.invalid_endpoint {
            return FlowLookup::InvalidEndpoint;
        }
        if group.overflow {
            return FlowLookup::Overflow;
        }
        let mut owners = group.owners.values();
        let Some(first) = owners.next() else {
            return FlowLookup::Missing;
        };
        if group.owners.len() == 1 {
            return first
                .identity
                .clone()
                .map_or(FlowLookup::UnknownOwner, FlowLookup::Known);
        }
        match &first.identity {
            Some(identity) if owners.all(|owner| owner.identity.as_ref() == Some(identity)) => {
                FlowLookup::Known(identity.clone())
            }
            _ => FlowLookup::Ambiguous,
        }
    }

    pub fn clear(&mut self) {
        self.entries.clear();
    }
}

/// Буфер принадлежит движку; backend обязан вернуть фактическую длину.
pub trait PacketBackend {
    fn receive(&mut self, buffer: &mut [u8]) -> Result<Received, BackendError>;
    /// Direction of the last received NETWORK packet, from backend metadata.
    /// Backends without trusted direction metadata must return Unknown.
    fn packet_direction(&self) -> PacketDirection {
        PacketDirection::Unknown
    }
    /// В режиме passthrough отправляет только последний полученный пакет.
    fn forward(&mut self, packet: &[u8]) -> Result<(), BackendError>;
    /// Возвращает identity только если платформа однозначно сопоставила пакет потоку.
    /// Отсутствие результата всегда трактуется как unknown/fail-open.
    fn process_identity(&mut self, _flow: FlowKey) -> Option<ProcessIdentity> {
        None
    }
    /// Прекращает приём новых пакетов. Повторный вызов допустим.
    fn stop_receiving(&mut self) -> Result<(), BackendError>;
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use zerogate_packet::Transport;

    fn key() -> FlowKey {
        FlowKey {
            source: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)),
            destination: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 20)),
            source_port: 51000,
            destination_port: 443,
            transport: Transport::Tcp,
        }
    }

    fn identity(pid: u32, created_at: u64, executable: &str) -> ProcessIdentity {
        ProcessIdentity {
            pid,
            created_at,
            executable: normalize_executable_path(executable).unwrap().into(),
        }
    }

    #[test]
    fn normalizes_absolute_paths_and_extended_unc_paths() {
        assert_eq!(
            normalize_executable_path(r"c:/Program Files/Browser/Browser.EXE").unwrap(),
            r"c:\program files\browser\browser.exe"
        );
        assert_eq!(
            normalize_executable_path(r"\\?\UNC\server\share\app.exe").unwrap(),
            r"\\server\share\app.exe"
        );
        assert_eq!(
            normalize_executable_path(r"\\?\C:\Tools\app.exe").unwrap(),
            r"c:\tools\app.exe"
        );
    }

    #[test]
    fn rejects_ambiguous_or_non_absolute_application_paths() {
        for path in [
            "browser.exe",
            r"bin\browser.exe",
            r"C:\tools\..\browser.exe",
            r"C:\tools\.\browser.exe",
            r"C:\tools\*.exe",
            r"C:\tools\browser.dll",
            r"\\.\PhysicalDrive0.exe",
            "",
        ] {
            assert!(normalize_executable_path(path).is_err(), "{path}");
        }
    }

    #[test]
    fn exact_tuple_and_endpoint_are_required_for_lookup() {
        let now = Instant::now();
        let mut table = ProcessFlowTable::new(8, Duration::from_secs(60), now);
        let owner = identity(120, 100, r"C:\Apps\browser.exe");
        assert!(table.established(key(), 900, Some(owner.clone()), now));
        assert_eq!(table.lookup(key(), now), Some(owner));
        assert!(table
            .lookup(
                FlowKey {
                    destination_port: 80,
                    ..key()
                },
                now
            )
            .is_none());
        assert!(table.deleted(key(), 900, now));
        assert!(table.is_empty());
    }

    #[test]
    fn late_delete_cannot_remove_reused_tuple_or_pid() {
        let now = Instant::now();
        let mut table = ProcessFlowTable::new(8, Duration::from_secs(60), now);
        let old = identity(120, 100, r"C:\Apps\old.exe");
        let new = identity(120, 200, r"C:\Apps\new.exe");
        assert!(table.established(key(), 900, Some(old), now));
        assert!(table.established(key(), 901, Some(new.clone()), now));
        assert!(table.lookup(key(), now).is_none());
        assert!(table.deleted(key(), 900, now));
        assert_eq!(table.lookup(key(), now), Some(new));
        assert!(!table.deleted(key(), 900, now));
    }

    #[test]
    fn concurrent_same_tuple_is_unknown_until_ambiguous_owner_closes() {
        let now = Instant::now();
        let mut table = ProcessFlowTable::new(8, Duration::from_secs(60), now);
        let first = identity(10, 100, r"C:\Apps\one.exe");
        let second = identity(11, 200, r"C:\Apps\two.exe");
        assert!(table.established(key(), 1, Some(first.clone()), now));
        assert!(table.established(key(), 2, Some(second), now));
        assert!(table.lookup(key(), now).is_none());
        assert!(table.deleted(key(), 2, now));
        assert_eq!(table.lookup(key(), now), Some(first));
    }

    #[test]
    fn unknown_owner_never_falls_back_to_another_endpoint() {
        let now = Instant::now();
        let mut table = ProcessFlowTable::new(8, Duration::from_secs(60), now);
        let owner = identity(10, 100, r"C:\Apps\one.exe");
        assert!(table.established(key(), 1, Some(owner), now));
        assert!(table.established(key(), 2, None, now));
        assert!(table.lookup(key(), now).is_none());
        assert!(table.deleted(key(), 2, now));
        assert!(table.lookup(key(), now).is_some());
    }

    #[test]
    fn identical_verified_endpoints_agree_but_unknown_peer_does_not() {
        let now = Instant::now();
        let mut table = ProcessFlowTable::new(8, Duration::from_secs(60), now);
        let owner = identity(10, 100, r"C:\Apps\one.exe");
        assert_eq!(
            table.established_detail(key(), 1, Some(owner.clone()), now),
            EstablishOutcome::Inserted
        );
        assert_eq!(
            table.established_detail(key(), 1, Some(owner.clone()), now),
            EstablishOutcome::Duplicate
        );
        assert_eq!(
            table.established_detail(key(), 2, Some(owner.clone()), now),
            EstablishOutcome::AdditionalEndpoint
        );
        assert_eq!(table.lookup_detail(key(), now), FlowLookup::Known(owner));
        assert!(table.established(key(), 3, None, now));
        assert_eq!(table.lookup_detail(key(), now), FlowLookup::Ambiguous);
    }

    #[test]
    fn inconsistent_same_endpoint_is_unknown_until_deleted() {
        let now = Instant::now();
        let mut table = ProcessFlowTable::new(8, Duration::from_secs(60), now);
        let owner = identity(10, 100, r"C:\Apps\one.exe");
        assert!(table.established(key(), 1, Some(owner.clone()), now));
        assert_eq!(
            table.established_detail(key(), 1, None, now),
            EstablishOutcome::Conflict
        );
        assert_eq!(table.lookup_detail(key(), now), FlowLookup::UnknownOwner);
        assert_eq!(
            table.established_detail(key(), 1, Some(owner.clone()), now),
            EstablishOutcome::Conflict
        );
        assert_eq!(table.lookup_detail(key(), now), FlowLookup::UnknownOwner);
        assert!(table.deleted(key(), 1, now));
        assert!(table.established(key(), 1, Some(owner.clone()), now));
        assert_eq!(table.lookup_detail(key(), now), FlowLookup::Known(owner));
    }

    #[test]
    fn parent_metadata_never_grants_identity_to_unknown_endpoint() {
        let now = Instant::now();
        let mut table = ProcessFlowTable::new(8, Duration::from_secs(60), now);
        let owner = identity(10, 100, r"C:\Apps\one.exe");
        assert_eq!(
            table.parent_relation(key(), 2, 1, now),
            ParentRelation::Unobserved
        );
        assert_eq!(
            table.established_with_parent(key(), 2, 1, None, now),
            EstablishOutcome::Inserted
        );
        assert_eq!(
            table.parent_relation(key(), 1, 0, now),
            ParentRelation::ObservedChild
        );
        assert_eq!(
            table.parent_relation(key(), 3, 1, now),
            ParentRelation::SharedParent
        );
        assert_eq!(
            table.parent_relation(key(), 4, 4, now),
            ParentRelation::SelfReference
        );
        assert_eq!(
            table.established_with_parent(key(), 1, 0, Some(owner.clone()), now),
            EstablishOutcome::AdditionalEndpoint
        );
        assert_eq!(
            table.parent_relation(key(), 3, 1, now),
            ParentRelation::ObservedParent
        );
        assert_eq!(table.lookup_detail(key(), now), FlowLookup::Ambiguous);
        assert!(table.deleted(key(), 2, now));
        assert_eq!(table.lookup_detail(key(), now), FlowLookup::Known(owner));
    }

    #[test]
    fn expired_parent_group_is_not_reused() {
        let now = Instant::now();
        let later = now + Duration::from_millis(150);
        let mut table = ProcessFlowTable::new(8, Duration::from_millis(100), now);
        assert!(table.established(key(), 1, Some(identity(10, 100, r"C:\a.exe")), now));
        assert_eq!(
            table.parent_relation(key(), 2, 1, later),
            ParentRelation::Unobserved
        );
        assert_eq!(
            table.established_with_parent(key(), 2, 1, None, later),
            EstablishOutcome::Inserted
        );
        assert_eq!(table.lookup_detail(key(), later), FlowLookup::UnknownOwner);
    }

    #[test]
    fn expired_entry_cannot_be_refreshed_between_prunes() {
        let now = Instant::now();
        let mut table = ProcessFlowTable::new(8, Duration::from_millis(100), now);
        assert!(table.established(key(), 1, Some(identity(10, 100, r"C:\a.exe")), now));
        assert_eq!(
            table.lookup_detail(key(), now + Duration::from_millis(150)),
            FlowLookup::Missing
        );
    }

    #[test]
    fn packet_lookups_and_late_deletes_do_not_extend_identity_lifetime() {
        let now = Instant::now();
        let mut table = ProcessFlowTable::new(8, Duration::from_millis(100), now);
        let owner = identity(10, 100, r"C:\a.exe");
        assert!(table.established(key(), 1, Some(owner.clone()), now));
        let later = now + Duration::from_millis(90);
        assert_eq!(table.lookup(key(), later), Some(owner.clone()));
        assert!(!table.deleted(key(), 99, later));
        assert_eq!(
            table.established_detail(key(), 1, Some(owner), later),
            EstablishOutcome::Duplicate
        );
        assert_eq!(
            table.lookup_detail(key(), now + Duration::from_millis(110)),
            FlowLookup::Missing
        );
    }

    #[test]
    fn expired_deletion_does_not_revive_other_owners() {
        let now = Instant::now();
        let mut table = ProcessFlowTable::new(8, Duration::from_millis(100), now);
        let owner = identity(10, 100, r"C:\a.exe");
        assert!(table.established(key(), 1, Some(owner), now));
        assert!(table.established(key(), 2, None, now));
        let later = now + Duration::from_millis(110);
        assert!(!table.deleted(key(), 2, later));
        assert_eq!(table.lookup_detail(key(), later), FlowLookup::Missing);
    }

    #[test]
    fn invalid_endpoint_taints_tuple_until_expiry() {
        let now = Instant::now();
        let mut table = ProcessFlowTable::new(8, Duration::from_millis(100), now);
        let owner = identity(10, 100, r"C:\a.exe");
        assert!(table.established(key(), 1, Some(owner.clone()), now));
        assert!(!table.established(key(), 0, None, now));
        assert_eq!(table.lookup_detail(key(), now), FlowLookup::InvalidEndpoint);
        assert!(table.deleted(key(), 1, now));
        assert!(table.established(key(), 2, Some(owner.clone()), now));
        assert_eq!(table.lookup_detail(key(), now), FlowLookup::InvalidEndpoint);
        let later = now + Duration::from_millis(110);
        assert!(table.established(key(), 3, Some(owner.clone()), later));
        assert_eq!(table.lookup_detail(key(), later), FlowLookup::Known(owner));
    }

    #[test]
    fn invalid_first_endpoint_cannot_be_silently_replaced() {
        let now = Instant::now();
        let mut table = ProcessFlowTable::new(8, Duration::from_secs(60), now);
        assert!(!table.established(key(), 0, None, now));
        assert!(table.established(key(), 1, Some(identity(10, 100, r"C:\a.exe")), now));
        assert_eq!(table.lookup_detail(key(), now), FlowLookup::InvalidEndpoint);
    }

    #[test]
    fn pid4_first_then_verified_owner_remains_unknown() {
        let now = Instant::now();
        let mut table = ProcessFlowTable::new(8, Duration::from_secs(60), now);
        let owner = identity(10, 100, r"C:\Apps\one.exe");
        assert_eq!(
            table.established_with_evidence(key(), 1, 0, None, true, now),
            EstablishOutcome::Inserted
        );
        assert_eq!(
            table.lookup_with_evidence(key(), now),
            (FlowLookup::UnknownOwner, SystemEvidence::OnlyUnresolvedPid4)
        );
        assert_eq!(
            table.established_with_evidence(key(), 2, 99, Some(owner), false, now),
            EstablishOutcome::AdditionalEndpoint
        );
        assert_eq!(
            table.lookup_with_evidence(key(), now),
            (FlowLookup::Ambiguous, SystemEvidence::MixedWithVerified)
        );
        assert!(table.deleted(key(), 2, now));
        assert_eq!(
            table.lookup_with_evidence(key(), now),
            (FlowLookup::UnknownOwner, SystemEvidence::OnlyUnresolvedPid4)
        );
    }

    #[test]
    fn system_evidence_does_not_hide_other_conflicting_owners() {
        let now = Instant::now();
        let mut table = ProcessFlowTable::new(8, Duration::from_secs(60), now);
        assert_eq!(
            table.established_with_evidence(key(), 1, 0, None, true, now),
            EstablishOutcome::Inserted
        );
        assert!(table.established(key(), 2, Some(identity(10, 100, r"C:\a.exe")), now));
        assert!(table.established(key(), 3, Some(identity(11, 100, r"C:\b.exe")), now));
        assert_eq!(
            table.lookup_with_evidence(key(), now),
            (FlowLookup::Ambiguous, SystemEvidence::MixedOther)
        );
        assert!(table.deleted(key(), 3, now));
        assert!(table.established(key(), 4, None, now));
        assert_eq!(
            table.lookup_with_evidence(key(), now),
            (FlowLookup::Ambiguous, SystemEvidence::MixedOther)
        );
    }

    #[test]
    fn conflicting_pid4_evidence_loses_diagnostic_label() {
        let now = Instant::now();
        let mut table = ProcessFlowTable::new(8, Duration::from_secs(60), now);
        table.established_with_evidence(key(), 1, 0, None, true, now);
        assert_eq!(
            table.established_detail(key(), 1, None, now),
            EstablishOutcome::Conflict
        );
        assert_eq!(
            table.lookup_with_evidence(key(), now),
            (FlowLookup::UnknownOwner, SystemEvidence::None)
        );
    }

    #[test]
    fn bounded_table_does_not_evict_active_entries() {
        let now = Instant::now();
        let mut table = ProcessFlowTable::new(1, Duration::from_secs(60), now);
        assert!(table.established(key(), 1, Some(identity(1, 1, r"C:\a.exe")), now));
        let other = FlowKey {
            source: IpAddr::V6(Ipv6Addr::LOCALHOST),
            ..key()
        };
        assert!(!table.established(other, 2, Some(identity(2, 2, r"C:\b.exe")), now));
        assert_eq!(table.lookup(key(), now).unwrap().pid, 1);
    }

    #[test]
    fn overflow_and_expiry_fail_closed() {
        let now = Instant::now();
        let mut table = ProcessFlowTable::new(1, Duration::from_secs(2), now);
        assert!(table.established(key(), 1, Some(identity(1, 1, r"C:\a.exe")), now));
        for endpoint in 2..=10 {
            let _ = table.established(
                key(),
                endpoint,
                Some(identity(endpoint as u32, endpoint, r"C:\b.exe")),
                now,
            );
        }
        assert!(table.lookup(key(), now).is_none());
        table.prune(now + Duration::from_secs(3));
        assert!(table.is_empty());
    }

    #[test]
    fn ipv6_udp_is_a_distinct_flow_key() {
        let now = Instant::now();
        let mut table = ProcessFlowTable::new(8, Duration::from_secs(60), now);
        let key = FlowKey {
            source: IpAddr::V6("2001:db8::1".parse::<Ipv6Addr>().unwrap()),
            destination: IpAddr::V6("2001:db8::2".parse::<Ipv6Addr>().unwrap()),
            source_port: 5353,
            destination_port: 53,
            transport: Transport::Udp,
        };
        assert!(table.established(key, 2, Some(identity(2, 2, r"C:\Apps\dns.exe")), now));
        assert_eq!(table.lookup(key, now).unwrap().pid, 2);
    }
}

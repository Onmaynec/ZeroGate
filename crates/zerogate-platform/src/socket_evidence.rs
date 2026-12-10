//! Bounded, diagnostic-only observations from a separate SOCKET source.
//! A connect observation is not proof of packet ownership or socket liveness.
use crate::ProcessIdentity;
use std::{
    collections::HashMap,
    time::{Duration, Instant},
};
use zerogate_packet::{FlowKey, Transport};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SocketComparison {
    Agree,
    Conflict,
    Missing,
    Unverified,
    LaterThanFlow,
}

#[derive(Debug)]
struct ConnectObservation {
    stamp: i64,
    identity: Option<ProcessIdentity>,
    conflicted: bool,
    observed_at: Instant,
}

#[derive(Debug)]
pub struct SocketEvidenceTable {
    records: HashMap<(FlowKey, u64), ConnectObservation>,
    max: usize,
    ttl: Duration,
    last_cleanup: Instant,
}

impl SocketEvidenceTable {
    pub fn new(max: usize, ttl: Duration, now: Instant) -> Self {
        let max = max.clamp(1, 4096);
        Self {
            records: HashMap::with_capacity(max),
            max,
            ttl,
            last_cleanup: now,
        }
    }

    fn cleanup(&mut self, now: Instant) {
        if now.saturating_duration_since(self.last_cleanup) >= Duration::from_secs(1) {
            self.records
                .retain(|_, value| now.saturating_duration_since(value.observed_at) < self.ttl);
            self.last_cleanup = now;
        }
    }

    pub fn observe_connect(
        &mut self,
        key: FlowKey,
        endpoint: u64,
        stamp: i64,
        identity: Option<ProcessIdentity>,
        now: Instant,
    ) -> bool {
        self.cleanup(now);
        if endpoint == 0
            || stamp <= 0
            || key.transport != Transport::Tcp
            || key.source.is_unspecified()
            || key.destination.is_unspecified()
            || key.source_port == 0
            || key.destination_port == 0
        {
            return false;
        }
        let id = (key, endpoint);
        if self
            .records
            .get(&id)
            .is_some_and(|value| now.saturating_duration_since(value.observed_at) >= self.ttl)
        {
            self.records.remove(&id);
        }
        if let Some(value) = self.records.get_mut(&id) {
            // Reused endpoint or different evidence: never refresh/overwrite a conflict.
            if value.stamp != stamp || value.identity != identity {
                value.conflicted = true;
            }
            return true;
        }
        if self.records.len() >= self.max {
            return false;
        }
        self.records.insert(
            id,
            ConnectObservation {
                stamp,
                identity,
                conflicted: false,
                observed_at: now,
            },
        );
        true
    }

    pub fn compare_flow(
        &mut self,
        key: FlowKey,
        endpoint: u64,
        stamp: i64,
        identity: Option<&ProcessIdentity>,
        now: Instant,
    ) -> SocketComparison {
        self.cleanup(now);
        let id = (key, endpoint);
        if self
            .records
            .get(&id)
            .is_some_and(|value| now.saturating_duration_since(value.observed_at) >= self.ttl)
        {
            self.records.remove(&id);
        }
        let Some(value) = self.records.get(&id) else {
            return SocketComparison::Missing;
        };
        if value.conflicted {
            return SocketComparison::Conflict;
        }
        if value.stamp > stamp {
            return SocketComparison::LaterThanFlow;
        }
        match (value.identity.as_ref(), identity) {
            (Some(socket), Some(flow)) if socket == flow => SocketComparison::Agree,
            (Some(_), Some(_)) => SocketComparison::Conflict,
            _ => SocketComparison::Unverified,
        }
    }

    pub fn clear(&mut self) {
        self.records.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key() -> FlowKey {
        FlowKey {
            source: "192.0.2.1".parse().unwrap(),
            destination: "198.51.100.1".parse().unwrap(),
            source_port: 50000,
            destination_port: 443,
            transport: Transport::Tcp,
        }
    }

    fn identity(pid: u32, created_at: u64) -> ProcessIdentity {
        ProcessIdentity {
            pid,
            created_at,
            executable: "c:\\apps\\example.exe".into(),
        }
    }

    #[test]
    fn exact_endpoint_tuple_time_and_identity_required() {
        let now = Instant::now();
        let mut table = SocketEvidenceTable::new(8, Duration::from_secs(60), now);
        let owner = identity(10, 100);
        assert!(table.observe_connect(key(), 2, 10, Some(owner.clone()), now));
        assert_eq!(
            table.compare_flow(key(), 2, 20, Some(&owner), now),
            SocketComparison::Agree
        );
        assert_eq!(
            table.compare_flow(key(), 1, 20, None, now),
            SocketComparison::Missing
        );
        assert_eq!(
            table.compare_flow(key(), 2, 9, Some(&owner), now),
            SocketComparison::LaterThanFlow
        );
        assert_eq!(
            table.compare_flow(key(), 2, 20, Some(&identity(10, 200)), now),
            SocketComparison::Conflict
        );
        assert_eq!(
            table.compare_flow(key(), 2, 20, None, now),
            SocketComparison::Unverified
        );
        assert_eq!(
            table.compare_flow(
                FlowKey {
                    source_port: 50001,
                    ..key()
                },
                2,
                20,
                Some(&owner),
                now
            ),
            SocketComparison::Missing
        );
    }

    #[test]
    fn duplicate_reuse_capacity_and_expiry_are_conservative() {
        let now = Instant::now();
        let mut table = SocketEvidenceTable::new(1, Duration::from_millis(100), now);
        let owner = identity(10, 100);
        assert!(table.observe_connect(key(), 1, 10, Some(owner.clone()), now));
        let later = now + Duration::from_millis(90);
        assert!(table.observe_connect(key(), 1, 10, Some(owner.clone()), later));
        assert!(!table.observe_connect(key(), 2, 10, None, later));
        assert!(table.observe_connect(key(), 1, 11, Some(owner.clone()), later));
        assert_eq!(
            table.compare_flow(key(), 1, 20, Some(&owner), later),
            SocketComparison::Conflict
        );
        assert_eq!(
            table.compare_flow(key(), 1, 20, Some(&owner), now + Duration::from_millis(110)),
            SocketComparison::Missing
        );
    }

    #[test]
    fn zero_endpoint_and_incomplete_tcp_tuple_are_rejected() {
        let now = Instant::now();
        let mut table = SocketEvidenceTable::new(8, Duration::from_secs(60), now);
        assert!(!table.observe_connect(key(), 0, 10, None, now));
        assert!(!table.observe_connect(
            FlowKey {
                source_port: 0,
                ..key()
            },
            1,
            10,
            None,
            now
        ));
        assert!(!table.observe_connect(
            FlowKey {
                transport: Transport::Udp,
                ..key()
            },
            1,
            10,
            None,
            now
        ));
    }
}

//! Diagnostic comparison of independent connection-owner observations.
//! This module deliberately has no API that authorizes packet processing.
use crate::{FlowLookup, ProcessIdentity, SystemEvidence};
use std::{
    collections::HashMap,
    time::{Duration, Instant},
};
use zerogate_packet::FlowKey;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IndependentObservation {
    Known(ProcessIdentity),
    Missing,
    Unverified,
    Conflict,
    Unavailable,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EvidenceVerdict {
    Corroborated,
    MixedCandidateCorroborated,
    Disagreement,
    IndependentOnly,
    FlowOnly,
    NoEvidence,
    UnresolvedConflict,
    IndependentUnavailable,
    FlowUnavailable,
}

pub fn compare_independent(
    flow: Option<(&FlowLookup, SystemEvidence, Option<&ProcessIdentity>)>,
    independent: &IndependentObservation,
) -> EvidenceVerdict {
    use EvidenceVerdict::*;
    if matches!(independent, IndependentObservation::Unavailable) {
        return IndependentUnavailable;
    }
    let Some((flow, system, candidate)) = flow else {
        return FlowUnavailable;
    };
    if matches!(independent, IndependentObservation::Conflict) {
        return UnresolvedConflict;
    }
    if matches!(flow, FlowLookup::Overflow | FlowLookup::InvalidEndpoint) {
        return UnresolvedConflict;
    }
    match (flow, independent) {
        (FlowLookup::Known(a), IndependentObservation::Known(b)) => {
            if a == b {
                Corroborated
            } else {
                Disagreement
            }
        }
        (FlowLookup::Known(_), _) => FlowOnly,
        (FlowLookup::Ambiguous, IndependentObservation::Known(b))
            if system == SystemEvidence::MixedWithVerified =>
        {
            match candidate {
                Some(a) if a == b => MixedCandidateCorroborated,
                Some(_) => Disagreement,
                None => UnresolvedConflict,
            }
        }
        (FlowLookup::Ambiguous, _) => UnresolvedConflict,
        (FlowLookup::UnknownOwner, IndependentObservation::Known(_))
            if system == SystemEvidence::OnlyUnresolvedPid4 =>
        {
            UnresolvedConflict
        }
        (FlowLookup::Missing | FlowLookup::UnknownOwner, IndependentObservation::Known(_)) => {
            IndependentOnly
        }
        _ => NoEvidence,
    }
}

/// A whole sample replaces the preceding one. No sliding TTL and no fallback
/// to an older sample after a failed collection.
#[derive(Debug)]
pub struct IndependentSnapshot {
    observed_at: Instant,
    rows: HashMap<FlowKey, IndependentObservation>,
    max: usize,
    complete: bool,
}

impl IndependentSnapshot {
    pub fn new(observed_at: Instant, max: usize) -> Self {
        Self {
            observed_at,
            rows: HashMap::new(),
            max: max.clamp(1, 4096),
            complete: true,
        }
    }

    pub fn insert(&mut self, key: FlowKey, identity: Option<ProcessIdentity>) -> bool {
        let observation = identity.map_or(
            IndependentObservation::Unverified,
            IndependentObservation::Known,
        );
        if let Some(existing) = self.rows.get_mut(&key) {
            if *existing != observation || matches!(observation, IndependentObservation::Unverified)
            {
                *existing = IndependentObservation::Conflict;
            }
            return true;
        }
        if self.rows.len() >= self.max {
            self.complete = false;
            return false;
        }
        self.rows.insert(key, observation);
        true
    }

    pub fn is_empty(&self) -> bool {
        self.rows.is_empty()
    }

    pub fn is_fresh(&self, now: Instant, max_age: Duration) -> bool {
        self.complete && now.saturating_duration_since(self.observed_at) < max_age
    }

    pub fn lookup(&self, key: FlowKey, now: Instant, max_age: Duration) -> IndependentObservation {
        if !self.is_fresh(now, max_age) {
            return IndependentObservation::Unavailable;
        }
        self.rows
            .get(&key)
            .cloned()
            .unwrap_or(IndependentObservation::Missing)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use zerogate_packet::Transport;

    fn key() -> FlowKey {
        FlowKey {
            source: "192.0.2.1".parse().unwrap(),
            destination: "198.51.100.2".parse().unwrap(),
            source_port: 51000,
            destination_port: 443,
            transport: Transport::Tcp,
        }
    }

    fn identity(pid: u32, created_at: u64) -> ProcessIdentity {
        ProcessIdentity {
            pid,
            created_at,
            executable: r"c:\apps\test.exe".into(),
        }
    }

    #[test]
    fn mixed_pid4_candidate_remains_diagnostic() {
        let a = identity(10, 100);
        let b = identity(10, 200);
        let flow = FlowLookup::Ambiguous;
        let evidence = Some((&flow, SystemEvidence::MixedWithVerified, Some(&a)));
        assert_eq!(
            compare_independent(evidence, &IndependentObservation::Known(a.clone())),
            EvidenceVerdict::MixedCandidateCorroborated
        );
        assert_eq!(
            compare_independent(evidence, &IndependentObservation::Known(b)),
            EvidenceVerdict::Disagreement
        );
        assert_eq!(
            compare_independent(
                Some((&flow, SystemEvidence::MixedOther, None)),
                &IndependentObservation::Known(a)
            ),
            EvidenceVerdict::UnresolvedConflict
        );
        assert_eq!(flow, FlowLookup::Ambiguous);
    }

    #[test]
    fn empty_and_expired_samples_are_distinct() {
        let now = Instant::now();
        let mut sample = IndependentSnapshot::new(now, 2);
        let ttl = Duration::from_millis(250);
        assert!(sample.is_empty());
        assert!(sample.is_fresh(now, ttl));
        assert_eq!(
            sample.lookup(key(), now, ttl),
            IndependentObservation::Missing
        );
        assert!(sample.insert(key(), None));
        assert!(!sample.is_empty());
        assert_eq!(
            sample.lookup(key(), now, ttl),
            IndependentObservation::Unverified
        );
        assert!(!sample.is_fresh(now + ttl, ttl));
        assert_eq!(
            sample.lookup(key(), now + ttl, ttl),
            IndependentObservation::Unavailable
        );
    }

    #[test]
    fn snapshot_conflicts_and_expiry_never_select_an_owner() {
        let now = Instant::now();
        let ttl = Duration::from_millis(250);
        let mut sample = IndependentSnapshot::new(now, 1);
        let a = identity(10, 100);
        assert!(sample.insert(key(), Some(a.clone())));
        assert_eq!(
            sample.lookup(key(), now, ttl),
            IndependentObservation::Known(a)
        );
        assert!(sample.insert(key(), Some(identity(10, 200))));
        assert_eq!(
            sample.lookup(key(), now, ttl),
            IndependentObservation::Conflict
        );
        assert_eq!(
            sample.lookup(key(), now + ttl, ttl),
            IndependentObservation::Unavailable
        );
        let other = FlowKey {
            source_port: 51001,
            ..key()
        };
        assert!(!sample.insert(other, None));
        assert_eq!(
            sample.lookup(key(), now, ttl),
            IndependentObservation::Unavailable
        );
    }

    #[test]
    fn unavailable_invalid_and_missing_sources_are_distinct() {
        let a = identity(10, 100);
        let known = FlowLookup::Known(a.clone());
        let evidence = Some((&known, SystemEvidence::None, None));
        assert_eq!(
            compare_independent(evidence, &IndependentObservation::Known(a.clone())),
            EvidenceVerdict::Corroborated
        );
        assert_eq!(
            compare_independent(evidence, &IndependentObservation::Unavailable),
            EvidenceVerdict::IndependentUnavailable
        );
        assert_eq!(
            compare_independent(None, &IndependentObservation::Known(a.clone())),
            EvidenceVerdict::FlowUnavailable
        );
        assert_eq!(
            compare_independent(
                Some((&FlowLookup::Missing, SystemEvidence::None, None)),
                &IndependentObservation::Known(a.clone())
            ),
            EvidenceVerdict::IndependentOnly
        );
        assert_eq!(
            compare_independent(
                Some((&FlowLookup::InvalidEndpoint, SystemEvidence::None, None)),
                &IndependentObservation::Known(a)
            ),
            EvidenceVerdict::UnresolvedConflict
        );
    }
}

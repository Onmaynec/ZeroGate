//! Independent, opt-in IPv4 TCP connection table sampler. No packet I/O.
use super::{snapshot_process, EventClock, QueryPerformanceCounter};
use std::{
    net::{IpAddr, Ipv4Addr},
    ptr::null_mut,
    sync::{mpsc, Arc, Mutex},
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};
use zerogate_core::{Config, IndependentDiagnostics};
use zerogate_packet::{FlowKey, Transport};
use zerogate_platform::{BackendError, IndependentObservation, IndependentSnapshot};

const MAX_BYTES: usize = 4 * 1024 * 1024;
const MAX_OWNERS: usize = 4096;
const ERROR_INSUFFICIENT_BUFFER: u32 = 122;
const TABLE_OWNER_PID_CONNECTIONS: i32 = 4;
const AF_INET: u32 = 2;
const MIB_TCP_STATE_ESTABLISHED: u32 = 5;
const SAMPLE_PERIOD: Duration = Duration::from_millis(100);
const MAX_AGE: Duration = Duration::from_millis(250);

#[link(name = "iphlpapi")]
extern "system" {
    fn GetExtendedTcpTable(
        table: *mut std::ffi::c_void,
        size: *mut u32,
        order: i32,
        family: u32,
        class: i32,
        reserved: u32,
    ) -> u32;
}

#[derive(Debug)]
enum SampleError {
    Api(u32),
    Bounds,
}

fn read_table() -> Result<Vec<u32>, SampleError> {
    let mut bytes = 0u32;
    let result = unsafe {
        GetExtendedTcpTable(
            null_mut(),
            &mut bytes,
            0,
            AF_INET,
            TABLE_OWNER_PID_CONNECTIONS,
            0,
        )
    };
    if result != ERROR_INSUFFICIENT_BUFFER {
        return Err(SampleError::Api(result));
    }
    for _ in 0..3 {
        let size = bytes as usize;
        if !(4..=MAX_BYTES).contains(&size) {
            return Err(SampleError::Bounds);
        }
        // DWORD-aligned buffer. Never trust the returned row count/size.
        let mut words = vec![0u32; size.div_ceil(4)];
        let mut written = (words.len() * 4) as u32;
        let result = unsafe {
            GetExtendedTcpTable(
                words.as_mut_ptr().cast(),
                &mut written,
                0,
                AF_INET,
                TABLE_OWNER_PID_CONNECTIONS,
                0,
            )
        };
        if result == ERROR_INSUFFICIENT_BUFFER {
            bytes = written;
            continue;
        }
        if result != 0 {
            return Err(SampleError::Api(result));
        }
        if written as usize > words.len() * 4 || written < 4 || written % 4 != 0 {
            return Err(SampleError::Bounds);
        }
        words.truncate(written as usize / 4);
        return Ok(words);
    }
    Err(SampleError::Api(ERROR_INSUFFICIENT_BUFFER))
}

fn rows(words: &[u32]) -> Result<impl Iterator<Item = &[u32]>, SampleError> {
    let (count, values) = words.split_first().ok_or(SampleError::Bounds)?;
    let count = *count as usize;
    if count > values.len() / 6 {
        return Err(SampleError::Bounds);
    }
    Ok(values[..count * 6].chunks_exact(6))
}

fn decode_row(row: &[u32]) -> Option<(FlowKey, u32)> {
    if row.len() != 6 || row[0] != MIB_TCP_STATE_ESTABLISHED {
        return None;
    }
    // MIB_TCPROW_OWNER_PID has six DWORDs. IPv4 and low 16 port bits are network order.
    let source = Ipv4Addr::from(row[1].to_ne_bytes());
    let destination = Ipv4Addr::from(row[3].to_ne_bytes());
    let source_port = u16::from_be(row[2] as u16);
    let destination_port = u16::from_be(row[4] as u16);
    if source.is_unspecified()
        || destination.is_unspecified()
        || source_port == 0
        || destination_port == 0
    {
        return None;
    }
    Some((
        FlowKey {
            source: IpAddr::V4(source),
            destination: IpAddr::V4(destination),
            source_port,
            destination_port,
            transport: Transport::Tcp,
        },
        row[5],
    ))
}

fn collect(
    config: &Config,
    stats: &mut IndependentDiagnostics,
) -> Result<IndependentSnapshot, SampleError> {
    let started = Instant::now();
    let mut stamp = 0i64;
    let clock = EventClock::capture().ok();
    let stamp_ok = unsafe { QueryPerformanceCounter(&mut stamp) } != 0;
    let words = read_table()?;
    let mut sample = IndependentSnapshot::new(started, MAX_OWNERS);
    let mut scoped = 0usize;
    for row in rows(&words)? {
        let Some((key, pid)) = decode_row(row) else {
            continue;
        };
        if !config.matches_flow(key) {
            continue;
        }
        scoped += 1;
        stats.scoped_rows = stats.scoped_rows.saturating_add(1);
        if scoped > MAX_OWNERS {
            return Err(SampleError::Bounds);
        }
        // Creation timestamp must not be later than start of the table read.
        let identity = clock
            .filter(|_| stamp_ok)
            .and_then(|clock| snapshot_process(pid, stamp, clock).ok());
        if identity.is_none() {
            stats.snapshot_failed = stats.snapshot_failed.saturating_add(1);
        }
        if !sample.insert(key, identity) {
            return Err(SampleError::Bounds);
        }
    }
    Ok(sample)
}

#[derive(Clone)]
pub(super) struct IpHelperSource(Arc<Mutex<SampleState>>);

enum SampleState {
    NotReady,
    Ready(IndependentSnapshot),
    Failed,
    Expired,
    Stopped,
}

#[derive(Clone, Copy)]
pub(super) enum UnavailableReason {
    NotReady,
    Failed,
    Expired,
    Busy,
    WorkerUnavailable,
}

impl IpHelperSource {
    pub(super) fn lookup(
        &self,
        key: FlowKey,
    ) -> (IndependentObservation, Option<UnavailableReason>) {
        use UnavailableReason::*;
        let unavailable = |reason| (IndependentObservation::Unavailable, Some(reason));
        match self.0.try_lock() {
            Err(std::sync::TryLockError::WouldBlock) => unavailable(Busy),
            Err(std::sync::TryLockError::Poisoned(_)) => unavailable(WorkerUnavailable),
            Ok(state) => match &*state {
                SampleState::NotReady => unavailable(NotReady),
                SampleState::Failed => unavailable(Failed),
                SampleState::Expired => unavailable(Expired),
                SampleState::Stopped => unavailable(WorkerUnavailable),
                SampleState::Ready(sample) => {
                    let observation = sample.lookup(key, Instant::now(), MAX_AGE);
                    if observation == IndependentObservation::Unavailable {
                        unavailable(Expired)
                    } else {
                        (observation, None)
                    }
                }
            },
        }
    }
}

pub(super) struct IpHelperMonitor {
    pub(super) source: IpHelperSource,
    stop: mpsc::Sender<()>,
    join: Option<JoinHandle<IndependentDiagnostics>>,
}

impl IpHelperMonitor {
    pub(super) fn start(config: Config) -> Result<Self, BackendError> {
        let source = IpHelperSource(Arc::new(Mutex::new(SampleState::NotReady)));
        let worker_source = source.clone();
        let (stop, rx) = mpsc::channel();
        let join = thread::Builder::new()
            .name("zerogate-independent-ip-helper".into())
            .spawn(move || {
                let mut stats = IndependentDiagnostics::default();
                let worker_started = Instant::now();
                loop {
                    let collection_started = Instant::now();
                    stats.samples = stats.samples.saturating_add(1);
                    let sample = match collect(&config, &mut stats) {
                        Ok(sample) => {
                            stats.successful_samples = stats.successful_samples.saturating_add(1);
                            if sample.is_empty() {
                                stats.empty_samples = stats.empty_samples.saturating_add(1);
                            } else {
                                stats.nonempty_samples = stats.nonempty_samples.saturating_add(1);
                            }
                            if sample.is_fresh(Instant::now(), MAX_AGE) {
                                SampleState::Ready(sample)
                            } else {
                                stats.expired_samples = stats.expired_samples.saturating_add(1);
                                SampleState::Expired
                            }
                        }
                        Err(error) => {
                            stats.failed_samples = stats.failed_samples.saturating_add(1);
                            match error {
                                SampleError::Api(code) => stats.last_api_error = Some(code),
                                SampleError::Bounds => {
                                    stats.rejected_samples =
                                        stats.rejected_samples.saturating_add(1)
                                }
                            }
                            SampleState::Failed
                        }
                    };
                    let elapsed = collection_started
                        .elapsed()
                        .as_micros()
                        .min(u64::MAX as u128) as u64;
                    stats.collection_total_us = stats.collection_total_us.saturating_add(elapsed);
                    stats.collection_max_us = stats.collection_max_us.max(elapsed);
                    let Ok(mut slot) = worker_source.0.lock() else {
                        stats.worker_failed = true;
                        break;
                    };
                    *slot = sample;
                    drop(slot);
                    if !matches!(
                        rx.recv_timeout(SAMPLE_PERIOD),
                        Err(mpsc::RecvTimeoutError::Timeout)
                    ) {
                        break;
                    }
                }
                if let Ok(mut slot) = worker_source.0.lock() {
                    *slot = SampleState::Stopped;
                }
                stats.sampler_elapsed_ms =
                    worker_started.elapsed().as_millis().min(u64::MAX as u128) as u64;
                stats
            })
            .map_err(|e| BackendError(format!("Cannot start IP Helper sampler: {e}")))?;
        Ok(Self {
            source,
            stop,
            join: Some(join),
        })
    }

    pub(super) fn finish(mut self) -> IndependentDiagnostics {
        let _ = self.stop.send(());
        self.join
            .take()
            .and_then(|join| join.join().ok())
            .unwrap_or(IndependentDiagnostics {
                worker_failed: true,
                ..IndependentDiagnostics::default()
            })
    }
}

impl Drop for IpHelperMonitor {
    fn drop(&mut self) {
        let _ = self.stop.send(());
        if let Some(join) = self.join.take() {
            let _ = join.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unavailable_reasons_do_not_reuse_prior_evidence() {
        let source = IpHelperSource(Arc::new(Mutex::new(SampleState::NotReady)));
        let (key, _) = decode_row(&[
            5,
            u32::from_ne_bytes([192, 0, 2, 1]),
            u32::from(51000u16.to_be()),
            u32::from_ne_bytes([198, 51, 100, 2]),
            u32::from(443u16.to_be()),
            42,
        ])
        .unwrap();
        assert!(matches!(
            source.lookup(key),
            (
                IndependentObservation::Unavailable,
                Some(UnavailableReason::NotReady)
            )
        ));
        *source.0.lock().unwrap() = SampleState::Failed;
        assert!(matches!(
            source.lookup(key),
            (
                IndependentObservation::Unavailable,
                Some(UnavailableReason::Failed)
            )
        ));
        *source.0.lock().unwrap() = SampleState::Expired;
        assert!(matches!(
            source.lookup(key),
            (
                IndependentObservation::Unavailable,
                Some(UnavailableReason::Expired)
            )
        ));
        let guard = source.0.lock().unwrap();
        assert!(matches!(
            source.lookup(key),
            (
                IndependentObservation::Unavailable,
                Some(UnavailableReason::Busy)
            )
        ));
        drop(guard);
        *source.0.lock().unwrap() = SampleState::Stopped;
        assert!(matches!(
            source.lookup(key),
            (
                IndependentObservation::Unavailable,
                Some(UnavailableReason::WorkerUnavailable)
            )
        ));
    }

    #[test]
    fn fixed_owner_row_decodes_network_order() {
        let row = [
            5,
            u32::from_ne_bytes([192, 0, 2, 1]),
            u32::from(51000u16.to_be()),
            u32::from_ne_bytes([198, 51, 100, 2]),
            u32::from(443u16.to_be()),
            42,
        ];
        let (key, pid) = decode_row(&row).unwrap();
        assert_eq!(key.source, "192.0.2.1".parse::<IpAddr>().unwrap());
        assert_eq!(key.destination, "198.51.100.2".parse::<IpAddr>().unwrap());
        assert_eq!(key.source_port, 51000);
        assert_eq!(key.destination_port, 443);
        assert_eq!(pid, 42);
        assert!(decode_row(&[2, 0, 0, 0, 0, 42]).is_none());
    }

    #[test]
    fn row_count_must_fit_returned_buffer() {
        assert!(rows(&[]).is_err());
        assert!(rows(&[2, 0, 0, 0, 0, 0, 0]).is_err());
        assert_eq!(rows(&[0]).unwrap().count(), 0);
        assert_eq!(rows(&[1, 0, 0, 0, 0, 0, 0]).unwrap().count(), 1);
    }
}

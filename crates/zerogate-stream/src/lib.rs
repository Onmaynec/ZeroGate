//! Ограниченная реконструкция начального TCP-префикса, только от наблюдаемого SYN.
#![forbid(unsafe_code)]
use serde::Serialize;
use std::{
    collections::HashMap,
    time::{Duration, Instant},
};
use zerogate_packet::{FlowKey, PacketInfo};
use zerogate_protocol::{inspect_dns_tcp_frame, inspect_payload, DnsTcpFrame, Observation};

/// Максимум handshake с заголовками ограниченного числа TLS-записей.
pub const PREFIX_LIMIT: usize = zerogate_protocol::TLS_PREFIX_LIMIT;
pub const MAX_STREAMS: usize = 128;
const MAX_DNS_TCP_FRAMES: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Insert {
    Advanced,
    Unchanged,
    Conflict,
}
struct Prefix {
    bytes: Vec<u8>,
    present: Vec<bool>,
    contiguous: usize,
}
impl Prefix {
    fn new() -> Self {
        Self {
            bytes: vec![0; PREFIX_LIMIT],
            present: vec![false; PREFIX_LIMIT],
            contiguous: 0,
        }
    }
    fn insert(&mut self, base: u32, sequence: u32, mut data: &[u8]) -> Insert {
        // Знаковая модульная разность; окно много меньше половины пространства sequence.
        let delta = sequence.wrapping_sub(base) as i32;
        let offset = if delta < 0 {
            let skip = delta.unsigned_abs() as usize;
            let Some(rest) = data.get(skip..) else {
                return Insert::Unchanged;
            };
            data = rest;
            0
        } else {
            delta as usize
        };
        if offset >= PREFIX_LIMIT {
            return Insert::Unchanged;
        }
        let n = data.len().min(PREFIX_LIMIT - offset);
        for (i, &byte) in data[..n].iter().enumerate() {
            let index = offset + i;
            if self.present[index] && self.bytes[index] != byte {
                return Insert::Conflict;
            }
            self.bytes[index] = byte;
            self.present[index] = true;
        }
        let prior = self.contiguous;
        while self.contiguous < PREFIX_LIMIT && self.present[self.contiguous] {
            self.contiguous += 1;
        }
        if self.contiguous > prior {
            Insert::Advanced
        } else {
            Insert::Unchanged
        }
    }
    fn contiguous(&self) -> &[u8] {
        &self.bytes[..self.contiguous]
    }
}
struct Stream {
    base: u32,
    last: Instant,
    prefix: Option<Prefix>,
    dns_offset: usize,
    dns_frames: usize,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct StreamStats {
    pub anchored: u64,
    pub unanchored_packets: u64,
    pub http_requests: u64,
    pub http_host_present: u64,
    pub tls_client_hellos: u64,
    pub tls_sni_present: u64,
    pub tls_ech_present: u64,
    pub unknown: u64,
    pub malformed: u64,
    pub dns_tcp_queries: u64,
    pub dns_tcp_responses: u64,
    pub dns_tcp_errors: u64,
    pub dns_tcp_truncated: u64,
    pub dns_tcp_unknown: u64,
    pub dns_tcp_malformed: u64,
    pub dns_tcp_limit_hits: u64,
    pub dns_tcp_partial_fin: u64,
    pub overlap_conflicts: u64,
    pub capacity_hits: u64,
    pub prefix_limit_hits: u64,
    pub expired: u64,
    pub active: usize,
    pub buffering: usize,
}
fn inc(v: &mut u64) {
    *v = v.saturating_add(1);
}

/// Только диагностическая таблица. Не задерживает пакеты и не возвращает их содержимое.
/// После классификации освобождает префикс, сохраняя краткую отметку до FIN/RST/TTL.
pub struct StreamTable {
    entries: HashMap<FlowKey, Stream>,
    max: usize,
    ttl: Duration,
    last_cleanup: Instant,
    stats: StreamStats,
}
impl StreamTable {
    pub fn new(max: usize, ttl: Duration, now: Instant) -> Self {
        Self {
            entries: HashMap::with_capacity(max.min(MAX_STREAMS)),
            max: max.min(MAX_STREAMS),
            ttl,
            last_cleanup: now,
            stats: StreamStats::default(),
        }
    }
    pub fn prune(&mut self, now: Instant) {
        let old = self.entries.len();
        self.entries
            .retain(|_, s| now.saturating_duration_since(s.last) < self.ttl);
        self.stats.expired = self
            .stats
            .expired
            .saturating_add((old - self.entries.len()) as u64);
        self.last_cleanup = now;
    }
    pub fn stats(&self) -> StreamStats {
        let mut stats = self.stats.clone();
        stats.active = self.entries.len();
        stats.buffering = self.entries.values().filter(|s| s.prefix.is_some()).count();
        stats
    }
    pub fn observe(&mut self, info: &PacketInfo, packet: &[u8], now: Instant) {
        let Some(tcp) = info.tcp else {
            return;
        };
        let Some(data) = info.payload(packet) else {
            return;
        };
        if now.saturating_duration_since(self.last_cleanup) >= Duration::from_secs(1) {
            self.prune(now);
        }
        let key = info.flow;
        if tcp.rst() {
            self.entries.remove(&key);
            return;
        }
        if tcp.syn() {
            let base = tcp.data_sequence();
            let same = self.entries.get(&key).is_some_and(|s| s.base == base);
            if !same {
                self.entries.remove(&key);
                if self.entries.len() >= self.max {
                    inc(&mut self.stats.capacity_hits);
                    return;
                }
                self.entries.insert(
                    key,
                    Stream {
                        base,
                        last: now,
                        prefix: Some(Prefix::new()),
                        dns_offset: 0,
                        dns_frames: 0,
                    },
                );
                inc(&mut self.stats.anchored);
            }
        }
        let Some(stream) = self.entries.get_mut(&key) else {
            if !data.is_empty() {
                inc(&mut self.stats.unanchored_packets);
            }
            return;
        };
        stream.last = now;
        let dns_tcp = key.source_port == 53 || key.destination_port == 53;
        if let Some(prefix) = stream.prefix.as_mut() {
            match prefix.insert(stream.base, tcp.data_sequence(), data) {
                Insert::Conflict => {
                    inc(&mut self.stats.overlap_conflicts);
                    stream.prefix = None;
                }
                Insert::Unchanged => {}
                Insert::Advanced if dns_tcp => {
                    if inspect_dns_prefix(
                        prefix.contiguous(),
                        &mut stream.dns_offset,
                        &mut stream.dns_frames,
                        &mut self.stats,
                    ) {
                        stream.prefix = None;
                    }
                }
                Insert::Advanced => {
                    let observation = inspect_payload(info.flow.transport, prefix.contiguous());
                    match observation {
                        Observation::Incomplete if prefix.contiguous < PREFIX_LIMIT => {}
                        Observation::Incomplete => {
                            inc(&mut self.stats.prefix_limit_hits);
                            stream.prefix = None;
                        }
                        Observation::HttpRequest { host } => {
                            inc(&mut self.stats.http_requests);
                            if host {
                                inc(&mut self.stats.http_host_present);
                            }
                            stream.prefix = None;
                        }
                        Observation::TlsClientHello { sni, ech } => {
                            inc(&mut self.stats.tls_client_hellos);
                            if sni {
                                inc(&mut self.stats.tls_sni_present);
                            }
                            if ech {
                                inc(&mut self.stats.tls_ech_present);
                            }
                            stream.prefix = None;
                        }
                        Observation::Malformed => {
                            inc(&mut self.stats.malformed);
                            stream.prefix = None;
                        }
                        _ => {
                            inc(&mut self.stats.unknown);
                            stream.prefix = None;
                        }
                    }
                }
            }
        }
        if tcp.fin() {
            if dns_tcp
                && stream
                    .prefix
                    .as_ref()
                    .is_some_and(|p| p.contiguous > stream.dns_offset)
            {
                inc(&mut self.stats.dns_tcp_partial_fin);
            }
            self.entries.remove(&key);
        }
    }
}

/// Returns true when the bounded diagnostic prefix must be released.
fn inspect_dns_prefix(
    data: &[u8],
    offset: &mut usize,
    frames: &mut usize,
    stats: &mut StreamStats,
) -> bool {
    while *offset < data.len() {
        if *frames >= MAX_DNS_TCP_FRAMES {
            inc(&mut stats.dns_tcp_limit_hits);
            return true;
        }
        match inspect_dns_tcp_frame(&data[*offset..]) {
            DnsTcpFrame::Incomplete => break,
            DnsTcpFrame::Malformed => {
                inc(&mut stats.dns_tcp_malformed);
                return true;
            }
            DnsTcpFrame::Limit => {
                inc(&mut stats.dns_tcp_limit_hits);
                return true;
            }
            DnsTcpFrame::Complete {
                observation,
                consumed,
            } => {
                match observation {
                    Observation::DnsQuery => inc(&mut stats.dns_tcp_queries),
                    Observation::DnsResponse { rcode, truncated } => {
                        inc(&mut stats.dns_tcp_responses);
                        if rcode != 0 {
                            inc(&mut stats.dns_tcp_errors);
                        }
                        if truncated {
                            inc(&mut stats.dns_tcp_truncated);
                        }
                    }
                    _ => inc(&mut stats.dns_tcp_unknown),
                }
                *offset += consumed;
                *frames += 1;
            }
        }
    }
    if data.len() == PREFIX_LIMIT || *frames == MAX_DNS_TCP_FRAMES {
        inc(&mut stats.dns_tcp_limit_hits);
        return true;
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use zerogate_packet::parse;
    fn packet(seq: u32, flags: u8, data: &[u8], port: u16) -> Vec<u8> {
        let mut p = vec![0; 40];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&((40 + data.len()) as u16).to_be_bytes());
        p[9] = 6;
        p[12..16].copy_from_slice(&[192, 0, 2, 2]);
        p[16..20].copy_from_slice(&[192, 0, 2, 1]);
        p[20..22].copy_from_slice(&port.to_be_bytes());
        p[22..24].copy_from_slice(&443u16.to_be_bytes());
        p[24..28].copy_from_slice(&seq.to_be_bytes());
        p[32] = 0x50;
        p[33] = flags;
        p.extend(data);
        p
    }
    fn send(t: &mut StreamTable, now: Instant, seq: u32, flags: u8, data: &[u8], port: u16) {
        let p = packet(seq, flags, data, port);
        t.observe(&parse(&p).unwrap(), &p, now);
    }
    fn send_dns(t: &mut StreamTable, now: Instant, seq: u32, flags: u8, data: &[u8]) {
        let mut p = packet(seq, flags, data, 1234);
        p[22..24].copy_from_slice(&53u16.to_be_bytes());
        t.observe(&parse(&p).unwrap(), &p, now);
    }

    #[test]
    fn dns_tcp_multiple_frames_across_segments_without_retransmit_duplicates() {
        let now = Instant::now();
        let mut t = StreamTable::new(1, Duration::from_secs(10), now);
        let frame = [0, 17, 0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 1];
        send_dns(&mut t, now, 100, 2, b"");
        send_dns(&mut t, now, 102, 16, &frame[1..]);
        assert_eq!(t.stats().dns_tcp_queries, 0);
        send_dns(&mut t, now, 101, 16, &frame[..1]);
        send_dns(&mut t, now, 101, 16, &frame);
        assert_eq!(t.stats().dns_tcp_queries, 1);
        let mut pair = frame.to_vec();
        pair.extend_from_slice(&frame);
        send_dns(&mut t, now, 120, 16, &pair);
        assert_eq!(t.stats().dns_tcp_queries, 3);
        send_dns(&mut t, now, 158, 17, &[0]);
        assert_eq!(t.stats().dns_tcp_partial_fin, 1);
        assert_eq!(t.stats().active, 0);
    }

    #[test]
    fn dns_tcp_frame_budget_and_malformed_prefix() {
        let now = Instant::now();
        let mut t = StreamTable::new(1, Duration::from_secs(10), now);
        let frame = [0, 17, 0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 1];
        send_dns(&mut t, now, 100, 2, b"");
        send_dns(&mut t, now, 101, 16, &frame.repeat(33));
        assert_eq!(t.stats().dns_tcp_queries, 32);
        assert_eq!(t.stats().dns_tcp_limit_hits, 1);
        assert_eq!(t.stats().buffering, 0);
        send_dns(&mut t, now, 200, 2, b"");
        send_dns(&mut t, now, 201, 16, &[0, 0]);
        assert_eq!(t.stats().dns_tcp_malformed, 1);
        assert_eq!(t.stats().buffering, 0);
    }

    #[test]
    fn out_of_order_wrap_retransmission() {
        let now = Instant::now();
        let mut t = StreamTable::new(1, Duration::from_secs(10), now);
        let base = u32::MAX - 2;
        let text = b"GET / HTTP/1.1\r\nHost: example.org\r\n\r\n";
        send(&mut t, now, base.wrapping_sub(1), 2, b"", 1234);
        send(&mut t, now, base.wrapping_add(3), 16, &text[3..], 1234);
        send(&mut t, now, base.wrapping_add(3), 16, &text[3..], 1234);
        assert_eq!(t.stats().http_requests, 0);
        send(&mut t, now, base, 16, &text[..3], 1234);
        assert_eq!(t.stats().http_requests, 1);
        assert_eq!(t.stats().http_host_present, 1);
        assert_eq!(t.stats().buffering, 0);
        send(&mut t, now, base, 16, text, 1234);
        assert_eq!(t.stats().http_requests, 1);
        send(&mut t, now, base, 4, b"", 1234);
        assert_eq!(t.stats().active, 0);
    }
    #[test]
    fn conflict_discards_diagnostic_prefix() {
        let now = Instant::now();
        let mut t = StreamTable::new(1, Duration::from_secs(10), now);
        send(&mut t, now, 0, 2, b"", 1);
        send(&mut t, now, 1, 16, b"GE", 1);
        send(&mut t, now, 2, 16, b"A", 1);
        assert_eq!(t.stats().overlap_conflicts, 1);
        assert_eq!(t.stats().buffering, 0);
    }
    #[test]
    fn scope_bounds_and_expiry() {
        let now = Instant::now();
        let mut t = StreamTable::new(1, Duration::from_secs(2), now);
        send(&mut t, now, 1, 16, b"GET ", 1);
        assert_eq!(t.stats().unanchored_packets, 1);
        send(&mut t, now, 0, 2, b"", 1);
        send(&mut t, now, 0, 2, b"", 2);
        assert_eq!(t.stats().capacity_hits, 1);
        t.prune(now + Duration::from_secs(2));
        assert_eq!(t.stats().active, 0);
        assert_eq!(t.stats().expired, 1);
    }
    #[test]
    fn prefix_limits_and_negative_offsets() {
        let mut p = Prefix::new();
        assert_eq!(p.insert(10, 9, b"abc"), Insert::Advanced);
        assert_eq!(p.contiguous(), b"bc");
        assert_eq!(
            p.insert(10, 10 + PREFIX_LIMIT as u32, b"x"),
            Insert::Unchanged
        );
        assert_eq!(
            p.insert(10, 10 + PREFIX_LIMIT as u32 - 1, b"xyz"),
            Insert::Unchanged
        );
        assert_eq!(p.bytes[PREFIX_LIMIT - 1], b'x');
    }
    #[test]
    fn syn_payload_and_fin() {
        let now = Instant::now();
        let mut t = StreamTable::new(1, Duration::from_secs(5), now);
        send(&mut t, now, 0, 2, b"G", 1);
        send(&mut t, now, 0, 2, b"G", 1);
        send(&mut t, now, 2, 17, b"ET / HTTP/1.0\r\n\r\n", 1);
        assert_eq!(t.stats().http_requests, 1);
        assert_eq!(t.stats().anchored, 1);
        assert_eq!(t.stats().active, 0);
    }
}

//! Исполнитель ZGS для автономной лаборатории. Не открывает сокеты и не отправляет пакеты.
#![forbid(unsafe_code)]
use serde::Serialize;
use zerogate_packet::{parse, PacketInfo};
use zerogate_strategy::{Operation, Protocol, Strategy};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    Direct,
    Split,
    Unsupported,
    OffsetOutsidePayload,
    PayloadAlreadyFits,
    OutputLimit,
}

pub const MAX_OUTPUT_PACKETS: usize = 16;

pub struct Execution {
    pub outcome: Outcome,
    pub packets: Vec<Vec<u8>>,
}

/// Компиляция неизменяемой операции после проверки схемы и версии движка.
pub struct Engine(Operation);
impl Engine {
    pub fn compile(strategy: &Strategy) -> Result<Self, String> {
        strategy.check_engine(env!("CARGO_PKG_VERSION"))?;
        Ok(Self(strategy.operations[0]))
    }
    pub fn execute(&self, packet: &[u8]) -> Result<Execution, String> {
        if packet.len() > zerogate_packet::MAX_PACKET_SIZE {
            return Err("Пакет превышает лимит".into());
        }
        let unchanged = |outcome| Execution {
            outcome,
            packets: vec![packet.to_vec()],
        };
        match self.0 {
            Operation::Direct {} => Ok(unchanged(Outcome::Direct)),
            Operation::TcpSplit { offset }
            | Operation::TcpChunk {
                max_payload: offset,
            } => {
                let Some(info) = eligible_tcp(packet) else {
                    return Ok(unchanged(Outcome::Unsupported));
                };
                let limit = usize::from(offset);
                let is_chunk = matches!(self.0, Operation::TcpChunk { .. });
                if limit >= info.payload_len {
                    return Ok(unchanged(if is_chunk {
                        Outcome::PayloadAlreadyFits
                    } else {
                        Outcome::OffsetOutsidePayload
                    }));
                }
                let count = if is_chunk {
                    info.payload_len.div_ceil(limit)
                } else {
                    2
                };
                if count > MAX_OUTPUT_PACKETS {
                    return Ok(unchanged(Outcome::OutputLimit));
                }
                let tcp = info.tcp.ok_or("Нет TCP")?;
                let data = info.payload(packet).ok_or("Нет полезной нагрузки")?;
                let mut packets = Vec::with_capacity(count);
                let mut pos = 0;
                for i in 0..count {
                    let end = if i + 1 == count {
                        data.len()
                    } else {
                        pos + limit
                    };
                    let mut part = packet[..info.payload_offset].to_vec();
                    part.extend_from_slice(&data[pos..end]);
                    if i + 1 < count {
                        part[tcp.header_offset + 13] &= !0x08;
                    }
                    part[tcp.header_offset + 4..tcp.header_offset + 8]
                        .copy_from_slice(&tcp.sequence.wrapping_add(pos as u32).to_be_bytes());
                    normalize_tcp(&mut part)?;
                    packets.push(part);
                    pos = end;
                }
                Ok(Execution {
                    outcome: Outcome::Split,
                    packets,
                })
            }
        }
    }
}

/// Только простые IP/TCP-заголовки, атомарный IPv4, ACK с необязательным PSH.
/// Неподдерживаемые пакеты возвращаются неизменёнными.
fn eligible_tcp(packet: &[u8]) -> Option<PacketInfo> {
    let info = parse(packet).ok()?;
    let tcp = info.tcp?;
    if info.payload_offset.checked_add(info.payload_len)? != packet.len()
        || info.payload_len < 2
        || info.payload_offset != tcp.header_offset + 20
    {
        return None;
    }
    if !matches!(tcp.flags, 0x10 | 0x18)
        || packet[tcp.header_offset + 12] != 0x50
        || packet[tcp.header_offset + 18..tcp.header_offset + 20] != [0, 0]
    {
        return None;
    }
    match packet[0] >> 4 {
        4 if tcp.header_offset == 20 && packet[6..8] == [0x40, 0] => {}
        6 if tcp.header_offset == 40 && packet[6] == 6 => {}
        _ => return None,
    }
    if !verify_tcp_checksums(packet) {
        return None;
    }
    Some(info)
}

fn sum_words(mut sum: u32, bytes: &[u8]) -> u32 {
    let mut chunks = bytes.chunks_exact(2);
    for chunk in &mut chunks {
        sum += u16::from_be_bytes([chunk[0], chunk[1]]) as u32;
    }
    if let Some(&b) = chunks.remainder().first() {
        sum += (b as u32) << 8;
    }
    sum
}
fn finish(mut sum: u32) -> u16 {
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}
fn tcp_layout(packet: &[u8]) -> Option<(usize, usize)> {
    match packet.first()? >> 4 {
        4 if packet.len() >= 40
            && packet[0] == 0x45
            && packet[9] == 6
            && packet.len() <= 65_535 =>
        {
            Some((20, packet.len() - 20))
        }
        6 if packet.len() >= 60 && packet[6] == 6 && packet.len() <= 65_575 => {
            Some((40, packet.len() - 40))
        }
        _ => None,
    }
}
fn tcp_checksum(packet: &[u8], start: usize, len: usize) -> u16 {
    let mut sum = if start == 20 {
        sum_words(0, &packet[12..20]) + 6 + len as u32
    } else {
        sum_words(0, &packet[8..40]) + 6 + len as u32
    };
    sum = sum_words(sum, &packet[start..]);
    finish(sum)
}

/// Согласует длины и контрольные суммы только для простых TCP-пакетов лаборатории.
pub fn normalize_tcp(packet: &mut [u8]) -> Result<(), String> {
    let (start, len) = tcp_layout(packet).ok_or("Неподдерживаемая структура IP/TCP")?;
    if start == 20 {
        let total = packet.len() as u16;
        packet[2..4].copy_from_slice(&total.to_be_bytes());
        packet[10..12].fill(0);
        let c = finish(sum_words(0, &packet[..20]));
        packet[10..12].copy_from_slice(&c.to_be_bytes());
    } else {
        packet[4..6].copy_from_slice(&(len as u16).to_be_bytes());
    }
    packet[start + 16..start + 18].fill(0);
    let c = tcp_checksum(packet, start, len);
    packet[start + 16..start + 18].copy_from_slice(&c.to_be_bytes());
    Ok(())
}
pub fn verify_tcp_checksums(packet: &[u8]) -> bool {
    let Some((start, len)) = tcp_layout(packet) else {
        return false;
    };
    if start == 20 {
        if u16::from_be_bytes([packet[2], packet[3]]) as usize != packet.len()
            || finish(sum_words(0, &packet[..20])) != 0
        {
            return false;
        }
    } else if u16::from_be_bytes([packet[4], packet[5]]) as usize != len {
        return false;
    }
    tcp_checksum(packet, start, len) == 0
}
/// Совместимость лабораторного транспорта со стратегией проверяется отдельно.
pub fn check_protocol(strategy: &Strategy, protocol: Protocol) -> Result<(), String> {
    strategy.check_scope([protocol], false)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn sample(v6: bool, seq: u32, flags: u8, data: &[u8]) -> Vec<u8> {
        let start = if v6 { 40 } else { 20 };
        let mut p = vec![0; start + 20];
        if v6 {
            p[0] = 0x60;
            p[6] = 6;
            p[7] = 64;
            p[8..12].copy_from_slice(&[0x20, 1, 0x0d, 0xb8]);
            p[24..28].copy_from_slice(&[0x20, 1, 0x0d, 0xb8]);
            p[23] = 2;
            p[39] = 1;
        } else {
            p[0] = 0x45;
            p[6] = 0x40;
            p[8] = 64;
            p[9] = 6;
            p[12..20].copy_from_slice(&[192, 0, 2, 2, 192, 0, 2, 1]);
        }
        p[start..start + 4].copy_from_slice(&[0x04, 0xd2, 0x01, 0xbb]);
        p[start + 4..start + 8].copy_from_slice(&seq.to_be_bytes());
        p[start + 12] = 0x50;
        p[start + 13] = flags;
        p[start + 14..start + 16].copy_from_slice(&4096u16.to_be_bytes());
        p.extend(data);
        normalize_tcp(&mut p).unwrap();
        p
    }
    #[test]
    fn splits_ipv4_ipv6_odd_length_and_wrap() {
        for v6 in [false, true] {
            let original = sample(v6, u32::MAX - 1, 0x18, b"abcdefg");
            let e = Engine(Operation::TcpSplit { offset: 3 })
                .execute(&original)
                .unwrap();
            assert_eq!(e.outcome, Outcome::Split);
            assert_eq!(e.packets.len(), 2);
            let a = parse(&e.packets[0]).unwrap();
            let b = parse(&e.packets[1]).unwrap();
            assert_eq!(a.flow, b.flow);
            assert_eq!(a.tcp.unwrap().sequence, u32::MAX - 1);
            assert_eq!(b.tcp.unwrap().sequence, 1);
            assert_eq!(a.tcp.unwrap().flags, 0x10);
            assert_eq!(b.tcp.unwrap().flags, 0x18);
            assert_eq!(
                [
                    a.payload(&e.packets[0]).unwrap(),
                    b.payload(&e.packets[1]).unwrap()
                ]
                .concat(),
                b"abcdefg"
            );
            assert!(e.packets.iter().all(|p| verify_tcp_checksums(p)));
        }
    }
    #[test]
    fn rejects_bad_checksum_flags_and_options() {
        let engine = Engine(Operation::TcpSplit { offset: 2 });
        let mut bad = sample(false, 42, 0x18, b"hello");
        bad[42] ^= 1;
        for p in [
            bad,
            sample(false, 42, 0x12, b"hello"),
            sample(false, 42, 0x11, b"hello"),
        ] {
            let e = engine.execute(&p).unwrap();
            assert_eq!(e.outcome, Outcome::Unsupported);
            assert_eq!(e.packets, [p]);
        }
        let mut p = sample(false, 42, 0x10, b"hello");
        p.splice(40..40, [1, 1, 1, 1]);
        p[32] = 0x60;
        normalize_tcp(&mut p).unwrap();
        assert_eq!(engine.execute(&p).unwrap().outcome, Outcome::Unsupported);
    }
    #[test]
    fn offset_outside_and_direct_are_lossless() {
        let p = sample(false, 10, 0x10, b"hello");
        for (engine, outcome) in [
            (Engine(Operation::Direct {}), Outcome::Direct),
            (
                Engine(Operation::TcpSplit { offset: 5 }),
                Outcome::OffsetOutsidePayload,
            ),
        ] {
            let e = engine.execute(&p).unwrap();
            assert_eq!(e.outcome, outcome);
            assert_eq!(e.packets, [p.clone()]);
        }
    }
    #[test]
    fn checksum_known_rfc1071_vector() {
        // Независимый пример RFC 1071: checksum over fixed 8 bytes.
        assert_eq!(
            finish(sum_words(
                0,
                &[0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7]
            )),
            0x220d
        );
    }
    #[test]
    fn bounded_chunk_and_fallback() {
        for v6 in [false, true] {
            let input = sample(v6, u32::MAX - 2, 0x18, b"abcdefghij");
            let r = Engine(Operation::TcpChunk { max_payload: 3 })
                .execute(&input)
                .unwrap();
            assert_eq!(r.outcome, Outcome::Split);
            assert_eq!(r.packets.len(), 4);
            let mut data = Vec::new();
            for (i, p) in r.packets.iter().enumerate() {
                let info = parse(p).unwrap();
                assert!(verify_tcp_checksums(p));
                assert_eq!(
                    info.tcp.unwrap().sequence,
                    (u32::MAX - 2).wrapping_add(data.len() as u32)
                );
                assert_eq!(info.tcp.unwrap().flags, if i == 3 { 0x18 } else { 0x10 });
                data.extend_from_slice(info.payload(p).unwrap());
            }
            assert_eq!(data, b"abcdefghij");
            let r = Engine(Operation::TcpChunk { max_payload: 10 })
                .execute(&input)
                .unwrap();
            assert_eq!(r.outcome, Outcome::PayloadAlreadyFits);
            assert_eq!(r.packets, [input]);
            let huge = sample(v6, 10, 0x18, &[1; 17]);
            let r = Engine(Operation::TcpChunk { max_payload: 1 })
                .execute(&huge)
                .unwrap();
            assert_eq!(r.outcome, Outcome::OutputLimit);
            assert_eq!(r.packets, [huge]);
        }
    }
    #[test]
    fn malformed_inputs_are_not_modified() {
        let e = Engine(Operation::TcpSplit { offset: 1 });
        for n in 0..80 {
            let p = vec![0xff; n];
            let out = e.execute(&p).unwrap();
            assert_eq!(out.packets, [p]);
        }
    }
}

//! Безопасный разбор IPv4/IPv6 и TCP/UDP без изменения байтов.
#![forbid(unsafe_code)]

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub const MAX_PACKET_SIZE: usize = 65_575;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Transport {
    Tcp,
    Udp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FlowKey {
    pub source: IpAddr,
    pub destination: IpAddr,
    pub source_port: u16,
    pub destination_port: u16,
    pub transport: Transport,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TcpInfo {
    pub sequence: u32,
    pub flags: u8,
    pub header_offset: usize,
}
impl TcpInfo {
    pub fn syn(self) -> bool {
        self.flags & 0x02 != 0
    }
    pub fn rst(self) -> bool {
        self.flags & 0x04 != 0
    }
    pub fn fin(self) -> bool {
        self.flags & 0x01 != 0
    }
    pub fn data_sequence(self) -> u32 {
        self.sequence.wrapping_add(u32::from(self.syn()))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PacketInfo {
    pub flow: FlowKey,
    pub payload_len: usize,
    pub payload_offset: usize,
    pub finished: bool,
    pub tcp: Option<TcpInfo>,
}

impl PacketInfo {
    /// Доступ только к проверенному диапазону полезной нагрузки, без копирования.
    pub fn payload<'a>(&self, packet: &'a [u8]) -> Option<&'a [u8]> {
        packet.get(self.payload_offset..self.payload_offset.checked_add(self.payload_len)?)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParseError {
    Truncated,
    InvalidLength,
    Unsupported,
    Fragmented,
}

fn u16be(data: &[u8], offset: usize) -> Result<u16, ParseError> {
    let x = data.get(offset..offset + 2).ok_or(ParseError::Truncated)?;
    Ok(u16::from_be_bytes([x[0], x[1]]))
}

pub fn parse(data: &[u8]) -> Result<PacketInfo, ParseError> {
    match data.first().ok_or(ParseError::Truncated)? >> 4 {
        4 => ipv4(data),
        6 => ipv6(data),
        _ => Err(ParseError::Unsupported),
    }
}

fn ipv4(data: &[u8]) -> Result<PacketInfo, ParseError> {
    let fixed = data.get(..20).ok_or(ParseError::Truncated)?;
    let header = usize::from(fixed[0] & 15) * 4;
    let total = usize::from(u16be(data, 2)?);
    if header < 20 || total < header {
        return Err(ParseError::InvalidLength);
    }
    let data = data.get(..total).ok_or(ParseError::Truncated)?;
    if u16be(data, 6)? & 0x3fff != 0 {
        return Err(ParseError::Fragmented);
    }
    let source = IpAddr::V4(Ipv4Addr::new(fixed[12], fixed[13], fixed[14], fixed[15]));
    let destination = IpAddr::V4(Ipv4Addr::new(fixed[16], fixed[17], fixed[18], fixed[19]));
    transport(source, destination, fixed[9], header, &data[header..])
}

fn ipv6(data: &[u8]) -> Result<PacketInfo, ParseError> {
    let fixed = data.get(..40).ok_or(ParseError::Truncated)?;
    let payload = usize::from(u16be(data, 4)?);
    if payload == 0 {
        return Err(ParseError::Unsupported);
    } // Jumbo Payload пока не разбирается.
    let data = data.get(..40 + payload).ok_or(ParseError::Truncated)?;
    let mut src = [0; 16];
    src.copy_from_slice(&fixed[8..24]);
    let mut dst = [0; 16];
    dst.copy_from_slice(&fixed[24..40]);
    let mut next = fixed[6];
    let mut offset = 40;
    let mut extensions = 0;
    loop {
        match next {
            0 | 43 | 60 | 51 => {
                if extensions >= 8 {
                    return Err(ParseError::Unsupported);
                }
                let base = data.get(offset..offset + 2).ok_or(ParseError::Truncated)?;
                let size = if next == 51 {
                    (usize::from(base[1]) + 2) * 4
                } else {
                    (usize::from(base[1]) + 1) * 8
                };
                if next == 51 && size < 12 {
                    return Err(ParseError::InvalidLength);
                }
                data.get(offset..offset + size)
                    .ok_or(ParseError::Truncated)?;
                next = base[0];
                offset += size;
                extensions += 1;
            }
            44 => return Err(ParseError::Fragmented),
            _ => break,
        }
    }
    transport(
        IpAddr::V6(Ipv6Addr::from(src)),
        IpAddr::V6(Ipv6Addr::from(dst)),
        next,
        offset,
        &data[offset..],
    )
}

fn transport(
    source: IpAddr,
    destination: IpAddr,
    proto: u8,
    offset: usize,
    data: &[u8],
) -> Result<PacketInfo, ParseError> {
    let (transport, header_len, payload_len, finished, tcp) = match proto {
        6 => {
            let fixed = data.get(..20).ok_or(ParseError::Truncated)?;
            let header = usize::from(fixed[12] >> 4) * 4;
            if header < 20 || header > data.len() {
                return Err(ParseError::InvalidLength);
            }
            (
                Transport::Tcp,
                header,
                data.len() - header,
                fixed[13] & 0x05 != 0,
                Some(TcpInfo {
                    sequence: u32::from_be_bytes(fixed[4..8].try_into().unwrap()),
                    flags: fixed[13],
                    header_offset: offset,
                }),
            )
        }
        17 => {
            let len = usize::from(u16be(data, 4)?);
            if len < 8 || len > data.len() {
                return Err(ParseError::InvalidLength);
            }
            (Transport::Udp, 8, len - 8, false, None)
        }
        _ => return Err(ParseError::Unsupported),
    };
    Ok(PacketInfo {
        flow: FlowKey {
            source,
            destination,
            source_port: u16be(data, 0)?,
            destination_port: u16be(data, 2)?,
            transport,
        },
        payload_len,
        payload_offset: offset + header_len,
        finished,
        tcp,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tcp4() -> Vec<u8> {
        let mut p = vec![0; 40];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&40u16.to_be_bytes());
        p[9] = 6;
        p[12..16].copy_from_slice(&[192, 0, 2, 2]);
        p[16..20].copy_from_slice(&[192, 0, 2, 1]);
        p[20..22].copy_from_slice(&1234u16.to_be_bytes());
        p[22..24].copy_from_slice(&443u16.to_be_bytes());
        p[32] = 0x50;
        p[33] = 2;
        p
    }
    #[test]
    fn parses_tcp4() {
        let info = parse(&tcp4()).unwrap();
        assert_eq!(info.flow.destination_port, 443);
        assert_eq!(info.flow.transport, Transport::Tcp);
        assert!(!info.finished);
        assert_eq!(info.payload_len, 0);
    }
    #[test]
    fn ip4_options_and_fin() {
        let mut p = tcp4();
        p.splice(20..20, [0; 4]);
        p[0] = 0x46;
        p[2..4].copy_from_slice(&44u16.to_be_bytes());
        p[37] = 1;
        assert!(parse(&p).unwrap().finished);
    }
    #[test]
    fn rejects_truncated_and_fragments() {
        let mut p = tcp4();
        for n in 0..p.len() {
            assert!(parse(&p[..n]).is_err());
        }
        p[6] = 0x20;
        assert_eq!(parse(&p), Err(ParseError::Fragmented));
    }
    #[test]
    fn rejects_bad_tcp_offset() {
        let mut p = tcp4();
        p[32] = 0x10;
        assert_eq!(parse(&p), Err(ParseError::InvalidLength));
    }
    #[test]
    fn udp4() {
        let mut p = vec![0; 32];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&32u16.to_be_bytes());
        p[9] = 17;
        p[24..26].copy_from_slice(&12u16.to_be_bytes());
        assert_eq!(parse(&p).unwrap().payload_len, 4);
        p[25] = 40;
        assert_eq!(parse(&p), Err(ParseError::InvalidLength));
    }
    #[test]
    fn ipv6_extensions() {
        let mut p = vec![0; 56];
        p[0] = 0x60;
        p[5] = 16;
        p[6] = 60;
        p[40] = 17;
        p[52..54].copy_from_slice(&8u16.to_be_bytes());
        assert_eq!(parse(&p).unwrap().flow.transport, Transport::Udp);
        p[6] = 44;
        assert_eq!(parse(&p), Err(ParseError::Fragmented));
    }
    #[test]
    fn ipv6_rejects_bad_extension() {
        let mut p = vec![0; 48];
        p[0] = 0x60;
        p[5] = 8;
        p[6] = 60;
        p[41] = 255;
        assert_eq!(parse(&p), Err(ParseError::Truncated));
    }
    #[test]
    fn arbitrary_bytes_do_not_panic() {
        let mut state = 1u32;
        for len in 0..256 {
            let mut data = vec![0; len];
            for x in &mut data {
                state = state.wrapping_mul(1664525).wrapping_add(1013904223);
                *x = (state >> 24) as u8;
            }
            let _ = parse(&data);
        }
    }
}

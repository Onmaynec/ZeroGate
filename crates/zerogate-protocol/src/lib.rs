//! Наблюдение за протоколами. Анализируется один пакет, не TCP-поток.
//! Содержимое и имена хостов не возвращаются и не хранятся.
#![forbid(unsafe_code)]
use zerogate_packet::{PacketInfo, Transport};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Observation {
    Empty,
    HttpRequest { host: bool },
    TlsClientHello { sni: bool, ech: bool },
    DnsQuery,
    DnsResponse { rcode: u8, truncated: bool },
    QuicInitial,
    QuicZeroRtt,
    QuicHandshake,
    QuicRetry,
    QuicVersionNegotiation,
    Incomplete,
    Malformed,
    Unknown,
}

pub fn inspect(info: &PacketInfo, packet: &[u8]) -> Observation {
    let Some(payload) = info.payload(packet) else {
        return Observation::Malformed;
    };
    if info.flow.transport == Transport::Udp
        && (info.flow.source_port == 53 || info.flow.destination_port == 53)
    {
        return dns(payload);
    }
    // TCP segments are not DNS message boundaries. Only the SYN-anchored
    // stream observer can classify framed DNS on port 53.
    if info.flow.transport == Transport::Tcp
        && (info.flow.source_port == 53 || info.flow.destination_port == 53)
    {
        return if payload.is_empty() {
            Observation::Empty
        } else {
            Observation::Unknown
        };
    }
    inspect_payload(info.flow.transport, payload)
}
/// Наблюдение над непрерывным префиксом или полезной нагрузкой одного пакета.
pub fn inspect_payload(transport: Transport, payload: &[u8]) -> Observation {
    if payload.is_empty() {
        return Observation::Empty;
    }
    match transport {
        Transport::Tcp if payload[0] == 22 => tls(payload),
        Transport::Tcp => http(payload),
        Transport::Udp => quic(payload),
    }
}

#[derive(Clone, Copy)]
struct Cursor<'a>(&'a [u8]);
impl<'a> Cursor<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let (a, b) = self.0.split_at_checked(n)?;
        self.0 = b;
        Some(a)
    }
    fn byte(&mut self) -> Option<u8> {
        Some(self.take(1)?[0])
    }
    fn word(&mut self) -> Option<usize> {
        Some(u16::from_be_bytes(self.take(2)?.try_into().ok()?) as usize)
    }
    fn vector8(&mut self) -> Option<&'a [u8]> {
        let n = self.byte()? as usize;
        self.take(n)
    }
    fn vector16(&mut self) -> Option<&'a [u8]> {
        let n = self.word()?;
        self.take(n)
    }
    fn empty(&self) -> bool {
        self.0.is_empty()
    }
}

const TLS_HANDSHAKE_LIMIT: usize = 16_384;
const TLS_RECORD_LIMIT: usize = 8;
pub const TLS_PREFIX_LIMIT: usize = TLS_HANDSHAKE_LIMIT + 5 * TLS_RECORD_LIMIT;

fn tls_record(data: &[u8]) -> Result<(&[u8], &[u8]), Observation> {
    if data.len() < 5 {
        return Err(Observation::Incomplete);
    }
    if data[0] != 22 || data[1] != 3 || data[2] > 4 {
        return Err(Observation::Unknown);
    }
    let len = u16::from_be_bytes([data[3], data[4]]) as usize;
    if !(1..=16_384).contains(&len) {
        return Err(Observation::Malformed);
    }
    let Some((record, rest)) = data[5..].split_at_checked(len) else {
        return Err(Observation::Incomplete);
    };
    Ok((record, rest))
}
fn handshake(data: &[u8]) -> Option<Observation> {
    if data.first().is_some_and(|b| *b != 1) {
        return Some(Observation::Unknown);
    }
    if data.len() < 4 {
        return None;
    }
    let len = ((data[1] as usize) << 16) | ((data[2] as usize) << 8) | data[3] as usize;
    if len > TLS_HANDSHAKE_LIMIT - 4 {
        return Some(Observation::Malformed);
    }
    let hello = data.get(4..4 + len)?;
    Some(match client_hello(hello) {
        Some((sni, ech)) => Observation::TlsClientHello { sni, ech },
        None => Observation::Malformed,
    })
}
fn tls(data: &[u8]) -> Observation {
    let (first, mut rest) = match tls_record(data) {
        Ok(x) => x,
        Err(e) => return e,
    };
    // Обычная запись анализируется без выделения памяти.
    if let Some(result) = handshake(first) {
        return result;
    }
    if rest.is_empty() {
        return Observation::Incomplete;
    }
    // Сбор фрагментов одного handshake, не дешифрование и не полная TLS-сессия.
    let mut joined = first.to_vec();
    for index in 1..TLS_RECORD_LIMIT {
        let (record, next) = match tls_record(rest) {
            Ok(x) => x,
            Err(Observation::Unknown) => return Observation::Malformed,
            Err(e) => return e,
        };
        let room = TLS_HANDSHAKE_LIMIT - joined.len();
        joined.extend_from_slice(&record[..record.len().min(room)]);
        if let Some(result) = handshake(&joined) {
            return result;
        }
        if joined.len() >= TLS_HANDSHAKE_LIMIT {
            return Observation::Malformed;
        }
        rest = next;
        if rest.is_empty() && index + 1 < TLS_RECORD_LIMIT {
            return Observation::Incomplete;
        }
    }
    Observation::Malformed
}
fn client_hello(hello: &[u8]) -> Option<(bool, bool)> {
    let mut c = Cursor(hello);
    let legacy = c.take(2)?;
    if legacy[0] != 3 || legacy[1] > 3 {
        return None;
    }
    c.take(32)?;
    if c.vector8()?.len() > 32 {
        return None;
    }
    let suites = c.vector16()?;
    if suites.is_empty() || suites.len() % 2 != 0 {
        return None;
    }
    if c.vector8()?.is_empty() {
        return None;
    }
    if c.empty() {
        return Some((false, false));
    }
    let mut ext = Cursor(c.vector16()?);
    if !c.empty() {
        return None;
    }
    let mut sni = false;
    let mut ech = false;
    let mut seen_sni = false;
    // Ограничиваем число расширений независимо от размера записи.
    for _ in 0..128 {
        if ext.empty() {
            return Some((sni, ech));
        }
        let kind = ext.word()?;
        let body = ext.vector16()?;
        match kind {
            0 => {
                if seen_sni {
                    return None;
                }
                seen_sni = true;
                sni = has_sni(body)?;
            }
            0xfe0d => {
                if ech || body.is_empty() {
                    return None;
                }
                ech = true;
            }
            _ => {}
        }
    }
    if ext.empty() {
        Some((sni, ech))
    } else {
        None
    }
}
fn has_sni(body: &[u8]) -> Option<bool> {
    let mut c = Cursor(body);
    let mut names = Cursor(c.vector16()?);
    if !c.empty() || names.empty() {
        return None;
    }
    // RFC 6066 определяет только тип host_name. Не интерпретируем неизвестное кодирование.
    if names.byte()? != 0 {
        return None;
    }
    let host = names.vector16()?;
    if !names.empty()
        || host.is_empty()
        || host.len() > 253
        || !host
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
    {
        return None;
    }
    Some(true)
}
fn http(data: &[u8]) -> Observation {
    const METHODS: [&[u8]; 9] = [
        b"GET ",
        b"POST ",
        b"HEAD ",
        b"PUT ",
        b"DELETE ",
        b"OPTIONS ",
        b"PATCH ",
        b"CONNECT ",
        b"TRACE ",
    ];
    if !METHODS.iter().any(|m| data.starts_with(m)) {
        return if METHODS.iter().any(|m| m.starts_with(data)) {
            Observation::Incomplete
        } else {
            Observation::Unknown
        };
    }
    let bounded = &data[..data.len().min(8192)];
    let Some(end) = bounded.windows(4).position(|w| w == b"\r\n\r\n") else {
        return if data.len() >= 8192 {
            Observation::Malformed
        } else {
            Observation::Incomplete
        };
    };
    let headers = &bounded[..end + 2];
    let Some(line_end) = headers.windows(2).position(|w| w == b"\r\n") else {
        return Observation::Malformed;
    };
    let first = &headers[..line_end];
    let mut fields = first.split(|b| *b == b' ');
    let _ = fields.next();
    let Some(target) = fields.next() else {
        return Observation::Malformed;
    };
    if target.is_empty()
        || target.iter().any(|b| b.is_ascii_control())
        || !matches!(fields.next(), Some(b"HTTP/1.0" | b"HTTP/1.1"))
        || fields.next().is_some()
    {
        return Observation::Malformed;
    }
    let mut rest = &headers[line_end + 2..];
    let mut host = false;
    for _ in 0..128 {
        if rest.is_empty() {
            return Observation::HttpRequest { host };
        }
        let Some(end) = rest.windows(2).position(|s| s == b"\r\n") else {
            return Observation::Malformed;
        };
        let line = &rest[..end];
        rest = &rest[end + 2..];
        let Some(colon) = line.iter().position(|b| *b == b':') else {
            return Observation::Malformed;
        };
        let name = &line[..colon];
        let value = &line[colon + 1..];
        if name.is_empty()
            || !name
                .iter()
                .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(b))
            || value.iter().any(|b| b.is_ascii_control() && *b != b'\t')
        {
            return Observation::Malformed;
        }
        if name.eq_ignore_ascii_case(b"host") {
            if host || value.iter().all(|b| b.is_ascii_whitespace()) {
                return Observation::Malformed;
            }
            host = true;
        }
    }
    if rest.is_empty() {
        Observation::HttpRequest { host }
    } else {
        Observation::Malformed
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DnsError {
    Incomplete,
    Malformed,
}

/// Возвращает позицию после имени, корректно обрабатывая только ограниченные
/// обратные compression pointers. Содержимое имени не декодируется и не сохраняется.
fn dns_name_end(message: &[u8], start: usize) -> Result<usize, DnsError> {
    let mut pos = start;
    let mut resume = None;
    let mut expanded_len = 1usize;
    let mut jumps = 0usize;
    loop {
        let label = *message.get(pos).ok_or(DnsError::Incomplete)?;
        match label & 0xc0 {
            0x00 => {
                pos += 1;
                if label == 0 {
                    return Ok(resume.unwrap_or(pos));
                }
                expanded_len = expanded_len.saturating_add(usize::from(label) + 1);
                if expanded_len > 255 {
                    return Err(DnsError::Malformed);
                }
                let end = pos
                    .checked_add(usize::from(label))
                    .ok_or(DnsError::Malformed)?;
                message.get(pos..end).ok_or(DnsError::Incomplete)?;
                pos = end;
            }
            0xc0 => {
                let low_pos = pos.checked_add(1).ok_or(DnsError::Malformed)?;
                let low = *message.get(low_pos).ok_or(DnsError::Incomplete)?;
                let pointer = (usize::from(label & 0x3f) << 8) | usize::from(low);
                // RFC 1035 compression points backwards to an earlier name/label.
                if pointer < 12 || pointer >= pos {
                    return Err(DnsError::Malformed);
                }
                if resume.is_none() {
                    resume = Some(pos + 2);
                }
                jumps += 1;
                if jumps > 32 {
                    return Err(DnsError::Malformed);
                }
                pos = pointer;
            }
            _ => return Err(DnsError::Malformed),
        }
    }
}

/// Структурная диагностика DNS поверх UDP/53. Имена, ответы и RDATA не сохраняются.
fn dns(data: &[u8]) -> Observation {
    if data.len() < 12 {
        return Observation::Incomplete;
    }
    let flags = u16::from_be_bytes([data[2], data[3]]);
    let opcode = (flags >> 11) & 0x0f;
    if opcode != 0 {
        return Observation::Unknown;
    }
    if flags & 0x0040 != 0 {
        return Observation::Malformed;
    }
    let response = flags & 0x8000 != 0;
    let rcode = (flags & 0x000f) as u8;
    if !response && rcode != 0 {
        return Observation::Malformed;
    }
    let questions = usize::from(u16::from_be_bytes([data[4], data[5]]));
    let answers = usize::from(u16::from_be_bytes([data[6], data[7]]));
    let authority = usize::from(u16::from_be_bytes([data[8], data[9]]));
    let additional = usize::from(u16::from_be_bytes([data[10], data[11]]));
    if questions > 128 || answers + authority + additional > 512 || (!response && questions == 0) {
        return Observation::Malformed;
    }

    let mut offset = 12usize;
    for _ in 0..questions {
        offset = match dns_name_end(data, offset) {
            Ok(end) => end,
            Err(DnsError::Incomplete) => return Observation::Incomplete,
            Err(DnsError::Malformed) => return Observation::Malformed,
        };
        let Some(end) = offset.checked_add(4) else {
            return Observation::Malformed;
        };
        if data.get(offset..end).is_none() {
            return Observation::Incomplete;
        }
        offset = end;
    }
    for _ in 0..(answers + authority + additional) {
        offset = match dns_name_end(data, offset) {
            Ok(end) => end,
            Err(DnsError::Incomplete) => return Observation::Incomplete,
            Err(DnsError::Malformed) => return Observation::Malformed,
        };
        let Some(fixed_end) = offset.checked_add(10) else {
            return Observation::Malformed;
        };
        let Some(fixed) = data.get(offset..fixed_end) else {
            return Observation::Incomplete;
        };
        let data_len = usize::from(u16::from_be_bytes([fixed[8], fixed[9]]));
        let Some(end) = fixed_end.checked_add(data_len) else {
            return Observation::Malformed;
        };
        if data.get(fixed_end..end).is_none() {
            return Observation::Incomplete;
        }
        offset = end;
    }
    if offset != data.len() {
        return Observation::Malformed;
    }
    if response {
        Observation::DnsResponse {
            rcode,
            truncated: flags & 0x0200 != 0,
        }
    } else {
        Observation::DnsQuery
    }
}

/// Diagnostic budget, not the protocol's maximum (65535 bytes).
pub const DNS_TCP_MESSAGE_LIMIT: usize = 16_384;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DnsTcpFrame {
    Complete {
        observation: Observation,
        consumed: usize,
    },
    Incomplete,
    Malformed,
    Limit,
}

/// Parse one length-prefixed DNS message at a known TCP stream boundary.
/// A complete frame with a truncated DNS body is malformed, not pending.
pub fn inspect_dns_tcp_frame(data: &[u8]) -> DnsTcpFrame {
    if data.len() < 2 {
        return DnsTcpFrame::Incomplete;
    }
    let len = usize::from(u16::from_be_bytes([data[0], data[1]]));
    if len < 12 {
        return DnsTcpFrame::Malformed;
    }
    if len > DNS_TCP_MESSAGE_LIMIT {
        return DnsTcpFrame::Limit;
    }
    let Some(message) = data.get(2..2 + len) else {
        return DnsTcpFrame::Incomplete;
    };
    match dns(message) {
        Observation::Incomplete | Observation::Malformed => DnsTcpFrame::Malformed,
        observation => DnsTcpFrame::Complete {
            observation,
            consumed: len + 2,
        },
    }
}

fn quic_varint(data: &[u8], offset: usize) -> Result<(u64, usize), Observation> {
    let first = *data.get(offset).ok_or(Observation::Incomplete)?;
    let width = 1usize << (first >> 6);
    let end = offset.checked_add(width).ok_or(Observation::Malformed)?;
    let bytes = data.get(offset..end).ok_or(Observation::Incomplete)?;
    let mut value = u64::from(bytes[0] & 0x3f);
    for byte in &bytes[1..] {
        value = (value << 8) | u64::from(*byte);
    }
    Ok((value, width))
}

/// Ограниченная классификация QUIC v1/v2 long headers. Payload не дешифруется.
fn quic(data: &[u8]) -> Observation {
    let Some(&first) = data.first() else {
        return Observation::Empty;
    };
    if first & 0x80 == 0 {
        return Observation::Unknown;
    }
    if data.len() < 5 {
        return Observation::Incomplete;
    }
    let version = u32::from_be_bytes(data[1..5].try_into().unwrap());
    let mut offset = 5usize;

    let Some(&dcid_len) = data.get(offset) else {
        return Observation::Incomplete;
    };
    offset += 1;
    if dcid_len > 20 {
        return Observation::Malformed;
    }
    let Some(end) = offset.checked_add(usize::from(dcid_len)) else {
        return Observation::Malformed;
    };
    if data.get(offset..end).is_none() {
        return Observation::Incomplete;
    }
    offset = end;

    let Some(&scid_len) = data.get(offset) else {
        return Observation::Incomplete;
    };
    offset += 1;
    if scid_len > 20 {
        return Observation::Malformed;
    }
    let Some(end) = offset.checked_add(usize::from(scid_len)) else {
        return Observation::Malformed;
    };
    if data.get(offset..end).is_none() {
        return Observation::Incomplete;
    }
    offset = end;

    if version == 0 {
        let versions_len = data.len() - offset;
        return if versions_len >= 4 && versions_len % 4 == 0 {
            Observation::QuicVersionNegotiation
        } else if versions_len < 4 {
            Observation::Incomplete
        } else {
            Observation::Malformed
        };
    }
    if !matches!(version, 1 | 0x6b33_43cf) {
        return Observation::Unknown;
    }
    if first & 0x40 == 0 {
        return Observation::Malformed;
    }

    let packet_type = (first >> 4) & 0x03;
    let kind = if version == 1 {
        match packet_type {
            0 => Observation::QuicInitial,
            1 => Observation::QuicZeroRtt,
            2 => Observation::QuicHandshake,
            _ => Observation::QuicRetry,
        }
    } else {
        match packet_type {
            0 => Observation::QuicRetry,
            1 => Observation::QuicInitial,
            2 => Observation::QuicZeroRtt,
            _ => Observation::QuicHandshake,
        }
    };
    if kind == Observation::QuicRetry {
        return if data.len().saturating_sub(offset) >= 16 {
            Observation::QuicRetry
        } else {
            Observation::Incomplete
        };
    }
    if kind == Observation::QuicInitial {
        let (token_len, width) = match quic_varint(data, offset) {
            Ok(value) => value,
            Err(error) => return error,
        };
        offset += width;
        let Ok(token_len) = usize::try_from(token_len) else {
            return Observation::Malformed;
        };
        let Some(end) = offset.checked_add(token_len) else {
            return Observation::Malformed;
        };
        if data.get(offset..end).is_none() {
            return Observation::Incomplete;
        }
        offset = end;
    }
    let (packet_len, width) = match quic_varint(data, offset) {
        Ok(value) => value,
        Err(error) => return error,
    };
    offset += width;
    if packet_len == 0 {
        return Observation::Malformed;
    }
    let Ok(packet_len) = usize::try_from(packet_len) else {
        return Observation::Malformed;
    };
    let Some(end) = offset.checked_add(packet_len) else {
        return Observation::Malformed;
    };
    if data.get(offset..end).is_none() {
        return Observation::Incomplete;
    }
    kind
}

#[cfg(test)]
mod tests {
    use super::*;
    use zerogate_packet::parse;

    fn dns_query() -> Vec<u8> {
        let mut data = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        data.extend([7]);
        data.extend(b"example");
        data.extend([3]);
        data.extend(b"com");
        data.extend([0, 0, 1, 0, 1]);
        data
    }

    fn udp_packet(source_port: u16, destination_port: u16, payload: &[u8]) -> Vec<u8> {
        let mut packet = vec![0; 28 + payload.len()];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&((28 + payload.len()) as u16).to_be_bytes());
        packet[9] = 17;
        packet[12..16].copy_from_slice(&[192, 0, 2, 2]);
        packet[16..20].copy_from_slice(&[192, 0, 2, 1]);
        packet[20..22].copy_from_slice(&source_port.to_be_bytes());
        packet[22..24].copy_from_slice(&destination_port.to_be_bytes());
        packet[24..26].copy_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
        packet[28..].copy_from_slice(payload);
        packet
    }

    fn udp_packet_v6(source_port: u16, destination_port: u16, payload: &[u8]) -> Vec<u8> {
        let udp_len = 8 + payload.len();
        let mut packet = vec![0; 40 + udp_len];
        packet[0] = 0x60;
        packet[4..6].copy_from_slice(&(udp_len as u16).to_be_bytes());
        packet[6] = 17;
        packet[7] = 64;
        packet[8..24]
            .copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
        packet[24..40].copy_from_slice(&[
            0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x53,
        ]);
        packet[40..42].copy_from_slice(&source_port.to_be_bytes());
        packet[42..44].copy_from_slice(&destination_port.to_be_bytes());
        packet[44..46].copy_from_slice(&(udp_len as u16).to_be_bytes());
        packet[48..].copy_from_slice(payload);
        packet
    }

    fn hello(add_sni: bool, add_ech: bool) -> Vec<u8> {
        let mut h = vec![3, 3];
        h.extend([0; 32]);
        h.push(0);
        h.extend([0, 2, 0x13, 1, 1, 0]);
        let mut e = Vec::new();
        if add_sni {
            e.extend([0, 0, 0, 16, 0, 14, 0, 0, 11]);
            e.extend(b"example.org");
        }
        if add_ech {
            e.extend([0xfe, 0x0d, 0, 1, 0]);
        }
        h.extend((e.len() as u16).to_be_bytes());
        h.extend(e);
        let n = h.len();
        let mut rec = vec![22, 3, 1];
        rec.extend(((n + 4) as u16).to_be_bytes());
        rec.extend([1, 0, (n >> 8) as u8, n as u8]);
        rec.extend(h);
        rec
    }
    #[test]
    fn sees_tls_metadata_only() {
        assert_eq!(
            tls(&hello(true, true)),
            Observation::TlsClientHello {
                sni: true,
                ech: true
            }
        );
        assert_eq!(
            tls(&hello(false, false)),
            Observation::TlsClientHello {
                sni: false,
                ech: false
            }
        );
    }
    #[test]
    fn client_hello_across_records_and_partial_headers() {
        let original = hello(true, true);
        let mut records = Vec::new();
        for part in original[5..].chunks(20) {
            records.extend([22, 3, 1]);
            records.extend((part.len() as u16).to_be_bytes());
            records.extend(part);
        }
        assert_eq!(
            tls(&records),
            Observation::TlsClientHello {
                sni: true,
                ech: true
            }
        );
        for i in 0..records.len() {
            assert!(!matches!(
                tls(&records[..i]),
                Observation::TlsClientHello { .. }
            ));
        }
        let mut header_split = Vec::new();
        let data = &original[5..];
        for part in [&data[..1], &data[1..3], &data[3..]] {
            header_split.extend([22, 3, 1]);
            header_split.extend((part.len() as u16).to_be_bytes());
            header_split.extend(part);
        }
        assert_eq!(
            tls(&header_split),
            Observation::TlsClientHello {
                sni: true,
                ech: true
            }
        );
        header_split[6] = 23;
        assert_eq!(tls(&header_split), Observation::Malformed);
    }
    #[test]
    fn rejects_record_and_handshake_limits() {
        let mut data = Vec::new();
        for x in [1, 0, 0x10, 0, 0, 0, 0, 0, 0] {
            data.extend([22, 3, 1, 0, 1, x]);
        }
        assert_eq!(tls(&data), Observation::Malformed);
        assert_eq!(
            tls(&[22, 3, 1, 0, 4, 1, 0xff, 0xff, 0xff]),
            Observation::Malformed
        );
        assert_eq!(tls(&[22, 3, 1, 0, 0]), Observation::Malformed);
    }
    #[test]
    fn truncation_is_not_tls_success() {
        let h = hello(true, false);
        for i in 0..h.len() {
            assert!(!matches!(tls(&h[..i]), Observation::TlsClientHello { .. }));
        }
    }
    #[test]
    fn rejects_bad_extension() {
        let mut h = hello(true, false);
        h[50] = 255;
        assert!(!matches!(tls(&h), Observation::TlsClientHello { .. }));
    }
    #[test]
    fn http_host_case_insensitive() {
        assert_eq!(
            http(b"GET / HTTP/1.1\r\nhOsT: example.org\r\n\r\n"),
            Observation::HttpRequest { host: true }
        );
        assert_eq!(
            http(b"HEAD / HTTP/1.0\r\n\r\n"),
            Observation::HttpRequest { host: false }
        );
    }
    #[test]
    fn http_rejects_duplicate_and_invalid() {
        assert_eq!(
            http(b"GET / HTTP/1.1\r\nHost: a\r\nhost: b\r\n\r\n"),
            Observation::Malformed
        );
        assert_eq!(
            http(b"GET / HTTP/1.1\r\nHost : a\r\n\r\n"),
            Observation::Malformed
        );
        assert_eq!(http(b"GET / HTTP/1.1\r\n"), Observation::Incomplete);
    }
    #[test]
    fn exact_header_and_extension_count_limits() {
        let mut request = b"HEAD / HTTP/1.0\r\n".to_vec();
        for _ in 0..128 {
            request.extend(b"X-A: b\r\n");
        }
        request.extend(b"\r\n");
        assert_eq!(http(&request), Observation::HttpRequest { host: false });
        request.splice(
            request.len() - 2..request.len() - 2,
            b"X-B: c\r\n".iter().copied(),
        );
        assert_eq!(http(&request), Observation::Malformed);
        let mut h = hello(false, false)[9..].to_vec();
        h.truncate(41);
        for n in [128u16, 129] {
            let mut body = h.clone();
            body.extend((n * 4).to_be_bytes());
            for i in 0..n {
                body.extend((0x1000 + i).to_be_bytes());
                body.extend([0, 0]);
            }
            assert_eq!(
                client_hello(&body),
                if n == 128 { Some((false, false)) } else { None }
            );
        }
    }
    #[test]
    fn dns_queries_responses_and_compression_are_structurally_checked() {
        assert_eq!(dns(&dns_query()), Observation::DnsQuery);

        let mut response = dns_query();
        response[2..4].copy_from_slice(&0x8180u16.to_be_bytes());
        response[6..8].copy_from_slice(&1u16.to_be_bytes());
        response.extend([0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 1, 2, 3, 4]);
        assert_eq!(
            dns(&response),
            Observation::DnsResponse {
                rcode: 0,
                truncated: false
            }
        );

        let mut nxdomain = dns_query();
        nxdomain[2..4].copy_from_slice(&0x8183u16.to_be_bytes());
        assert_eq!(
            dns(&nxdomain),
            Observation::DnsResponse {
                rcode: 3,
                truncated: false
            }
        );
        let mut truncated = dns_query();
        truncated[2..4].copy_from_slice(&0x8380u16.to_be_bytes());
        assert_eq!(
            dns(&truncated),
            Observation::DnsResponse {
                rcode: 0,
                truncated: true
            }
        );
    }

    #[test]
    fn dns_rejects_pointer_loops_truncation_and_trailing_data() {
        assert_eq!(dns(&[0; 8]), Observation::Incomplete);
        let mut looped = dns_query();
        looped[12..14].copy_from_slice(&[0xc0, 0x0c]);
        assert_eq!(dns(&looped), Observation::Malformed);

        let mut truncated = dns_query();
        truncated.pop();
        assert_eq!(dns(&truncated), Observation::Incomplete);

        let mut trailing = dns_query();
        trailing.push(0);
        assert_eq!(dns(&trailing), Observation::Malformed);
    }

    #[test]
    fn dns_inspection_is_scoped_to_port_53() {
        let payload = dns_query();
        let packet = udp_packet(53000, 53, &payload);
        let info = parse(&packet).unwrap();
        assert_eq!(inspect(&info, &packet), Observation::DnsQuery);

        let packet = udp_packet(53000, 443, &payload);
        let info = parse(&packet).unwrap();
        assert_eq!(inspect(&info, &packet), Observation::Unknown);
    }

    #[test]
    fn dns_and_quic_inspection_support_ipv6_udp() {
        let dns = dns_query();
        let packet = udp_packet_v6(53000, 53, &dns);
        let info = parse(&packet).unwrap();
        assert_eq!(
            info.flow.destination,
            "2001:db8::53".parse::<std::net::IpAddr>().unwrap()
        );
        assert_eq!(inspect(&info, &packet), Observation::DnsQuery);

        let quic_initial = [0xc0, 0, 0, 0, 1, 0, 0, 0, 1, 0x01];
        let packet = udp_packet_v6(53000, 443, &quic_initial);
        let info = parse(&packet).unwrap();
        assert_eq!(inspect(&info, &packet), Observation::QuicInitial);
    }

    #[test]
    fn quic_v1_v2_and_version_negotiation_headers() {
        let initial_v1 = [0xc0, 0, 0, 0, 1, 1, 0xaa, 0, 0, 1, 0x01];
        assert_eq!(quic(&initial_v1), Observation::QuicInitial);

        let zero_rtt_v1 = [0xd0, 0, 0, 0, 1, 0, 0, 1, 0x01];
        assert_eq!(quic(&zero_rtt_v1), Observation::QuicZeroRtt);

        let handshake_v1 = [0xe0, 0, 0, 0, 1, 0, 0, 1, 0x01];
        assert_eq!(quic(&handshake_v1), Observation::QuicHandshake);

        let mut retry_v1 = vec![0xf0, 0, 0, 0, 1, 0, 0];
        retry_v1.extend([0xaa; 16]);
        assert_eq!(quic(&retry_v1), Observation::QuicRetry);

        let initial_v2 = [0xd0, 0x6b, 0x33, 0x43, 0xcf, 0, 0, 0, 1, 0x01];
        assert_eq!(quic(&initial_v2), Observation::QuicInitial);

        let version_negotiation = [0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        assert_eq!(
            quic(&version_negotiation),
            Observation::QuicVersionNegotiation
        );
    }

    #[test]
    fn quic_varint_supports_all_encoded_widths() {
        assert_eq!(quic_varint(&[0x01], 0), Ok((1, 1)));
        assert_eq!(quic_varint(&[0x40, 0x01], 0), Ok((1, 2)));
        assert_eq!(quic_varint(&[0x80, 0, 0, 1], 0), Ok((1, 4)));
        assert_eq!(quic_varint(&[0xc0, 0, 0, 0, 0, 0, 0, 1], 0), Ok((1, 8)));
        assert_eq!(quic_varint(&[0x40], 0), Err(Observation::Incomplete));
    }

    #[test]
    fn quic_rejects_bad_lengths_and_unknown_versions_safely() {
        assert_eq!(quic(&[0x40, 0, 0, 0, 1, 0, 0]), Observation::Unknown);
        assert_eq!(quic(&[0xc0, 0, 0, 0]), Observation::Incomplete);
        assert_eq!(quic(&[0xc0, 0, 0, 0, 1, 21]), Observation::Malformed);
        assert_eq!(
            quic(&[0xc0, 0, 0, 0, 1, 0, 0, 0, 2, 0]),
            Observation::Incomplete
        );
        assert_eq!(quic(&[0xc0, 0, 0, 0, 9, 0, 0]), Observation::Unknown);
    }
    #[test]
    fn malformed_inputs_do_not_panic() {
        let mut s = 13u32;
        for len in 1..512 {
            let mut b = vec![0; len];
            for x in &mut b {
                s = s.wrapping_mul(1664525).wrapping_add(1013904223);
                *x = (s >> 24) as u8;
            }
            let _ = (tls(&b), http(&b), quic(&b));
        }
    }
}

#[cfg(test)]
mod dns_tcp_tests {
    use super::*;

    fn query() -> Vec<u8> {
        let mut frame = vec![0, 17, 0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        frame.extend_from_slice(&[0, 0, 1, 0, 1]);
        frame
    }

    #[test]
    fn partial_and_concatenated_frames() {
        let frame = query();
        for end in 0..frame.len() {
            assert_eq!(
                inspect_dns_tcp_frame(&frame[..end]),
                DnsTcpFrame::Incomplete
            );
        }
        let mut pair = frame.clone();
        pair.extend_from_slice(&frame);
        assert_eq!(
            inspect_dns_tcp_frame(&pair),
            DnsTcpFrame::Complete {
                observation: Observation::DnsQuery,
                consumed: frame.len(),
            }
        );
        let mut response = frame;
        response[4] = 0x83;
        response[5] = 3;
        assert_eq!(
            inspect_dns_tcp_frame(&response),
            DnsTcpFrame::Complete {
                observation: Observation::DnsResponse {
                    rcode: 3,
                    truncated: true,
                },
                consumed: response.len(),
            }
        );
    }

    #[test]
    fn rejects_invalid_length_and_truncated_body() {
        assert_eq!(inspect_dns_tcp_frame(&[0, 0]), DnsTcpFrame::Malformed);
        assert_eq!(inspect_dns_tcp_frame(&[0xff, 0xff]), DnsTcpFrame::Limit);
        let mut frame = query();
        frame[1] = 16;
        frame.pop();
        assert_eq!(inspect_dns_tcp_frame(&frame), DnsTcpFrame::Malformed);
    }
}

//! Наблюдение за протоколами. Анализируется один пакет, не TCP-поток.
//! Содержимое и имена хостов не возвращаются и не хранятся.
#![forbid(unsafe_code)]
use zerogate_packet::{PacketInfo, Transport};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Observation {
    Empty,
    HttpRequest { host: bool },
    TlsClientHello { sni: bool, ech: bool },
    QuicLongHeader,
    Incomplete,
    Malformed,
    Unknown,
}

pub fn inspect(info: &PacketInfo, packet: &[u8]) -> Observation {
    let Some(payload) = info.payload(packet) else {
        return Observation::Malformed;
    };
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
fn quic(data: &[u8]) -> Observation {
    // Только кандидат QUIC v1/v2 с long header, без разбора зашифрованного Initial.
    if data[0] & 0xc0 != 0xc0 {
        return Observation::Unknown;
    }
    if data.len() < 7 {
        return Observation::Incomplete;
    }
    let mut c = Cursor(&data[1..]);
    let version = c
        .take(4)
        .and_then(|v| v.try_into().ok())
        .map(u32::from_be_bytes);
    if !matches!(version, Some(1 | 0x6b3343cf)) {
        return Observation::Unknown;
    }
    match (|| {
        let dcid = c.vector8()?;
        let scid = c.vector8()?;
        Some(dcid.len() <= 20 && scid.len() <= 20 && !c.empty())
    })() {
        Some(true) => Observation::QuicLongHeader,
        Some(false) => Observation::Malformed,
        None => Observation::Incomplete,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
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
    fn quic_candidate_not_arbitrary_udp() {
        assert_eq!(
            quic(&[0xc0, 0, 0, 0, 1, 1, 1, 0, 0]),
            Observation::QuicLongHeader
        );
        assert_eq!(quic(&[0x40, 0, 0, 0, 1, 1, 1, 0, 0]), Observation::Unknown);
        assert_eq!(quic(&[0xc0, 0, 0, 0, 1, 20, 1]), Observation::Incomplete);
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

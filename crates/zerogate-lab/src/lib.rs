//! Детерминированный автономный стенд на синтетических пакетах; без сетевого I/O.
#![forbid(unsafe_code)]
use serde::Serialize;
use std::time::{Duration, Instant};
use zerogate_engine::{normalize_tcp, verify_tcp_checksums, Engine, Outcome};
use zerogate_packet::{parse, FlowKey};
use zerogate_strategy::{Operation, Protocol, Strategy};
use zerogate_stream::StreamTable;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Scenario {
    Tcp4,
    Tcp6,
    Tls4,
    Tls6,
}
impl Scenario {
    pub fn from_name(name: &str) -> Result<Self, String> {
        match name {
            "tcp4" => Ok(Self::Tcp4),
            "tcp6" => Ok(Self::Tcp6),
            "tls4" => Ok(Self::Tls4),
            "tls6" => Ok(Self::Tls6),
            _ => Err("Сценарии: tcp4, tcp6, tls4, tls6".into()),
        }
    }
    fn ipv6(self) -> bool {
        matches!(self, Self::Tcp6 | Self::Tls6)
    }
    fn tls(self) -> bool {
        matches!(self, Self::Tls4 | Self::Tls6)
    }
}
#[derive(Debug, Serialize)]
pub struct Report {
    pub schema_version: u32,
    pub scenario: Scenario,
    pub strategy_id: String,
    pub strategy_version: String,
    pub operation: &'static str,
    pub outcome: Outcome,
    pub input_packets: usize,
    pub output_packets: usize,
    pub input_payload_bytes: usize,
    pub output_payload_bytes: usize,
    pub payload_unchanged: bool,
    pub flow_unchanged: bool,
    pub sequence_contiguous: bool,
    pub checksums_valid: bool,
    pub flags_valid: bool,
    pub reassembly_in_order: bool,
    pub reassembly_reversed_with_duplicate: bool,
    pub passed: bool,
    pub live_network_tested: bool,
}
fn sample(v6: bool, seq: u32, flags: u8, data: &[u8]) -> Result<Vec<u8>, String> {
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
    normalize_tcp(&mut p)?;
    Ok(p)
}
fn tls_hello() -> Vec<u8> {
    let mut h = vec![3, 3];
    h.extend([0; 32]);
    h.push(0);
    h.extend([0, 2, 0x13, 1, 1, 0]);
    let mut ext = vec![0, 0, 0, 16, 0, 14, 0, 0, 11];
    ext.extend(b"example.org");
    h.extend((ext.len() as u16).to_be_bytes());
    h.extend(ext);
    let len = h.len();
    let mut r = vec![22, 3, 1];
    r.extend(((len + 4) as u16).to_be_bytes());
    r.extend([1, 0, (len >> 8) as u8, len as u8]);
    r.extend(h);
    r
}
fn reassemble(
    scenario: Scenario,
    packets: &[Vec<u8>],
    base: u32,
    reversed: bool,
) -> Result<bool, String> {
    let now = Instant::now();
    let mut table = StreamTable::new(1, Duration::from_secs(5), now);
    let syn = sample(scenario.ipv6(), base.wrapping_sub(1), 2, b"")?;
    table.observe(&parse(&syn).map_err(|e| format!("{e:?}"))?, &syn, now);
    let mut order = (0..packets.len()).collect::<Vec<_>>();
    if reversed {
        order.reverse();
        if let Some(&first) = order.first() {
            order.insert(0, first);
        }
    }
    for i in order {
        let p = &packets[i];
        table.observe(&parse(p).map_err(|e| format!("{e:?}"))?, p, now);
    }
    let stats = table.stats();
    Ok(stats.overlap_conflicts == 0
        && if scenario.tls() {
            stats.tls_client_hellos == 1 && stats.tls_sni_present == 1
        } else {
            stats.http_requests == 1 && stats.http_host_present == 1
        })
}
pub fn run(strategy: &Strategy, scenario: Scenario) -> Result<Report, String> {
    strategy.check_scope([Protocol::Tcp], false)?;
    let engine = Engine::compile(strategy)?;
    let data = if scenario.tls() {
        tls_hello()
    } else {
        b"GET / HTTP/1.1\r\nHost: example.org\r\n\r\n".to_vec()
    };
    let base = u32::MAX - 5;
    let input = sample(scenario.ipv6(), base, 0x18, &data)?;
    let flow: FlowKey = parse(&input).map_err(|e| format!("{e:?}"))?.flow;
    let execution = engine.execute(&input)?;
    let mut bytes = Vec::<u8>::new();
    let mut seq = base;
    let mut flow_ok = true;
    let mut seq_ok = true;
    let mut flags_ok = true;
    for (i, p) in execution.packets.iter().enumerate() {
        let info = parse(p).map_err(|e| format!("Результат не разбирается: {e:?}"))?;
        let tcp = info.tcp.ok_or("Не TCP")?;
        flow_ok &= info.flow == flow;
        seq_ok &= tcp.sequence == seq;
        flags_ok &= tcp.flags
            == if i + 1 == execution.packets.len() {
                0x18
            } else {
                0x10
            };
        let payload = info.payload(p).ok_or("Нет полезной нагрузки")?;
        seq = seq.wrapping_add(payload.len() as u32);
        bytes.extend_from_slice(payload);
    }
    let unchanged = bytes == data;
    let checksums = execution.packets.iter().all(|p| verify_tcp_checksums(p));
    let in_order = reassemble(scenario, &execution.packets, base, false)?;
    let reversed = reassemble(scenario, &execution.packets, base, true)?;
    let expected = match strategy.operations[0] {
        Operation::Direct {} => Outcome::Direct,
        Operation::TcpSplit { offset } if usize::from(offset) >= data.len() => {
            Outcome::OffsetOutsidePayload
        }
        Operation::TcpSplit { .. } => Outcome::Split,
    };
    let count_ok = execution.outcome == expected
        && match execution.outcome {
            Outcome::Split => execution.packets.len() == 2,
            _ => execution.packets == [input],
        };
    let passed =
        unchanged && flow_ok && seq_ok && checksums && flags_ok && in_order && reversed && count_ok;
    Ok(Report {
        schema_version: 1,
        scenario,
        strategy_id: strategy.id.clone(),
        strategy_version: strategy.version.clone(),
        operation: strategy.operation_name(),
        outcome: execution.outcome,
        input_packets: 1,
        output_packets: execution.packets.len(),
        input_payload_bytes: data.len(),
        output_payload_bytes: bytes.len(),
        payload_unchanged: unchanged,
        flow_unchanged: flow_ok,
        sequence_contiguous: seq_ok,
        checksums_valid: checksums,
        flags_valid: flags_ok,
        reassembly_in_order: in_order,
        reassembly_reversed_with_duplicate: reversed,
        passed,
        live_network_tested: false,
    })
}
#[cfg(test)]
mod tests {
    use super::*;
    fn strategy(offset: u16) -> Strategy {
        Strategy::parse(&format!("schema_version=1\nid='lab.split'\nversion='1.0.0'\nmin_engine='0.2.0-alpha.1'\nchannel='experimental'\nprotocols=['tcp']\n[[operations]]\nkind='tcp_split'\noffset={offset}")).unwrap()
    }
    #[test]
    fn all_scenarios_pass() {
        for scenario in [
            Scenario::Tcp4,
            Scenario::Tcp6,
            Scenario::Tls4,
            Scenario::Tls6,
        ] {
            let report = run(&strategy(8), scenario).unwrap();
            assert!(report.passed);
            assert!(!report.live_network_tested);
            assert_eq!(report.outcome, Outcome::Split);
            assert_eq!(report.output_packets, 2);
        }
    }
    #[test]
    fn oversized_offset_is_safe_fallback() {
        let r = run(&strategy(1460), Scenario::Tcp4).unwrap();
        assert!(r.passed);
        assert_eq!(r.outcome, Outcome::OffsetOutsidePayload);
        assert_eq!(r.output_packets, 1);
    }
    #[test]
    fn split_inside_method_prefix() {
        let r = run(&strategy(1), Scenario::Tcp4).unwrap();
        assert!(r.passed);
        assert_eq!(r.outcome, Outcome::Split);
    }
    #[test]
    fn direct_baseline() {
        let s = Strategy::parse(include_str!(
            "../../../profiles/strategies/baseline.direct.toml"
        ))
        .unwrap();
        let r = run(&s, Scenario::Tls4).unwrap();
        assert!(r.passed);
        assert_eq!(r.outcome, Outcome::Direct);
    }
}

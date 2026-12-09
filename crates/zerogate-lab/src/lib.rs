//! Детерминированный автономный стенд на синтетических пакетах; без сетевого I/O.
#![forbid(unsafe_code)]
use serde::{Deserialize, Serialize};
use std::time::{Duration, Instant};
use std::{
    collections::HashSet,
    io::Read,
    path::{Component, Path, PathBuf},
};
use zerogate_engine::{normalize_tcp, verify_tcp_checksums, Engine, Outcome, MAX_OUTPUT_PACKETS};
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
    Tls4Records,
    Tls6Records,
}
impl Scenario {
    pub const ALL: [Self; 6] = [
        Self::Tcp4,
        Self::Tcp6,
        Self::Tls4,
        Self::Tls6,
        Self::Tls4Records,
        Self::Tls6Records,
    ];
    pub fn from_name(name: &str) -> Result<Self, String> {
        match name {
            "tcp4" => Ok(Self::Tcp4),
            "tcp6" => Ok(Self::Tcp6),
            "tls4" => Ok(Self::Tls4),
            "tls6" => Ok(Self::Tls6),
            "tls4_records" => Ok(Self::Tls4Records),
            "tls6_records" => Ok(Self::Tls6Records),
            _ => Err("Сценарии: tcp4, tcp6, tls4, tls6, tls4_records, tls6_records".into()),
        }
    }
    fn ipv6(self) -> bool {
        matches!(self, Self::Tcp6 | Self::Tls6 | Self::Tls6Records)
    }
    fn tls(self) -> bool {
        matches!(
            self,
            Self::Tls4 | Self::Tls6 | Self::Tls4Records | Self::Tls6Records
        )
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
    pub expected_outcome: Outcome,
    pub input_packets: usize,
    pub output_packets: usize,
    pub input_payload_bytes: usize,
    pub output_payload_bytes: usize,
    pub input_wire_bytes: usize,
    pub output_wire_bytes: usize,
    pub largest_output_payload: usize,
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
fn tls_records() -> Vec<u8> {
    let hello = tls_hello();
    let data = &hello[5..];
    let mut records = Vec::new();
    for part in [&data[..1], &data[1..3], &data[3..]] {
        records.extend([22, 3, 1]);
        records.extend((part.len() as u16).to_be_bytes());
        records.extend_from_slice(part);
    }
    records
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
    let data = if matches!(scenario, Scenario::Tls4Records | Scenario::Tls6Records) {
        tls_records()
    } else if scenario.tls() {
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
    let mut largest_output_payload = 0;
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
        largest_output_payload = largest_output_payload.max(payload.len());
        seq = seq.wrapping_add(payload.len() as u32);
        bytes.extend_from_slice(payload);
    }
    let unchanged = bytes == data;
    let checksums = execution.packets.iter().all(|p| verify_tcp_checksums(p));
    let in_order = reassemble(scenario, &execution.packets, base, false)?;
    let reversed = reassemble(scenario, &execution.packets, base, true)?;
    let (expected, expected_count) = match strategy.operations[0] {
        Operation::Direct {} => (Outcome::Direct, 1),
        Operation::TcpSplit { offset } if usize::from(offset) >= data.len() => {
            (Outcome::OffsetOutsidePayload, 1)
        }
        Operation::TcpSplit { .. } => (Outcome::Split, 2),
        Operation::TcpChunk { max_payload } => {
            let count = data.len().div_ceil(usize::from(max_payload));
            if count <= 1 {
                (Outcome::PayloadAlreadyFits, 1)
            } else if count > MAX_OUTPUT_PACKETS {
                (Outcome::OutputLimit, 1)
            } else {
                (Outcome::Split, count)
            }
        }
    };
    let chunk_ok = match strategy.operations[0] {
        Operation::TcpChunk { max_payload } if expected == Outcome::Split => {
            largest_output_payload <= usize::from(max_payload)
        }
        _ => true,
    };
    let count_ok = execution.outcome == expected
        && execution.packets.len() == expected_count
        && chunk_ok
        && (expected == Outcome::Split
            || execution.packets.as_slice() == std::slice::from_ref(&input));
    let passed =
        unchanged && flow_ok && seq_ok && checksums && flags_ok && in_order && reversed && count_ok;
    Ok(Report {
        schema_version: 1,
        scenario,
        strategy_id: strategy.id.clone(),
        strategy_version: strategy.version.clone(),
        operation: strategy.operation_name(),
        outcome: execution.outcome,
        expected_outcome: expected,
        input_packets: 1,
        output_packets: execution.packets.len(),
        input_payload_bytes: data.len(),
        output_payload_bytes: bytes.len(),
        input_wire_bytes: input.len(),
        output_wire_bytes: execution.packets.iter().map(|p| p.len()).sum(),
        largest_output_payload,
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
/// Комплект сравнения хранится локально рядом с профилями.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SuiteFile {
    schema_version: u32,
    baseline: String,
    candidates: Vec<String>,
}
const MAX_CANDIDATES: usize = 8;
const SUITE_LIMIT: u64 = 65_536;
fn suite_path(root: &Path, rel: &str) -> Result<PathBuf, String> {
    let p = Path::new(rel);
    if rel.is_empty()
        || rel.contains('\\')
        || rel.contains(':')
        || !p.components().all(|c| matches!(c, Component::Normal(_)))
    {
        return Err(
            "Suite: путь должен быть относительным, без .. и префиксов, разделитель /".into(),
        );
    }
    let full = root
        .join(p)
        .canonicalize()
        .map_err(|e| format!("Suite: {e}"))?;
    if !full.starts_with(root) || !full.is_file() {
        return Err("Suite: файл должен находиться внутри каталога комплекта".into());
    }
    Ok(full)
}
#[derive(Debug, Serialize)]
pub struct StrategyResult {
    pub strategy_id: String,
    pub strategy_version: String,
    pub operation: &'static str,
    pub baseline: bool,
    pub cases_passed: usize,
    pub split_cases: usize,
    pub fallback_cases: usize,
    pub output_packets: usize,
    pub output_wire_bytes: usize,
    pub wire_bytes_delta_vs_baseline: i64,
    pub cases: Vec<Report>,
}
#[derive(Debug, Serialize)]
pub struct Comparison {
    pub schema_version: u32,
    pub scenarios: usize,
    pub total_cases: usize,
    pub passed_cases: usize,
    pub passed: bool,
    pub live_network_tested: bool,
    pub results: Vec<StrategyResult>,
}
fn compare_strategies(strategies: &[Strategy]) -> Result<Comparison, String> {
    if !(2..=MAX_CANDIDATES + 1).contains(&strategies.len()) {
        return Err("Suite: baseline и 1–8 кандидатов".into());
    }
    let mut ids = HashSet::new();
    for s in strategies {
        s.check_engine(env!("CARGO_PKG_VERSION"))?;
        s.check_scope([Protocol::Tcp], false)?;
        if !ids.insert((&s.id, &s.version)) {
            return Err("Suite: дублирующийся id и версия стратегии".into());
        }
    }
    if !strategies[0].live_allowed() {
        return Err("Suite: baseline должен быть stable direct".into());
    }
    let mut baseline_bytes = 0;
    let mut results = Vec::with_capacity(strategies.len());
    let mut passed_cases = 0;
    for (index, strategy) in strategies.iter().enumerate() {
        let cases = Scenario::ALL
            .into_iter()
            .map(|sc| run(strategy, sc))
            .collect::<Result<Vec<_>, _>>()?;
        let output_wire_bytes = cases.iter().map(|r| r.output_wire_bytes).sum::<usize>();
        if index == 0 {
            baseline_bytes = output_wire_bytes;
        }
        let count = cases.iter().filter(|r| r.passed).count();
        passed_cases += count;
        results.push(StrategyResult {
            strategy_id: strategy.id.clone(),
            strategy_version: strategy.version.clone(),
            operation: strategy.operation_name(),
            baseline: index == 0,
            cases_passed: count,
            split_cases: cases.iter().filter(|r| r.outcome == Outcome::Split).count(),
            fallback_cases: cases
                .iter()
                .filter(|r| !matches!(r.outcome, Outcome::Direct | Outcome::Split))
                .count(),
            output_packets: cases.iter().map(|r| r.output_packets).sum(),
            output_wire_bytes,
            wire_bytes_delta_vs_baseline: output_wire_bytes as i64 - baseline_bytes as i64,
            cases,
        });
    }
    let total_cases = Scenario::ALL.len() * strategies.len();
    Ok(Comparison {
        schema_version: 1,
        scenarios: Scenario::ALL.len(),
        total_cases,
        passed_cases,
        passed: passed_cases == total_cases,
        live_network_tested: false,
        results,
    })
}
pub fn compare(path: &Path) -> Result<Comparison, String> {
    let path = path.canonicalize().map_err(|e| format!("Suite: {e}"))?;
    let root = path.parent().ok_or("Suite: нет каталога")?;
    if !path.is_file() {
        return Err("Suite: требуется обычный файл".into());
    }
    let mut bytes = Vec::new();
    let file = std::fs::File::open(&path).map_err(|e| format!("Suite: {e}"))?;
    if !file.metadata().map_err(|e| e.to_string())?.is_file() {
        return Err("Suite: требуется обычный файл".into());
    }
    file.take(SUITE_LIMIT + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("Suite: {e}"))?;
    if bytes.len() as u64 > SUITE_LIMIT {
        return Err("Suite: файл больше 64 КиБ".into());
    }
    let suite: SuiteFile =
        toml::from_str(std::str::from_utf8(&bytes).map_err(|_| "Suite: требуется UTF-8")?)
            .map_err(|e| format!("Suite: {e}"))?;
    if suite.schema_version != 1 || !(1..=MAX_CANDIDATES).contains(&suite.candidates.len()) {
        return Err("Suite: схема 1 и 1–8 кандидатов".into());
    }
    let strategies = std::iter::once(&suite.baseline)
        .chain(suite.candidates.iter())
        .map(|rel| Strategy::load(&suite_path(root, rel)?))
        .collect::<Result<Vec<_>, String>>()?;
    compare_strategies(&strategies)
}
#[cfg(test)]
mod tests {
    use super::*;
    fn strategy(offset: u16) -> Strategy {
        Strategy::parse(&format!("schema_version=1\nid='lab.split'\nversion='1.0.0'\nmin_engine='0.2.0-alpha.1'\nchannel='experimental'\nprotocols=['tcp']\n[[operations]]\nkind='tcp_split'\noffset={offset}")).unwrap()
    }
    #[test]
    fn all_scenarios_pass() {
        for scenario in Scenario::ALL {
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
    #[test]
    fn comparison_covers_all_strategies_and_scenarios() {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../profiles/lab-comparison.toml");
        let r = compare(&path).unwrap();
        assert!(r.passed);
        assert_eq!(r.total_cases, 18);
        assert_eq!(r.results.len(), 3);
        assert_eq!(r.results[0].wire_bytes_delta_vs_baseline, 0);
        assert_eq!(r.results[0].split_cases, 0);
        for c in &r.results[1..] {
            assert_eq!(c.split_cases, 6);
            assert!(c.wire_bytes_delta_vs_baseline > 0);
        }
        assert!(!r.live_network_tested);
    }
    #[test]
    fn comparison_rejects_bad_baseline_and_duplicate() {
        let b = Strategy::parse(include_str!(
            "../../../profiles/strategies/baseline.direct.toml"
        ))
        .unwrap();
        assert!(compare_strategies(&[b.clone(), b.clone()]).is_err());
        assert!(compare_strategies(&[strategy(8), b])
            .unwrap_err()
            .contains("baseline"));
        assert!(compare_strategies(&[strategy(8), strategy(16)]).is_err());
    }
    #[test]
    fn suite_paths_do_not_escape() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../profiles")
            .canonicalize()
            .unwrap();
        for p in ["../Cargo.toml", "/etc/passwd", "C:/other", "..\\config", ""] {
            assert!(suite_path(&root, p).is_err());
        }
        assert!(suite_path(&root, "strategies/baseline.direct.toml").is_ok());
    }
    #[test]
    fn chunk_validation_and_output_limit_in_lab() {
        let s=Strategy::parse("schema_version=1\nid='lab.chunk'\nversion='1.0.0'\nmin_engine='0.2.0-alpha.2'\nchannel='experimental'\nprotocols=['tcp']\n[[operations]]\nkind='tcp_chunk'\nmax_payload=1").unwrap();
        let r = run(&s, Scenario::Tls6Records).unwrap();
        assert!(r.passed);
        assert_eq!(r.outcome, Outcome::OutputLimit);
        assert_eq!(r.input_wire_bytes, r.output_wire_bytes);
    }
}

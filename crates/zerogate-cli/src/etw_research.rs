//! Offline ETW schema comparison. No event payload decoding or ownership inference.
use serde::Deserialize;
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::File,
    io::Read,
    path::Path,
};

const PROVIDER: &str = "Microsoft-Windows-Kernel-Network";
const MAX_BYTES: u64 = 1_048_576;
type Key = (u16, u8, Option<u8>);

#[derive(Deserialize)]
struct Report<T> {
    schema_version: u32,
    provider: String,
    mode: String,
    truncated: bool,
    loss_verified: bool,
    attribution_tested: bool,
    schemas: Vec<T>,
}

#[derive(Deserialize, PartialEq, Eq, PartialOrd, Ord)]
struct ManifestField {
    name: String,
    input_type: String,
    output_type: String,
}

#[derive(Deserialize)]
struct ManifestSchema {
    id: u16,
    version: u8,
    opcode: Option<u8>,
    fields: Vec<ManifestField>,
}

#[derive(Deserialize)]
struct TraceSchema {
    id: u16,
    version: u8,
    opcode: Option<u8>,
    fields: Vec<String>,
    count: u64,
}

#[derive(Deserialize)]
struct TraceReport {
    #[serde(flatten)]
    report: Report<TraceSchema>,
    examined: u64,
    provider_events: u64,
    events_lost: Option<u64>,
    timestamps_present: u64,
    timestamps_missing: u64,
    timestamp_regressions: u64,
    timestamp_span_ms: Option<u64>,
    #[serde(default)]
    header_diagnostics: Option<HeaderDiagnostics>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct HeaderDiagnostics {
    schema_version: u32,
    source: String,
    events_lost: u32,
    buffers_lost: u32,
    buffers_written: u32,
    log_file_mode: u32,
    clock_type: u32,
    perf_frequency: i64,
    pointer_size: u32,
    header_only: bool,
}

fn read<T: serde::de::DeserializeOwned>(path: &Path) -> Result<T, String> {
    let file = File::open(path).map_err(|_| "Cannot open ETW report".to_owned())?;
    let metadata = file
        .metadata()
        .map_err(|_| "Cannot inspect ETW report".to_owned())?;
    if !metadata.is_file() || metadata.len() > MAX_BYTES {
        return Err("ETW report must be a regular file of at most 1 MiB".into());
    }
    let mut bytes = Vec::new();
    file.take(MAX_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| "Cannot read ETW report".to_owned())?;
    if bytes.len() as u64 > MAX_BYTES {
        return Err("ETW report exceeds 1 MiB".into());
    }
    let bytes = bytes.strip_prefix(&[0xef, 0xbb, 0xbf]).unwrap_or(&bytes);
    serde_json::from_slice(bytes)
        .map_err(|_| "Invalid ETW report; expected UTF-8 schema v2 JSON".into())
}

fn validate<T>(report: &Report<T>, mode: &str, max_schemas: usize) -> Result<(), String> {
    if report.schema_version != 2
        || report.provider != PROVIDER
        || report.mode != mode
        || report.loss_verified
        || report.attribution_tested
        || report.schemas.len() > max_schemas
    {
        return Err("Unexpected ETW report version, provider, mode or claims".into());
    }
    Ok(())
}

fn valid_field(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_.:-".contains(&b))
}

fn compare_reports(
    manifest: &Report<ManifestSchema>,
    trace: &TraceReport,
) -> Result<Value, String> {
    validate(manifest, "manifest", 512)?;
    validate(&trace.report, "trace_schema", 256)?;
    if trace.examined > 100_000
        || trace.provider_events > trace.examined
        || trace.events_lost.is_some()
        || trace
            .timestamps_present
            .checked_add(trace.timestamps_missing)
            != Some(trace.provider_events)
        || trace.timestamp_regressions > trace.timestamps_present.saturating_sub(1)
        || (trace.timestamps_present == 0) != trace.timestamp_span_ms.is_none()
    {
        return Err("Inconsistent trace counters or unsupported loss claim".into());
    }
    let mut declared: BTreeMap<Key, BTreeSet<Vec<&ManifestField>>> = BTreeMap::new();
    for schema in &manifest.schemas {
        if schema.fields.len() > 128
            || schema.fields.iter().any(|field| {
                !valid_field(&field.name)
                    || (!field.input_type.is_empty() && !valid_field(&field.input_type))
                    || (!field.output_type.is_empty() && !valid_field(&field.output_type))
            })
        {
            return Err("Invalid manifest fields".into());
        }
        declared
            .entry((schema.id, schema.version, schema.opcode))
            .or_default()
            .insert(schema.fields.iter().collect());
    }
    let mut seen = BTreeSet::new();
    let mut totals = [0u64; 5];
    let mut groups = [0u64; 5];
    let mut event_total = 0u64;
    let mut details = Vec::new();
    for schema in &trace.report.schemas {
        if schema.count == 0
            || schema.fields.len() > 128
            || schema.fields.iter().any(|field| !valid_field(field))
        {
            return Err("Invalid observed schema".into());
        }
        let key = (schema.id, schema.version, schema.opcode);
        if !seen.insert((key, schema.fields.clone())) {
            return Err("Duplicate trace schema group".into());
        }
        event_total = event_total
            .checked_add(schema.count)
            .ok_or("Trace count overflow")?;
        let category = if schema.opcode.is_none() {
            4
        } else {
            match declared.get(&key) {
                None => 2,
                Some(layouts) if layouts.len() != 1 => 3,
                Some(layouts)
                    if layouts.iter().next().is_some_and(|layout| {
                        layout
                            .iter()
                            .map(|field| field.name.as_str())
                            .eq(schema.fields.iter().map(String::as_str))
                    }) =>
                {
                    0
                }
                Some(_) => 1,
            }
        };
        totals[category] = totals[category]
            .checked_add(schema.count)
            .ok_or("Trace count overflow")?;
        groups[category] += 1;
        details.push(json!({
            "id":schema.id,"version":schema.version,"opcode":schema.opcode,
            "events":schema.count,
            "result":(["field_names_match","field_names_differ","not_declared","ambiguous_manifest","opcode_missing"][category])
        }));
    }
    if event_total != trace.provider_events {
        return Err("Trace schema counts do not partition provider events".into());
    }
    let header = trace
        .header_diagnostics
        .as_ref()
        .map(validate_header)
        .transpose()?;
    let complete_match = event_total > 0
        && totals[0] == event_total
        && !manifest.truncated
        && !trace.report.truncated;
    Ok(json!({
        "schema_version":1,"provider":PROVIDER,"manifest_truncated":manifest.truncated,"trace_truncated":trace.report.truncated,
        "provider_events":event_total,"schema_groups":details,
        "event_counts":{"field_names_match":totals[0],"field_names_differ":totals[1],"not_declared":totals[2],"ambiguous_manifest":totals[3],"opcode_missing":totals[4]},
        "group_counts":{"field_names_match":groups[0],"field_names_differ":groups[1],"not_declared":groups[2],"ambiguous_manifest":groups[3],"opcode_missing":groups[4]},
        "field_name_match_fraction":if event_total>0 {Some(totals[0] as f64/event_total as f64)} else {None},
        "observed_field_names_all_match":complete_match,
        "timestamps_present":trace.timestamps_present,"timestamps_missing":trace.timestamps_missing,
        "timestamp_regressions":trace.timestamp_regressions,"timestamp_span_ms":trace.timestamp_span_ms,
        "payload_types_verified":false,"clock_alignment_verified":false,"loss_verified":false,
        "events_lost":null,"header_diagnostics":header,"attribution_accepted":false,"causal_claim":false,"network_accessed":false
    }))
}

fn validate_header(header: &HeaderDiagnostics) -> Result<Value, String> {
    if header.schema_version != 1
        || header.source != "OpenTraceW.LogfileHeader"
        || !header.header_only
        || !matches!(header.pointer_size, 4 | 8)
        || header.perf_frequency < 0
    {
        return Err("Invalid ETL header diagnostics".into());
    }
    let loss_reported = header.events_lost > 0 || header.buffers_lost > 0;
    Ok(json!({
        "source":header.source,"header_only":true,
        "events_lost":header.events_lost,"buffers_lost":header.buffers_lost,
        "buffers_written":header.buffers_written,"log_file_mode":header.log_file_mode,
        "clock_type":header.clock_type,"perf_frequency":header.perf_frequency,
        "pointer_size":header.pointer_size,
        "circular_mode":(header.log_file_mode & 2)!=0,
        "loss_reported":loss_reported,
        "completeness_verified":false
    }))
}

pub fn compare(manifest: &Path, trace: &Path) -> Result<Value, String> {
    compare_reports(&read(manifest)?, &read(trace)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn manifest() -> Report<ManifestSchema> {
        serde_json::from_value(json!({
            "schema_version":2,"provider":PROVIDER,"mode":"manifest","truncated":false,"loss_verified":false,"attribution_tested":false,
            "schemas":[{"id":12,"version":1,"opcode":10,"fields":[{"name":"PID","input_type":"win:UInt32","output_type":""},{"name":"size","input_type":"win:UInt32","output_type":""}]}]
        })).unwrap()
    }
    fn trace() -> TraceReport {
        serde_json::from_value(json!({
            "schema_version":2,"provider":PROVIDER,"mode":"trace_schema","truncated":false,"loss_verified":false,"attribution_tested":false,
            "examined":10,"provider_events":9,"events_lost":null,"timestamps_present":9,"timestamps_missing":0,"timestamp_regressions":0,"timestamp_span_ms":10,
            "schemas":[{"id":12,"version":1,"opcode":10,"fields":["PID","size"],"count":4},{"id":12,"version":1,"opcode":10,"fields":["size","PID"],"count":3},{"id":12,"version":2,"opcode":10,"fields":["PID","size"],"count":2}]
        })).unwrap()
    }
    #[test]
    fn version_and_order_matter_and_no_authority_is_granted() {
        let out = compare_reports(&manifest(), &trace()).unwrap();
        assert_eq!(out["event_counts"]["field_names_match"], 4);
        assert_eq!(out["event_counts"]["field_names_differ"], 3);
        assert_eq!(out["event_counts"]["not_declared"], 2);
        assert_eq!(out["attribution_accepted"], false);
        assert_eq!(out["loss_verified"], false);
    }
    #[test]
    fn conflicting_types_are_ambiguous_even_if_names_match() {
        let mut m = manifest();
        let other: ManifestSchema = serde_json::from_value(json!({
            "id":12,"version":1,"opcode":10,"fields":[{"name":"PID","input_type":"win:UInt64","output_type":""},{"name":"size","input_type":"win:UInt32","output_type":""}]
        })).unwrap();
        m.schemas.push(other);
        let result = compare_reports(&m, &trace()).unwrap();
        assert_eq!(result["event_counts"]["ambiguous_manifest"], 7);
        assert_eq!(result["event_counts"]["field_names_match"], 0);
    }

    #[test]
    fn header_loss_is_reported_but_zero_does_not_certify_completeness() {
        let mut t = trace();
        let mut h: HeaderDiagnostics=serde_json::from_value(json!({
            "schema_version":1,"source":"OpenTraceW.LogfileHeader","events_lost":3,"buffers_lost":0,"buffers_written":10,"log_file_mode":2,"clock_type":1,"perf_frequency":10000000,"pointer_size":8,"header_only":true
        })).unwrap();
        assert_eq!(validate_header(&h).unwrap()["loss_reported"], true);
        h.events_lost = 0;
        t.header_diagnostics = Some(h);
        let result = compare_reports(&manifest(), &t).unwrap();
        assert_eq!(result["header_diagnostics"]["loss_reported"], false);
        assert_eq!(result["header_diagnostics"]["circular_mode"], true);
        assert_eq!(result["header_diagnostics"]["completeness_verified"], false);
        assert_eq!(result["loss_verified"], false);
        assert_eq!(result["attribution_accepted"], false);
        t.header_diagnostics.as_mut().unwrap().header_only = false;
        assert!(compare_reports(&manifest(), &t).is_err());
    }

    #[test]
    fn invalid_counters_and_duplicate_groups_rejected() {
        let mut t = trace();
        t.provider_events = 10;
        assert!(compare_reports(&manifest(), &t).is_err());
        t.provider_events = 9;
        t.report.schemas.push(TraceSchema {
            id: 12,
            version: 1,
            opcode: Some(10),
            fields: vec!["PID".into(), "size".into()],
            count: 4,
        });
        assert!(compare_reports(&manifest(), &t).is_err());
    }
    #[test]
    fn empty_or_truncated_does_not_certify_layouts() {
        let mut t = trace();
        t.report.schemas.clear();
        t.provider_events = 0;
        t.timestamps_present = 0;
        t.timestamp_span_ms = None;
        assert_eq!(
            compare_reports(&manifest(), &t).unwrap()["observed_field_names_all_match"],
            false
        );
        let mut t = trace();
        t.report.schemas.truncate(1);
        t.provider_events = 4;
        t.timestamps_present = 4;
        t.report.truncated = true;
        assert_eq!(
            compare_reports(&manifest(), &t).unwrap()["observed_field_names_all_match"],
            false
        );
    }
}

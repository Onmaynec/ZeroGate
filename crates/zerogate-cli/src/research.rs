//! Offline A/B report comparison; does not prove causation or packet ownership.
use serde::Deserialize;
use serde_json::{json, Value};
use std::{fs::File, io::Read, path::Path};

#[derive(Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Profile {
    seconds: u32,
    target_count: usize,
    application_count: usize,
    socket_evidence: bool,
    independent_evidence: bool,
}

#[derive(Debug, Deserialize)]
struct Run {
    schema_version: u32,
    version: String,
    mode: String,
    status: String,
    research_profile: Profile,
    strategy: Option<String>,
    stats: Value,
}

fn read(path: &Path) -> Result<Run, String> {
    let file = File::open(path).map_err(|_| "Cannot open run report".to_owned())?;
    if !file
        .metadata()
        .map_err(|_| "Cannot inspect run report".to_owned())?
        .is_file()
    {
        return Err("Report must be a regular file".into());
    }
    let mut data = Vec::new();
    file.take(65_537)
        .read_to_end(&mut data)
        .map_err(|_| "Cannot read run report".to_owned())?;
    if data.len() > 65_536 {
        return Err("Report exceeds 64 KiB".into());
    }
    serde_json::from_slice(&data).map_err(|_| "Invalid or incomplete run report".into())
}

fn number(value: &Value, key: &str) -> Result<u64, String> {
    value
        .get(key)
        .and_then(Value::as_u64)
        .ok_or_else(|| format!("Missing or invalid counter: {key}"))
}

fn sum(value: &Value, keys: &[&str]) -> Result<u64, String> {
    keys.iter().try_fold(0u64, |total, key| {
        total
            .checked_add(number(value, key)?)
            .ok_or_else(|| "Counter overflow".to_owned())
    })
}

fn validate(run: &Run, mode: &str) -> Result<Value, String> {
    if run.schema_version != 1
        || run.mode != mode
        || run.status != "stopped"
        || run.version != env!("CARGO_PKG_VERSION")
        || !run.research_profile.independent_evidence
        || run.research_profile.application_count == 0
        || !(1..=3600).contains(&run.research_profile.seconds)
        || !(1..=16).contains(&run.research_profile.target_count)
        || run.research_profile.application_count > 32
        || run.stats["application_scope_enabled"] != true
    {
        return Err(
            "Expected stopped app-scoped independent-evidence report from this version and mode"
                .into(),
        );
    }
    let stats = &run.stats;
    let packets = number(stats, "packets")?;
    let forwarded = number(stats, "forwarded")?;
    let parsed = number(stats, "parsed")?;
    let unknown = number(stats, "app_scope_unknown")?;
    let matched = number(stats, "app_scope_matched")?;
    let excluded = number(stats, "app_scope_excluded")?;
    let compared = sum(
        stats,
        &[
            "app_scope_unknown",
            "app_scope_matched",
            "app_scope_excluded",
        ],
    )?;
    let flow = &stats["flow_diagnostics"];
    let independent = &stats["independent_diagnostics"];
    let verdict_total = sum(
        flow,
        &[
            "evidence_corroborated",
            "evidence_mixed_candidate_corroborated",
            "evidence_disagreement",
            "evidence_independent_only",
            "evidence_flow_only",
            "evidence_no_evidence",
            "evidence_unresolved_conflict",
            "evidence_independent_unavailable",
            "evidence_flow_unavailable",
        ],
    )?;
    let samples = number(independent, "samples")?;
    let coverage_total = sum(
        flow,
        &[
            "independent_known",
            "independent_missing",
            "independent_unverified",
            "independent_conflict",
            "independent_unavailable",
        ],
    )?;
    let known = number(flow, "independent_known")?;
    let successful = number(independent, "successful_samples")?;
    let nonempty = number(independent, "nonempty_samples")?;
    let expired = number(independent, "expired_samples")?;
    let collection_total = number(independent, "collection_total_us")?;
    let collection_max = number(independent, "collection_max_us")?;
    if packets == 0
        || sum(stats, &["parsed", "unparsed"])? != packets
        || compared == 0
        || compared.checked_add(number(stats, "out_of_scope")?) != Some(parsed)
        || verdict_total != compared
        || coverage_total != compared
        || sum(
            flow,
            &[
                "independent_not_ready",
                "independent_sample_failed",
                "independent_sample_expired",
                "independent_lock_busy",
                "independent_worker_unavailable",
            ],
        )? != number(flow, "independent_unavailable")?
        || sum(independent, &["empty_samples", "nonempty_samples"])? != successful
        || expired > successful
        || collection_max > collection_total
        || independent["worker_failed"] != false
        || sum(independent, &["successful_samples", "failed_samples"])? != samples
        || (mode == "observe" && forwarded != 0)
        || (mode == "passthrough" && forwarded > packets)
    {
        return Err("Inconsistent or empty run counters".into());
    }
    Ok(json!({
        "packets":packets,"forwarded":forwarded,"parsed":parsed,
        "forwarding_count_complete":if mode=="passthrough" {Some(forwarded==packets)} else {None},
        "matched":matched,"excluded":excluded,"unknown":unknown,
        "unknown_fraction":unknown as f64 / compared as f64,
        "stop_reason":stats["stop_reason"],
        "flow_established":number(flow,"established")?,
        "flow_pid4":number(flow,"established_pid4")?,
        "mixed_candidate_corroborated":number(flow,"evidence_mixed_candidate_corroborated")?,
        "corroborated":number(flow,"evidence_corroborated")?,
        "disagreement":number(flow,"evidence_disagreement")?,
        "unresolved_conflict":number(flow,"evidence_unresolved_conflict")?,
        "independent_unavailable":number(flow,"evidence_independent_unavailable")?,
        "sample_count":samples,
        "successful_samples":number(independent,"successful_samples")?,
        "scoped_rows":number(independent,"scoped_rows")?,
        "independent_known_fraction":known as f64 / compared as f64,
        "independent_known":known,
        "independent_missing":number(flow,"independent_missing")?,
        "independent_unverified":number(flow,"independent_unverified")?,
        "independent_conflict":number(flow,"independent_conflict")?,
        "independent_unavailable_lookups":number(flow,"independent_unavailable")?,
        "independent_not_ready":number(flow,"independent_not_ready")?,
        "independent_sample_failed":number(flow,"independent_sample_failed")?,
        "independent_sample_expired":number(flow,"independent_sample_expired")?,
        "independent_lock_busy":number(flow,"independent_lock_busy")?,
        "independent_worker_unavailable":number(flow,"independent_worker_unavailable")?,
        "nonempty_samples":nonempty,
        "expired_samples":expired,
        "collection_mean_us":if samples>0 {Some(collection_total as f64 / samples as f64)} else {None},
        "collection_max_us":collection_max,
        "sampler_elapsed_ms":number(independent,"sampler_elapsed_ms")?
    }))
}

fn compare_runs(a: &Run, b: &Run) -> Result<Value, String> {
    if a.research_profile != b.research_profile || a.strategy != b.strategy {
        return Err("Research profile settings or strategies differ".into());
    }
    let observe = validate(a, "observe")?;
    let passthrough = validate(b, "passthrough")?;
    Ok(json!({
        "schema_version":1,"version":a.version,"observe":observe,"passthrough":passthrough,
        "same_exact_targets_and_requests_verified":false,
        "response_integrity_verified":false,
        "causal_claim":false,"attribution_accepted":false,
        "network_accessed":false
    }))
}

pub fn compare(observe: &Path, passthrough: &Path) -> Result<Value, String> {
    compare_runs(&read(observe)?, &read(passthrough)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn run(mode: &str) -> Run {
        serde_json::from_value(json!({
            "schema_version":1,"version":env!("CARGO_PKG_VERSION"),"mode":mode,"status":"stopped",
            "strategy":null,"research_profile":{"seconds":60,"target_count":1,"application_count":1,"socket_evidence":true,"independent_evidence":true},
            "stats":{"application_scope_enabled":true,"packets":4,"forwarded":if mode=="observe" {0} else {4},
                "parsed":4,"unparsed":0,"out_of_scope":0,"app_scope_matched":0,"app_scope_excluded":0,"app_scope_unknown":4,
                "stop_reason":"duration_elapsed","flow_diagnostics":{"established":2,"established_pid4":1,
                    "evidence_corroborated":0,"evidence_mixed_candidate_corroborated":2,"evidence_disagreement":0,
                    "evidence_independent_only":0,"evidence_flow_only":0,"evidence_no_evidence":0,
                    "evidence_unresolved_conflict":2,"evidence_independent_unavailable":0,"evidence_flow_unavailable":0,
                    "independent_known":2,"independent_missing":2,"independent_unverified":0,"independent_conflict":0,"independent_unavailable":0,
                    "independent_not_ready":0,"independent_sample_failed":0,"independent_sample_expired":0,"independent_lock_busy":0,"independent_worker_unavailable":0},
                "independent_diagnostics":{"samples":10,"successful_samples":9,"failed_samples":1,"scoped_rows":2,"nonempty_samples":2,"empty_samples":7,"expired_samples":0,"collection_total_us":2000,"collection_max_us":500,"sampler_elapsed_ms":1000,"worker_failed":false}}
        })).unwrap()
    }
    #[test]
    fn forwarding_does_not_imply_attribution() {
        let report = compare_runs(&run("observe"), &run("passthrough")).unwrap();
        assert_eq!(report["passthrough"]["forwarding_count_complete"], true);
        assert_eq!(report["attribution_accepted"], false);
        assert_eq!(report["causal_claim"], false);
        assert_eq!(report["passthrough"]["independent_known_fraction"], 0.5);
    }
    #[test]
    fn refuses_mismatched_or_inconsistent_report() {
        let a = run("observe");
        let mut b = run("passthrough");
        b.research_profile.seconds = 30;
        assert!(compare_runs(&a, &b).is_err());
        b.research_profile.seconds = 60;
        b.stats["flow_diagnostics"]["independent_lock_busy"] = json!(1);
        assert!(compare_runs(&a, &b).is_err());
        b.stats["flow_diagnostics"]["independent_lock_busy"] = json!(0);
        b.stats["flow_diagnostics"]["evidence_mixed_candidate_corroborated"] = json!(4);
        assert!(compare_runs(&a, &b).is_err());
    }
}

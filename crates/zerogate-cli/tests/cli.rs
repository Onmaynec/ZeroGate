use std::process::Command;

fn command() -> Command {
    Command::new(env!("CARGO_BIN_EXE_zerogate"))
}
#[test]
fn version_is_consistent() {
    let x = command().arg("--version").output().unwrap();
    assert!(x.status.success());
    assert_eq!(
        String::from_utf8_lossy(&x.stdout).trim(),
        concat!("ZeroGate ", env!("CARGO_PKG_VERSION"))
    );
}
#[test]
fn missing_scope_fails_without_driver() {
    let x = command().args(["run", "--port", "443"]).output().unwrap();
    assert_eq!(x.status.code(), Some(2));
    assert!(x.stdout.is_empty());
}
#[test]
fn example_config_validates_json() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../profiles/example.toml");
    let x = command()
        .args(["config", "validate", "--config"])
        .arg(path)
        .arg("--json")
        .output()
        .unwrap();
    assert!(x.status.success(), "{}", String::from_utf8_lossy(&x.stderr));
    let v: serde_json::Value = serde_json::from_slice(&x.stdout).unwrap();
    assert_eq!(v["valid"], true);
    assert_eq!(v["config"]["mode"], "observe");
}
#[test]
fn dns_profile_is_udp_scoped_and_offline() {
    let path =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../profiles/dns-observe.toml");
    let x = command()
        .args(["config", "plan", "--config"])
        .arg(path)
        .arg("--json")
        .output()
        .unwrap();
    assert!(x.status.success(), "{}", String::from_utf8_lossy(&x.stderr));
    let v: serde_json::Value = serde_json::from_slice(&x.stdout).unwrap();
    assert_eq!(v["driver_loaded"], false);
    assert_eq!(v["targets"][0]["transport"], "udp");
    assert_eq!(v["targets"][0]["port"], 53);
    assert!(v["filter"].as_str().unwrap().contains("udp"));
}

#[test]
fn application_scope_plan_is_offline_and_fail_open() {
    let path =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../profiles/app-observe.toml");
    let x = command()
        .args(["config", "plan", "--config"])
        .arg(path)
        .arg("--json")
        .output()
        .unwrap();
    assert!(x.status.success(), "{}", String::from_utf8_lossy(&x.stderr));
    let v: serde_json::Value = serde_json::from_slice(&x.stdout).unwrap();
    assert_eq!(v["driver_loaded"], false);
    assert_eq!(v["process_scope_enabled"], true);
    assert_eq!(v["application_targets"].as_array().unwrap().len(), 2);
    assert_eq!(v["unknown_process_policy"], "direct");
    assert!(v["process_flow_filter"]
        .as_str()
        .unwrap()
        .contains("remotePort == 443"));
}

#[test]
fn help_describes_limitations() {
    let x = command().arg("--help").output().unwrap();
    assert!(x.status.success());
    assert!(
        String::from_utf8_lossy(&x.stdout).contains("Обход DPI в этой версии ещё не реализован")
    );
}
#[test]
fn zgs_validates_without_driver() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../profiles/strategies/baseline.direct.toml");
    let x = command()
        .args(["strategy", "validate", "--strategy"])
        .arg(path)
        .arg("--json")
        .output()
        .unwrap();
    assert!(x.status.success(), "{}", String::from_utf8_lossy(&x.stderr));
    let v: serde_json::Value = serde_json::from_slice(&x.stdout).unwrap();
    assert_eq!(v["valid"], true);
    assert_eq!(v["strategy"]["id"], "baseline.direct");
}
#[test]
fn multi_target_plan_is_offline() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../profiles");
    let x = command()
        .args(["config", "plan", "--config"])
        .arg(root.join("multi-target.toml"))
        .arg("--strategy")
        .arg(root.join("strategies/baseline.direct.toml"))
        .arg("--json")
        .output()
        .unwrap();
    assert!(x.status.success(), "{}", String::from_utf8_lossy(&x.stderr));
    let v: serde_json::Value = serde_json::from_slice(&x.stdout).unwrap();
    assert_eq!(v["driver_loaded"], false);
    assert_eq!(v["targets"].as_array().unwrap().len(), 3);
    assert_eq!(v["operation"], "direct");
    assert!(v["filter"].as_str().unwrap().contains(" or "));
}
#[test]
fn lab_experimental_strategy_passes_all_scenarios() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../profiles/strategies/lab.tcp-split.toml");
    for scenario in ["tcp4", "tcp6", "tls4", "tls6"] {
        let x = command()
            .args(["lab", "run", "--strategy"])
            .arg(&path)
            .args(["--scenario", scenario, "--json"])
            .output()
            .unwrap();
        assert!(x.status.success(), "{}", String::from_utf8_lossy(&x.stderr));
        let v: serde_json::Value = serde_json::from_slice(&x.stdout).unwrap();
        assert_eq!(v["passed"], true);
        assert_eq!(v["outcome"], "split");
        assert_eq!(v["output_packets"], 2);
        assert_eq!(v["live_network_tested"], false);
    }
}
#[test]
fn experimental_strategy_rejected_before_driver() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../profiles/strategies/lab.tcp-split.toml");
    let x = command()
        .args([
            "run",
            "--target",
            "192.0.2.1",
            "--port",
            "443",
            "--mode",
            "passthrough",
            "--strategy",
        ])
        .arg(path)
        .output()
        .unwrap();
    assert_eq!(x.status.code(), Some(3));
    assert!(String::from_utf8_lossy(&x.stderr).contains("Экспериментальная ZGS"));
}
#[test]
fn config_plan_exposes_experimental_operation() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../profiles");
    let x = command()
        .args(["config", "plan", "--config"])
        .arg(root.join("example.toml"))
        .arg("--strategy")
        .arg(root.join("strategies/lab.tcp-split.toml"))
        .arg("--json")
        .output()
        .unwrap();
    assert!(x.status.success(), "{}", String::from_utf8_lossy(&x.stderr));
    let v: serde_json::Value = serde_json::from_slice(&x.stdout).unwrap();
    assert_eq!(v["operation"], "tcp_split");
    assert_eq!(v["live_allowed"], false);
    assert_eq!(v["driver_loaded"], false);
}
#[test]
fn suite_comparison_is_deterministic_and_offline() {
    let path =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../profiles/lab-comparison.toml");
    let run = || {
        command()
            .args(["lab", "compare", "--suite"])
            .arg(&path)
            .arg("--json")
            .output()
            .unwrap()
    };
    let x = run();
    let y = run();
    assert!(x.status.success(), "{}", String::from_utf8_lossy(&x.stderr));
    assert!(y.status.success());
    assert_eq!(x.stdout, y.stdout);
    let v: serde_json::Value = serde_json::from_slice(&x.stdout).unwrap();
    assert_eq!(v["passed"], true);
    assert_eq!(v["total_cases"], 18);
    assert_eq!(v["passed_cases"], 18);
    assert_eq!(v["live_network_tested"], false);
    assert_eq!(v["results"][0]["baseline"], true);
    assert_eq!(v["results"][2]["operation"], "tcp_chunk");
    assert_eq!(v["results"][2]["cases"].as_array().unwrap().len(), 6);
}
#[test]
fn chunk_experimental_strategy_rejected_before_driver() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../profiles/strategies/lab.tcp-chunk.toml");
    let x = command()
        .args([
            "run",
            "--target",
            "192.0.2.1",
            "--port",
            "443",
            "--strategy",
        ])
        .arg(path)
        .output()
        .unwrap();
    assert_eq!(x.status.code(), Some(3));
    assert!(String::from_utf8_lossy(&x.stderr).contains("Экспериментальная ZGS"));
}
#[test]
fn multi_record_tls_lab() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../profiles/strategies/lab.tcp-chunk.toml");
    let x = command()
        .args(["lab", "run", "--strategy"])
        .arg(path)
        .args(["--scenario", "tls6_records", "--json"])
        .output()
        .unwrap();
    assert!(x.status.success(), "{}", String::from_utf8_lossy(&x.stderr));
    let v: serde_json::Value = serde_json::from_slice(&x.stdout).unwrap();
    assert_eq!(v["passed"], true);
    assert_eq!(v["reassembly_reversed_with_duplicate"], true);
    assert_eq!(v["expected_outcome"], "split");
    assert!(v["largest_output_payload"].as_u64().unwrap() <= 16);
}

#[test]
fn dns_tcp_profile_enables_reassembly_without_driver() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../profiles/dns-tcp-observe.toml");
    let x = command()
        .args(["config", "plan", "--config"])
        .arg(path)
        .arg("--json")
        .output()
        .unwrap();
    assert!(x.status.success(), "{}", String::from_utf8_lossy(&x.stderr));
    let v: serde_json::Value = serde_json::from_slice(&x.stdout).unwrap();
    assert_eq!(v["driver_loaded"], false);
    assert_eq!(v["targets"][0]["transport"], "tcp");
    assert_eq!(v["targets"][0]["port"], 53);
    assert_eq!(v["tcp_reassembly"], true);
}

#[test]
fn probe_plan_is_offline_and_explicit() {
    let x = command()
        .args(["probe", "plan", "--service", "all", "--json"])
        .output()
        .unwrap();
    assert!(x.status.success());
    let v: serde_json::Value = serde_json::from_slice(&x.stdout).unwrap();
    assert_eq!(v["network_accessed"], false);
    assert_eq!(v["driver_loaded_by_probe"], false);
    assert_eq!(v["endpoints"].as_array().unwrap().len(), 6);
    assert_eq!(v["network_profile"], "system-route-v1");
    assert!(v["not_tested"]
        .as_array()
        .unwrap()
        .contains(&serde_json::json!("tls")));
    for args in [
        vec!["probe", "run"],
        vec!["probe", "run", "--service", "example.org"],
        vec!["probe", "run", "--service", "all", "--timeout-ms", "0"],
    ] {
        let x = command().args(args).output().unwrap();
        assert_eq!(x.status.code(), Some(2));
    }
}

#[test]
fn https_plan_does_not_launch_curl_or_access_network() {
    let x = command()
        .args([
            "probe",
            "plan",
            "--service",
            "telegram",
            "--https",
            "on",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(x.status.success());
    let v: serde_json::Value = serde_json::from_slice(&x.stdout).unwrap();
    assert_eq!(v["network_accessed"], false);
    assert_eq!(v["schema_version"], 2);
    assert_eq!(v["https_enabled"], true);
    assert_eq!(v["network_profile"], "system-route-https-head-v1");
    let x = command()
        .args(["probe", "run", "--service", "all", "--https", "invalid"])
        .output()
        .unwrap();
    assert_eq!(x.status.code(), Some(2));
}

#[test]
fn bidirectional_dns_plan_is_explicit_and_offline() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../profiles/dns-bidirectional-observe.toml");
    let x = command()
        .args(["config", "plan", "--config"])
        .arg(path)
        .arg("--json")
        .output()
        .unwrap();
    assert!(x.status.success(), "{}", String::from_utf8_lossy(&x.stderr));
    let v: serde_json::Value = serde_json::from_slice(&x.stdout).unwrap();
    assert_eq!(v["driver_loaded"], false);
    assert_eq!(v["bidirectional_observe"], true);
    assert_eq!(v["capture_visibility"], "bidirectional_partial");
    assert!(v["filter"].as_str().unwrap().contains("inbound and"));
}

#[cfg(all(target_os = "windows", target_arch = "x86_64"))]
#[test]
fn non_elevated_run_fails_before_driver_file_access() {
    let doctor = command().args(["doctor", "--json"]).output().unwrap();
    let v: serde_json::Value = serde_json::from_slice(&doctor.stdout).unwrap();
    let elevated = v["is_elevated"].as_bool().expect("token elevation unknown");
    if elevated {
        // Hosted runners can be elevated; never launch a driver from CI.
        return;
    }
    let result = command()
        .args([
            "run",
            "--target",
            "192.0.2.1",
            "--port",
            "53",
            "--driver-dir",
            "missing-driver-directory",
        ])
        .output()
        .unwrap();
    assert_eq!(result.status.code(), Some(5));
    assert!(String::from_utf8_lossy(&result.stderr).contains("Run as administrator"));
    assert!(result.stdout.is_empty());
}

#[test]
fn extended_probe_plan_is_offline_and_requires_https() {
    let result = command()
        .args(["probe", "plan", "--service", "all", "--extended", "on"])
        .output()
        .unwrap();
    assert_eq!(result.status.code(), Some(2));
    let result = command()
        .args([
            "probe",
            "plan",
            "--service",
            "all",
            "--https",
            "on",
            "--extended",
            "on",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(result.status.success());
    let v: serde_json::Value = serde_json::from_slice(&result.stdout).unwrap();
    assert_eq!(v["schema_version"], 3);
    assert_eq!(v["network_profile"], "system-route-extended-v1");
    assert_eq!(v["network_accessed"], false);
    assert_eq!(v["http3"]["fallback"], false);
    assert_eq!(v["public_checks"].as_array().unwrap().len(), 6);
    assert_eq!(v["public_checks"][3]["method"], "unsupported");
    assert_eq!(v["public_checks"][5]["method"], "unsupported");
}

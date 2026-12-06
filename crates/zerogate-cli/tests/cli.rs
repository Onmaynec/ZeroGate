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
fn help_describes_limitations() {
    let x = command().arg("--help").output().unwrap();
    assert!(x.status.success());
    assert!(
        String::from_utf8_lossy(&x.stdout).contains("Обход DPI в этой версии ещё не реализован")
    );
}

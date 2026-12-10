#[test]
fn filesystem_contract() {
    let status = std::process::Command::new("python3")
        .arg(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/e2e.py"))
        .arg(env!("CARGO_BIN_EXE_cache-clean"))
        .status()
        .expect("python3 is required for filesystem integration tests");
    assert!(status.success());
}

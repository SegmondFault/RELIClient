use std::fs;

use assert_cmd::Command;
use serde_json::Value;
use tempfile::TempDir;

const SHA256: &str = "abababababababababababababababababababababababababababababababab";

fn config(directory: &TempDir, backend: &str) -> std::path::PathBuf {
    let path = directory.path().join("relic-client.toml");
    let store = match backend {
        "sqlite" => "backend = \"sqlite\"\npath = \"ledger.sqlite3\"",
        "jsonl" => "backend = \"jsonl\"\npath = \"ledger.jsonl\"",
        "none" => "backend = \"none\"",
        _ => panic!("unsupported test backend"),
    };
    fs::write(
        &path,
        format!("[server]\nurl = \"https://relic.example/\"\n\n[publication_store]\n{store}\n"),
    )
    .unwrap();
    path
}

fn client(config: &std::path::Path) -> Command {
    let mut command = Command::cargo_bin("relic-client").unwrap();
    command.arg("--config").arg(config);
    command
}

fn exercise_backend(backend: &str) {
    let directory = TempDir::new().unwrap();
    let config = config(&directory, backend);
    client(&config).arg("init").assert().success();

    let output = client(&config)
        .args([
            "record",
            "--object-type",
            "bsim",
            "--sha256",
            SHA256,
            "--state",
            "staged",
            "--submission-id",
            "c9349820-8054-4bf7-9dda-03f07e6ef8af",
            "--checked-at",
            "2026-11-26T12:00:00Z",
        ])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let created: Value = serde_json::from_slice(&output.stdout).unwrap();
    let local_id = created["local_publication_id"].as_str().unwrap();
    assert_eq!(created["state"], "staged");

    let output = client(&config)
        .args([
            "record",
            "--local-publication-id",
            local_id,
            "--object-type",
            "bsim",
            "--sha256",
            SHA256,
            "--state",
            "admitted",
            "--integrity-id",
            "42",
            "--checked-at",
            "2026-11-26T12:01:00Z",
        ])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );

    let output = client(&config)
        .args(["status", "--sha256", SHA256])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let records: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(records.as_array().unwrap().len(), 1);
    assert_eq!(records[0]["state"], "admitted");
    assert_eq!(records[0]["integrity_id"], 42);
    assert_eq!(
        records[0]["submission_id"],
        "c9349820-8054-4bf7-9dda-03f07e6ef8af"
    );
}

#[test]
fn sqlite_backend_tracks_state_transitions() {
    exercise_backend("sqlite");
}

#[test]
fn jsonl_backend_tracks_state_transitions() {
    exercise_backend("jsonl");
}

#[test]
fn none_backend_is_explicitly_stateless() {
    let directory = TempDir::new().unwrap();
    let config = config(&directory, "none");
    client(&config).arg("init").assert().success();
    let output = client(&config).arg("status").output().unwrap();
    let records: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(records, serde_json::json!([]));
}

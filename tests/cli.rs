use std::{
    fs,
    io::{Read, Write},
    net::{TcpListener, TcpStream},
    thread,
};

use assert_cmd::Command;
use serde_json::Value;
use tempfile::TempDir;

const SHA256: &str = "abababababababababababababababababababababababababababababababab";
const LOCAL_BATCH_ID: &str = "1d20f708-0f16-43ef-9767-989beaba4314";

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

fn analyst_config(directory: &TempDir) -> std::path::PathBuf {
    let path = directory.path().join("analyst.toml");
    fs::write(
        &path,
        format!(
            "[server]\nurl = \"https://relic.example\"\n\n[identity]\nkey = \"{}\"\n\n[publication_store]\nbackend = \"none\"\n",
            directory.path().join("analyst-key").display()
        ),
    )
    .unwrap();
    path
}

fn token_config(directory: &TempDir, url: &str) -> std::path::PathBuf {
    let path = directory.path().join("token.toml");
    fs::write(
        &path,
        format!(
            "[server]\nurl = \"{url}\"\ntoken_environment = \"RELIC_TEST_TOKEN\"\n\n[identity]\nkey = \"unused\"\n\n[publication_store]\nbackend = \"sqlite\"\npath = \"ledger.sqlite3\"\n"
        ),
    )
    .unwrap();
    path
}

fn request(stream: &mut TcpStream) -> (String, Vec<(String, String)>, Vec<u8>) {
    let mut bytes = Vec::new();
    let mut buffer = [0_u8; 4096];
    let header_end = loop {
        let count = stream.read(&mut buffer).unwrap();
        assert_ne!(count, 0, "connection closed before HTTP headers");
        bytes.extend_from_slice(&buffer[..count]);
        if let Some(index) = bytes.windows(4).position(|window| window == b"\r\n\r\n") {
            break index + 4;
        }
    };
    let header = std::str::from_utf8(&bytes[..header_end]).unwrap();
    let mut lines = header.split("\r\n");
    let request_line = lines.next().unwrap().to_string();
    let headers: Vec<(String, String)> = lines
        .filter_map(|line| line.split_once(':'))
        .map(|(key, value)| (key.to_ascii_lowercase(), value.trim().to_string()))
        .collect();
    let length: usize = headers
        .iter()
        .find(|(key, _)| key == "content-length")
        .map_or(0, |(_, value)| value.parse().unwrap());
    while bytes.len() - header_end < length {
        let count = stream.read(&mut buffer).unwrap();
        assert_ne!(count, 0, "connection closed before HTTP body");
        bytes.extend_from_slice(&buffer[..count]);
    }
    (
        request_line,
        headers,
        bytes[header_end..header_end + length].to_vec(),
    )
}

fn respond(stream: &mut TcpStream, status: &str, body: &str) {
    write!(
        stream,
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
    .unwrap();
    stream.flush().unwrap();
}

fn client(config: &std::path::Path) -> Command {
    let mut command = Command::cargo_bin("relic-client").unwrap();
    command.arg("--config").arg(config);
    command
}

#[test]
fn zero_argument_mode_requires_an_interactive_terminal() {
    let directory = TempDir::new().unwrap();
    let config = config(&directory, "none");
    client(&config)
        .assert()
        .failure()
        .stderr(predicates::str::contains(
            "zero-argument RELIClient dashboard requires an interactive terminal",
        ));
}

fn exercise_backend(backend: &str) {
    let directory = TempDir::new().unwrap();
    let config = config(&directory, backend);
    client(&config).arg("init").assert().success();

    let output = client(&config)
        .args([
            "record",
            "--local-batch-id",
            LOCAL_BATCH_ID,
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
    assert_eq!(created["local_batch_id"], LOCAL_BATCH_ID);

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
        .args([
            "status",
            "--local-batch-id",
            LOCAL_BATCH_ID,
            "--sha256",
            SHA256,
        ])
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

#[test]
fn api_status_checks_health_and_authenticated_identity() {
    let directory = TempDir::new().unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let (line, headers, body) = request(&mut stream);
        assert_eq!(line, "GET /healthz HTTP/1.1");
        assert!(headers.iter().all(|(key, _)| key != "authorization"));
        assert!(body.is_empty());
        respond(&mut stream, "200 OK", r#"{"status":"ok"}"#);

        let (mut stream, _) = listener.accept().unwrap();
        let (line, headers, body) = request(&mut stream);
        assert_eq!(line, "GET /v1/me HTTP/1.1");
        assert!(
            headers
                .iter()
                .any(|(key, value)| { key == "authorization" && value == "Bearer test-token" })
        );
        assert!(body.is_empty());
        respond(
            &mut stream,
            "200 OK",
            r#"{"user_id":"11111111-1111-4111-8111-111111111111","role":"analyst","owner_type":"human","public_key":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","created_at":"2026-01-01T00:00:00Z","revoked":false}"#,
        );
    });

    let config = token_config(&directory, &url);
    let output = client(&config)
        .env("RELIC_TEST_TOKEN", "test-token")
        .arg("api-status")
        .output()
        .unwrap();
    server.join().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let result: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(result["server_url"], url);
    assert_eq!(result["health"]["status"], "ok");
    assert_eq!(result["authenticated"], true);
    assert_eq!(result["identity"]["role"], "analyst");
}

#[test]
fn registrations_calls_the_authenticated_moderator_endpoint() {
    let directory = TempDir::new().unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let (line, headers, body) = request(&mut stream);
        assert_eq!(line, "GET /v1/registrations?status=approved HTTP/1.1");
        assert!(
            headers
                .iter()
                .any(|(key, value)| key == "authorization" && value == "Bearer test-token")
        );
        assert!(body.is_empty());
        respond(&mut stream, "200 OK", "[]");
    });
    let config = token_config(&directory, &url);
    let output = client(&config)
        .env("RELIC_TEST_TOKEN", "test-token")
        .args(["registrations", "--status", "approved"])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        serde_json::from_slice::<Value>(&output.stdout).unwrap(),
        serde_json::json!([])
    );
    server.join().unwrap();
}

#[test]
fn admission_probe_reports_rejection_without_creating_a_submission() {
    let directory = TempDir::new().unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let (line, headers, body) = request(&mut stream);
        assert_eq!(line, "POST /v1/bsim HTTP/1.1");
        assert!(
            headers
                .iter()
                .any(|(key, value)| key == "authorization" && value == "Bearer test-token")
        );
        assert_eq!(body, b"{}");
        respond(
            &mut stream,
            "422 Unprocessable Entity",
            r#"{"detail":"signature required"}"#,
        );
    });
    let config = token_config(&directory, &url);
    let output = client(&config)
        .env("RELIC_TEST_TOKEN", "test-token")
        .arg("admission-probe")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let result: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(result["rejected"], true);
    assert_eq!(result["status"], 422);
    server.join().unwrap();
}

#[test]
fn role_boundaries_reuses_one_authenticated_client_for_all_probes() {
    let directory = TempDir::new().unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let server = thread::spawn(move || {
        let responses = [
            (
                "GET /v1/me HTTP/1.1",
                "200 OK",
                r#"{"user_id":"11111111-1111-1111-1111-111111111111","role":"viewer","owner_type":"human","public_key":"00","created_at":"2026-11-29T00:00:00Z","revoked":false}"#,
            ),
            (
                "GET /v1/bsim-signatures/22222222-2222-2222-2222-222222222222/cosine/33333333-3333-3333-3333-333333333333 HTTP/1.1",
                "200 OK",
                r#"{"similarity":0.5}"#,
            ),
            (
                "GET /v1/registrations?status=pending HTTP/1.1",
                "403 Forbidden",
                r#"{"detail":"Role not permitted for this operation"}"#,
            ),
            (
                "POST /v1/bsim HTTP/1.1",
                "403 Forbidden",
                r#"{"detail":"Role not permitted for this operation"}"#,
            ),
        ];
        for (expected_line, status, response_body) in responses {
            let (mut stream, _) = listener.accept().unwrap();
            let (line, headers, _) = request(&mut stream);
            assert_eq!(line, expected_line);
            assert!(
                headers
                    .iter()
                    .any(|(key, value)| key == "authorization" && value == "Bearer test-token")
            );
            respond(&mut stream, status, response_body);
        }
    });
    let config = token_config(&directory, &url);
    let output = client(&config)
        .env("RELIC_TEST_TOKEN", "test-token")
        .args([
            "role-boundaries",
            "22222222-2222-2222-2222-222222222222",
            "33333333-3333-3333-3333-333333333333",
        ])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let result: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(result["identity"]["role"], "viewer");
    assert_eq!(result["read_bsim_cosine"]["similarity"], 0.5);
    assert_eq!(result["moderator_registration_queue"]["allowed"], false);
    assert_eq!(result["moderator_registration_queue"]["status"], 403);
    assert_eq!(result["bsim_admission"]["status"], 403);
    server.join().unwrap();
}

#[test]
fn submit_fidbf_rejects_object_digest_mismatch_before_login() {
    let directory = TempDir::new().unwrap();
    let config = analyst_config(&directory);
    let object = directory.path().join("sample.fidbf");
    fs::write(&object, b"not the claimed object").unwrap();
    let manifest = directory.path().join("signed.json");
    fs::write(
        &manifest,
        serde_json::to_vec(&serde_json::json!({
            "fidbf": {
                "fidbf_id": "5e761f61-4bd3-4c26-9085-bab99c65db09",
                "sha256": SHA256
            },
            "analyst_signatures": {
                "source": "00".repeat(64),
                "batch": "00".repeat(64),
                "fidbf": "00".repeat(64)
            }
        }))
        .unwrap(),
    )
    .unwrap();

    client(&config)
        .args([
            "submit-fidbf",
            "--signed-manifest",
            manifest.to_str().unwrap(),
            "--object",
            object.to_str().unwrap(),
        ])
        .assert()
        .failure()
        .stderr(predicates::str::contains("FIDBF object SHA-256 mismatch"));
}

#[test]
fn catalogue_rejects_malformed_filter_without_network_access() {
    let directory = TempDir::new().unwrap();
    let config = config(&directory, "none");
    client(&config)
        .args(["catalogue", "binaries", "--filter", "Not-A-Field=x"])
        .assert()
        .failure()
        .stderr(predicates::str::contains(
            "filter key must begin with a lowercase ASCII letter",
        ));
}

#[test]
fn bsim_comparison_commands_call_the_authenticated_read_api() {
    const BSIM_ID: &str = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
    const LEFT_ID: &str = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";
    const RIGHT_ID: &str = "cccccccc-cccc-4ccc-8ccc-cccccccccccc";

    let directory = TempDir::new().unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let (line, headers, body) = request(&mut stream);
        assert_eq!(line, format!("GET /v1/bsim/{BSIM_ID}/signatures HTTP/1.1"));
        assert!(
            headers
                .iter()
                .any(|(key, value)| key == "authorization" && value == "Bearer test-token")
        );
        assert!(body.is_empty());
        respond(
            &mut stream,
            "200 OK",
            &format!(r#"[{{"bsim_signature_id":"{LEFT_ID}","function_name":"left"}}]"#),
        );

        let (mut stream, _) = listener.accept().unwrap();
        let (line, headers, body) = request(&mut stream);
        assert!(line.starts_with(&format!("GET /v1/bsim-signatures/{LEFT_ID}/similar?")));
        for parameter in [
            "limit=7",
            "min_similarity=0.75",
            "probe_features=128",
            "exact=true",
        ] {
            assert!(line.contains(parameter), "missing {parameter} in {line}");
        }
        assert!(
            headers
                .iter()
                .any(|(key, value)| key == "authorization" && value == "Bearer test-token")
        );
        assert!(body.is_empty());
        respond(
            &mut stream,
            "200 OK",
            &format!(
                r#"[{{"bsim_signature_id":"{RIGHT_ID}","similarity":0.875,"shared_features":42}}]"#
            ),
        );

        let (mut stream, _) = listener.accept().unwrap();
        let (line, headers, body) = request(&mut stream);
        assert_eq!(
            line,
            format!("GET /v1/bsim-signatures/{LEFT_ID}/cosine/{RIGHT_ID} HTTP/1.1")
        );
        assert!(
            headers
                .iter()
                .any(|(key, value)| key == "authorization" && value == "Bearer test-token")
        );
        assert!(body.is_empty());
        respond(&mut stream, "200 OK", r#"{"similarity":0.875}"#);
    });

    let config = token_config(&directory, &url);
    let signatures = client(&config)
        .env("RELIC_TEST_TOKEN", "test-token")
        .args(["bsim", "signatures", BSIM_ID])
        .output()
        .unwrap();
    assert!(
        signatures.status.success(),
        "{}",
        String::from_utf8_lossy(&signatures.stderr)
    );
    let signatures: Value = serde_json::from_slice(&signatures.stdout).unwrap();
    assert_eq!(signatures[0]["bsim_signature_id"], LEFT_ID);

    let similar = client(&config)
        .env("RELIC_TEST_TOKEN", "test-token")
        .args([
            "bsim",
            "similar",
            LEFT_ID,
            "--limit",
            "7",
            "--min-similarity",
            "0.75",
            "--probe-features",
            "128",
            "--exact",
        ])
        .output()
        .unwrap();
    assert!(
        similar.status.success(),
        "{}",
        String::from_utf8_lossy(&similar.stderr)
    );
    let similar: Value = serde_json::from_slice(&similar.stdout).unwrap();
    assert_eq!(similar[0]["similarity"], 0.875);

    let compare = client(&config)
        .env("RELIC_TEST_TOKEN", "test-token")
        .args(["bsim", "compare", LEFT_ID, RIGHT_ID])
        .output()
        .unwrap();
    server.join().unwrap();
    assert!(
        compare.status.success(),
        "{}",
        String::from_utf8_lossy(&compare.stderr)
    );
    let compare: Value = serde_json::from_slice(&compare.stdout).unwrap();
    assert_eq!(compare["similarity"], 0.875);
}

#[test]
fn submit_fidbf_uploads_object_then_signed_manifest_and_records_receipt() {
    let directory = TempDir::new().unwrap();
    let object_bytes = b"small valid transport canary";
    let object_sha256 = hex::encode(<sha2::Sha256 as sha2::Digest>::digest(object_bytes));
    let fidbf_id = "5e761f61-4bd3-4c26-9085-bab99c65db09";
    let manifest_value = serde_json::json!({
        "analyst_user_id": "43b39c8f-ee5b-4995-9dfc-37765c84d51e",
        "source": {"source_type": "FIDBF"},
        "fidbf": {
            "fidbf_id": fidbf_id,
            "storage_path": format!("{}/{}.fidbf", &object_sha256[..2], object_sha256),
            "sha256": object_sha256,
            "md5": "00000000000000000000000000000000"
        },
        "analyst_signatures": {
            "source": "00".repeat(64),
            "batch": "11".repeat(64),
            "fidbf": "22".repeat(64)
        }
    });
    let signed_manifest = serde_json::to_string(&manifest_value).unwrap();
    let object = directory.path().join("sample.fidbf");
    let manifest = directory.path().join("signed.json");
    fs::write(&object, object_bytes).unwrap();
    fs::write(&manifest, &signed_manifest).unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let expected_sha256 = manifest_value["fidbf"]["sha256"]
        .as_str()
        .unwrap()
        .to_string();
    let expected_manifest = signed_manifest.clone();
    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let (line, headers, body) = request(&mut stream);
        assert_eq!(
            line,
            format!("PUT /v1/fidbf-objects/{expected_sha256} HTTP/1.1")
        );
        assert!(
            headers
                .iter()
                .any(|(key, value)| { key == "authorization" && value == "Bearer test-token" })
        );
        assert_eq!(body, object_bytes);
        respond(
            &mut stream,
            "201 Created",
            &format!(
                "{{\"sha256\":\"{expected_sha256}\",\"md5\":\"00000000000000000000000000000000\",\"size_bytes\":{}}}",
                object_bytes.len()
            ),
        );

        let (mut stream, _) = listener.accept().unwrap();
        let (line, headers, body) = request(&mut stream);
        assert_eq!(line, "POST /v1/fidbf HTTP/1.1");
        assert!(
            headers
                .iter()
                .any(|(key, value)| { key == "authorization" && value == "Bearer test-token" })
        );
        assert_eq!(body, expected_manifest.as_bytes());
        respond(
            &mut stream,
            "202 Accepted",
            &format!(
                "{{\"submission_id\":\"{fidbf_id}\",\"kind\":\"fidbf\",\"status\":\"pending\",\"result\":null,\"error\":null}}"
            ),
        );
    });

    let config = token_config(&directory, &url);
    let output = client(&config)
        .env("RELIC_TEST_TOKEN", "test-token")
        .args([
            "submit-fidbf",
            "--signed-manifest",
            manifest.to_str().unwrap(),
            "--object",
            object.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    server.join().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let result: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(result["submission"]["submission_id"], fidbf_id);
    assert_eq!(result["publication"]["state"], "staged");
    assert_eq!(result["publication"]["object_sha256"], object_sha256);
}

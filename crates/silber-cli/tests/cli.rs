use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

const ABC_SHA256: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

static COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("silber-cli-test-{}-{id}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn file(&self, name: &str, contents: &[u8]) -> PathBuf {
        let path = self.0.join(name);
        fs::write(&path, contents).unwrap();
        path
    }

    fn database(&self) -> PathBuf {
        self.0.join("silber-test.sqlite")
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn silber(args: &[&str]) -> Output {
    let temp = TempDir::new();
    silber_with_database(args, &temp.database())
}

fn silber_with_database(args: &[&str], database: &std::path::Path) -> Output {
    Command::new(env!("CARGO_BIN_EXE_silber"))
        .args(args)
        .env("SILBER_DATABASE_PATH", database)
        .output()
        .expect("silber binary should run")
}

fn silber_with_input(args: &[&str], database: &std::path::Path, input: &[u8]) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_silber"))
        .args(args)
        .env("SILBER_DATABASE_PATH", database)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("silber binary should run");
    child
        .stdin
        .take()
        .expect("child stdin is piped")
        .write_all(input)
        .expect("input reaches CLI");
    child.wait_with_output().expect("CLI process exits")
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

#[test]
fn system_info_reports_real_platform_details() {
    let out = silber(&["system", "info"]);
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let text = stdout(&out);
    assert!(text.contains("Platform: "));
    assert!(text.contains(&format!("OS: {}", std::env::consts::OS)));
    assert!(text.contains(&format!("Architecture: {}", std::env::consts::ARCH)));
    assert!(text.contains("Hostname: "));
    assert!(text.contains("SILBER Version: "));
}

#[test]
fn system_hash_computes_sha256_and_verifies_integrity() {
    let dir = TempDir::new();
    let file = dir.file("abc.txt", b"abc");
    let file_arg = file.to_str().unwrap();

    let out = silber(&["system", "hash", file_arg]);
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let text = stdout(&out);
    assert!(text.contains(ABC_SHA256), "stdout: {text}");
    assert!(text.contains("Size: 3 bytes"));
    assert!(text.contains("Modified during hash: false"));

    let matched = silber(&["system", "hash", file_arg, "--expected", ABC_SHA256]);
    assert_eq!(
        matched.status.code(),
        Some(0),
        "stderr: {}",
        stderr(&matched)
    );
    assert!(stdout(&matched).contains("Match: true"));
    assert!(stdout(&matched).contains("Modified during hash: false"));

    let mismatched = silber(&["system", "hash", file_arg, "--expected", &"0".repeat(64)]);
    assert_eq!(mismatched.status.code(), Some(1));
    assert!(stdout(&mismatched).contains("Match: false"));
    assert!(stderr(&mismatched).contains("integrity mismatch"));

    let invalid = silber(&["system", "hash", file_arg, "--expected", "not-a-digest"]);
    assert_eq!(invalid.status.code(), Some(1));
    assert!(stderr(&invalid).contains("64 hexadecimal"));
}

#[test]
fn system_hash_rejects_missing_and_directory_paths() {
    let dir = TempDir::new();
    let missing = dir.0.join("missing.txt");
    let missing_out = silber(&["system", "hash", missing.to_str().unwrap()]);
    assert_eq!(missing_out.status.code(), Some(1));
    assert!(stderr(&missing_out).contains("error:"));

    let dir_out = silber(&["system", "hash", dir.0.to_str().unwrap()]);
    assert_eq!(dir_out.status.code(), Some(1));
    assert!(stderr(&dir_out).contains("not a regular file"));
}

#[test]
fn system_hash_and_inspect_accept_paths_with_spaces() {
    let dir = TempDir::new();
    let file = dir.file("file with spaces.txt", b"abc");
    let file_arg = file.to_str().unwrap();

    let hash = silber(&["system", "hash", file_arg]);
    assert_eq!(hash.status.code(), Some(0), "stderr: {}", stderr(&hash));
    assert!(stdout(&hash).contains(ABC_SHA256));

    let inspect = silber(&["system", "inspect", file_arg]);
    assert_eq!(
        inspect.status.code(),
        Some(0),
        "stderr: {}",
        stderr(&inspect)
    );
    let text = stdout(&inspect);
    assert!(text.contains("file with spaces.txt"));
    assert!(text.contains("Type: file"));
}

#[test]
fn system_inspect_reports_metadata_without_contents() {
    let dir = TempDir::new();
    let file = dir.file("inspect-me.txt", b"top-secret-content");
    let out = silber(&["system", "inspect", file.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let text = stdout(&out);
    assert!(text.contains("Type: file"));
    assert!(text.contains("Size: 18 bytes"));
    assert!(text.contains("Read-only: false"));
    assert!(text.contains("Mode: "));
    assert!(!text.contains("Symlink target:"));
    assert!(!text.contains("top-secret-content"));

    let missing = silber(&["system", "inspect", dir.0.join("nope").to_str().unwrap()]);
    assert_eq!(missing.status.code(), Some(1));
    assert!(stderr(&missing).contains("error:"));
}

#[test]
fn system_audit_prints_structured_findings() {
    let out = silber(&["system", "audit"]);
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let text = stdout(&out);
    assert!(text.contains("System Audit"));
    assert!(text.contains("Coverage: "));
    assert!(text.contains("Checks evaluated: "));
    assert!(text.contains("Issues found: "));
    assert!(text.contains("Not evaluated: "));
    assert!(text.contains("Findings: "));
    assert!(text.contains("[SYS-"));
    assert!(text.contains("Outcome: "));
    assert!(text.contains("Description: "));
    assert!(text.contains("Severity: "));
    assert!(text.contains("Evidence: "));
    assert!(text.contains("Remediation: "));
    assert!(text.contains("SYS-ENV-SECRET-NAMES"));
}

#[cfg(windows)]
#[test]
fn system_audit_reports_partial_coverage_on_windows() {
    let out = silber(&["system", "audit"]);
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let text = stdout(&out);
    assert!(text.contains("Coverage: PARTIAL"));
    assert!(text.contains("Coverage note: Windows audit coverage is PARTIAL"));
    assert!(text.contains("WARNING: Audit coverage is PARTIAL"));
    assert!(text.contains("check(s) or target(s) were not evaluated"));
    assert!(text.contains("SYS-WIN-ACL-UNSUPPORTED"));
    assert!(text.contains("Outcome: NotEvaluated"));
}

#[cfg(unix)]
#[test]
fn system_audit_reports_full_coverage_and_unix_checks() {
    let out = silber(&["system", "audit"]);
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let text = stdout(&out);
    assert!(text.contains("Coverage: FULL"));
    assert!(!text.contains("WARNING: Audit coverage is PARTIAL"));
    assert!(text.contains("SYS-U-FILE-PASSWD"));
    assert!(text.contains("SYS-U-FILE-SHADOW"));
    assert!(text.contains("SYS-U-PATH"));
}

#[cfg(unix)]
#[test]
fn system_inspect_reports_symlink_on_unix() {
    use std::os::unix::fs::symlink;

    let dir = TempDir::new();
    let target = dir.file("target.txt", b"abc");
    let link = dir.0.join("link.txt");
    symlink(&target, &link).unwrap();

    let out = silber(&["system", "inspect", link.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let text = stdout(&out);
    assert!(text.contains("Type: symlink"));
    assert!(text.contains("Symlink target: "));
    assert!(text.contains("Mode: not applicable"));
    assert!(!text.contains("World-writable:"));

    let hash = silber(&["system", "hash", link.to_str().unwrap()]);
    assert_eq!(hash.status.code(), Some(0), "stderr: {}", stderr(&hash));
    assert!(stdout(&hash).contains(ABC_SHA256));
}

#[test]
fn cli_exit_codes_for_argument_and_file_errors() {
    let dir = TempDir::new();
    let missing = dir.0.join("does-not-exist.txt");

    let missing_arg = silber(&["system", "hash"]);
    assert_eq!(missing_arg.status.code(), Some(2));
    assert!(stderr(&missing_arg).contains("required arguments"));

    let unknown_subcommand = silber(&["system", "bogus"]);
    assert_eq!(unknown_subcommand.status.code(), Some(2));
    assert!(stderr(&unknown_subcommand).contains("unrecognized subcommand"));

    let missing_file = silber(&["system", "hash", missing.to_str().unwrap()]);
    assert_eq!(missing_file.status.code(), Some(1));
    assert!(stderr(&missing_file).contains("error:"));

    let unknown_flag = silber(&["system", "info", "--bogus"]);
    assert_eq!(unknown_flag.status.code(), Some(2));
}

#[test]
fn status_lists_all_implemented_modules_as_ready() {
    let out = silber(&["status"]);
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let text = stdout(&out);
    assert!(text.contains("System Security (Ready)"));
    assert!(text.contains("Web Security (Ready)"));
    assert!(text.contains("Network Security (Ready)"));
    assert!(text.contains("Information Gathering (Ready)"));
    assert!(text.contains("Vulnerability Assessment (Ready)"));
    assert!(text.contains("Security Learning Lab (Ready)"));
}

#[test]
fn vulnerability_assessment_web_profile_persists_bounded_source_and_history() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind local web fixture");
    let port = listener.local_addr().unwrap().port();
    let port_arg = port.to_string();
    let server = std::thread::spawn(move || {
        use std::io::{Read, Write};
        let mut requests = Vec::new();
        for request_index in 0..2 {
            let Ok((mut stream, _)) = listener.accept() else {
                return requests;
            };
            let mut request = [0u8; 2048];
            let read = stream.read(&mut request).unwrap_or(0);
            requests.push(String::from_utf8_lossy(&request[..read]).into_owned());
            if request_index == 0 {
                let response =
                    "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
                let _ = stream.write_all(response.as_bytes());
            }
        }
        requests
    });

    let temp = TempDir::new();
    let database = temp.database();
    let url = format!("http://127.0.0.1:{port}/?token=must-not-be-forwarded");
    let output = silber_with_database(
        &[
            "assess",
            &url,
            "--profile",
            "web",
            "--port",
            &port_arg,
            "--json",
        ],
        &database,
    );
    let requests = server.join().expect("local assessment server exits");
    assert_eq!(output.status.code(), Some(0), "stderr: {}", stderr(&output));
    let saved: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("assess emits persisted JSON");
    assert_eq!(saved["module_id"], "vulnerability_assessment");
    assert_eq!(saved["status"], "completed_with_issues_and_gaps");
    assert_eq!(saved["result"]["profile"], "web");
    assert_eq!(
        saved["result"]["source_results"].as_array().unwrap().len(),
        1
    );
    assert!(!stdout(&output).contains("must-not-be-forwarded"));
    assert!(requests[0].starts_with("GET / HTTP/"));
    assert!(!requests
        .iter()
        .any(|request| request.contains("must-not-be-forwarded")));

    let findings = saved["report"]["findings"]
        .as_array()
        .expect("structured findings are saved");
    assert!(findings.iter().any(|finding| {
        finding["id"] == "VA-HTTP-WEB-HDR-CSP"
            && finding["confidence"] == "confirmed"
            && finding["affected_target"]
                .as_str()
                .unwrap_or_default()
                .starts_with("http://127.0.0.1:")
            && finding["assessment_module"] == "web_security"
            && finding["evidence"]
                .as_str()
                .unwrap_or_default()
                .contains("Content-Security-Policy")
    }));

    let id = saved["id"].as_str().expect("saved assessment ID");
    let history = silber_with_database(&["history", id, "--format", "json"], &database);
    assert_eq!(
        history.status.code(),
        Some(0),
        "stderr: {}",
        stderr(&history)
    );
    let reopened: serde_json::Value =
        serde_json::from_slice(&history.stdout).expect("history result is JSON");
    assert_eq!(reopened["result"]["profile"], "web");
    assert_eq!(
        reopened["report"]["findings"][0]["assessment_module"],
        "web_security"
    );
}

#[test]
fn vulnerability_assessment_system_profile_is_available_through_cli() {
    let temp = TempDir::new();
    let database = temp.database();
    let output = silber_with_database(&["assess", "--profile", "system", "--json"], &database);
    assert_eq!(output.status.code(), Some(0), "stderr: {}", stderr(&output));
    let saved: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("system assess emits persisted JSON");
    assert_eq!(saved["result"]["profile"], "system");
    assert_eq!(saved["target"], "local system");
    assert_eq!(saved["module_id"], "vulnerability_assessment");
    assert!(saved["result"]["source_results"][0]["findings"].is_array());
}

#[test]
fn failed_vulnerability_assessment_is_persisted_with_failed_status() {
    let reservation =
        std::net::TcpListener::bind("127.0.0.1:0").expect("reserve a local unused port");
    let port = reservation.local_addr().unwrap().port();
    drop(reservation);
    let port_arg = port.to_string();
    let url = format!("http://127.0.0.1:{port}/");
    let temp = TempDir::new();
    let database = temp.database();

    let output = silber_with_database(
        &[
            "assess",
            &url,
            "--profile",
            "web",
            "--port",
            &port_arg,
            "--json",
        ],
        &database,
    );
    assert_eq!(output.status.code(), Some(1));
    assert!(stderr(&output).contains("assessment failed"));
    let saved: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("failed assessment record is JSON");
    assert_eq!(saved["status"], "failed");
    assert_eq!(saved["result"]["execution_status"], "failed");
    assert_eq!(saved["report"]["findings"].as_array().unwrap().len(), 0);
    assert!(!saved["result"]["errors"].as_array().unwrap().is_empty());
}

#[test]
fn information_gathering_persists_ip_result_and_is_available_in_history() {
    let temp = TempDir::new();
    let database = temp.database();
    let out = silber_with_database(
        &["gather", "127.0.0.1", "--records", "A,AAAA", "--json"],
        &database,
    );
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let saved: serde_json::Value =
        serde_json::from_slice(&out.stdout).expect("gather emits valid persisted JSON");
    let id = saved["id"].as_str().expect("assessment ID is included");
    assert_eq!(saved["module_id"], "information_gathering");
    assert_eq!(saved["target"], "127.0.0.1");
    assert_eq!(saved["result"]["resolved_ips"][0], "127.0.0.1");
    assert_eq!(saved["report"]["findings"][0]["id"], "INFO-DNS-A");

    let history = silber_with_database(&["history", id, "--format", "json"], &database);
    assert_eq!(
        history.status.code(),
        Some(0),
        "stderr: {}",
        stderr(&history)
    );
    let retrieved: serde_json::Value =
        serde_json::from_slice(&history.stdout).expect("history emits assessment JSON");
    assert_eq!(retrieved["id"], id);
    assert_eq!(
        retrieved["result"]["ip_classifications"][0]["kind"],
        "loopback"
    );
}

#[test]
fn information_gathering_rejects_bad_targets_and_record_types() {
    let invalid_target = silber(&["gather", "https://example.com"]);
    assert_eq!(invalid_target.status.code(), Some(1));
    assert!(stderr(&invalid_target).contains("invalid"));

    let invalid_record = silber(&["gather", "127.0.0.1", "--records", "PTR"]);
    assert_eq!(invalid_record.status.code(), Some(1));
    assert!(stderr(&invalid_record).contains("unsupported DNS record type"));
}

#[test]
fn network_check_rejects_invalid_host_and_checks_local_listener() {
    let invalid = silber(&["network", "check", "https://example.com"]);
    assert_eq!(invalid.status.code(), Some(1));
    assert!(stderr(&invalid).contains("error:"));

    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind local mock");
    let port = listener.local_addr().expect("local addr").port();
    let port_str = port.to_string();
    let temp = TempDir::new();
    let database = temp.database();

    let out = silber_with_database(
        &[
            "network",
            "check",
            "127.0.0.1",
            "--ports",
            &port_str,
            "--json",
        ],
        &database,
    );
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let text = stdout(&out);
    assert!(text.contains("\"target_host\": \"127.0.0.1\""));
    assert!(text.contains("\"reachable\": true"));
    assert!(text.contains("NET-DNS-RESOLVE"));
    let check: serde_json::Value = serde_json::from_str(&text).expect("network output is JSON");
    let id = check["assessment_id"]
        .as_str()
        .expect("saved assessment ID returned");
    let details = silber_with_database(&["history", id, "--format", "json"], &database);
    assert_eq!(
        details.status.code(),
        Some(0),
        "stderr: {}",
        stderr(&details)
    );
    let details: serde_json::Value =
        serde_json::from_str(&stdout(&details)).expect("stored history is JSON");
    assert_eq!(details["module_id"], "network_security");
    assert_eq!(details["result"]["ports_checked"][0]["reachable"], true);
}

#[test]
fn system_audit_result_is_persisted_with_reconstructed_report() {
    let temp = TempDir::new();
    let database = temp.database();
    let audit = silber_with_database(&["system", "audit"], &database);
    assert_eq!(audit.status.code(), Some(0), "stderr: {}", stderr(&audit));
    let audit_output = stdout(&audit);
    let id = audit_output
        .lines()
        .find_map(|line| line.strip_prefix("Assessment ID: "))
        .expect("audit reports persisted ID")
        .to_string();
    let details = silber_with_database(&["history", &id, "--format", "json"], &database);
    assert_eq!(
        details.status.code(),
        Some(0),
        "stderr: {}",
        stderr(&details)
    );
    let details: serde_json::Value =
        serde_json::from_str(&stdout(&details)).expect("stored system audit is JSON");
    assert_eq!(details["module_id"], "system_security");
    assert!(!details["report"]["findings"]
        .as_array()
        .expect("system report findings array")
        .is_empty());
    assert!(details["result"]["findings"].is_array());
}

#[test]
fn web_scan_rejects_invalid_url_and_scans_local_http_server() {
    let invalid = silber(&["web", "scan", "ftp://example.com"]);
    assert_eq!(invalid.status.code(), Some(1));
    assert!(stderr(&invalid).contains("error:"));

    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind local mock");
    let addr = listener.local_addr().expect("local addr");
    let handle = std::thread::spawn(move || {
        use std::io::{Read, Write};
        if let Ok((mut stream, _)) = listener.accept() {
            let mut buf = [0u8; 1024];
            let _ = stream.read(&mut buf);
            let response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nX-Content-Type-Options: nosniff\r\nConnection: close\r\n\r\nok";
            let _ = stream.write_all(response.as_bytes());
        }
    });

    let url = format!("http://{addr}/");
    let port_str = addr.port().to_string();
    let temp = TempDir::new();
    let database = temp.database();
    let out = silber_with_database(
        &["web", "scan", &url, "--port", &port_str, "--json"],
        &database,
    );
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    handle.join().expect("mock server thread");
    let text = stdout(&out);
    assert!(text.contains("\"final_url\""));
    assert!(text.contains("\"findings\""));
    assert!(text.contains("WEB-HDR-XCTO"));
    let scan: serde_json::Value = serde_json::from_str(&text).expect("scan output is JSON");
    let assessment_id = scan["assessment_id"]
        .as_str()
        .expect("saved assessment ID returned");

    let detail = silber_with_database(&["history", assessment_id, "--format", "json"], &database);
    assert_eq!(detail.status.code(), Some(0), "stderr: {}", stderr(&detail));
    let detail: serde_json::Value =
        serde_json::from_str(&stdout(&detail)).expect("history detail is JSON");
    assert_eq!(detail["module_id"], "web_security");
    assert_eq!(detail["report"]["assessment_id"], assessment_id);
    assert!(detail["report"]["findings"]
        .as_array()
        .expect("report findings array")
        .iter()
        .any(|finding| finding["id"] == "WEB-HDR-CSP"));
    assert_eq!(detail["result"]["requested_url"], format!("http://{addr}/"));

    let filtered = silber_with_database(
        &["history", "--module", "web_security", "--limit", "1"],
        &database,
    );
    assert_eq!(
        filtered.status.code(),
        Some(0),
        "stderr: {}",
        stderr(&filtered)
    );
    assert!(stdout(&filtered).contains(assessment_id));
}

#[test]
fn history_shows_empty_state_and_rejects_missing_assessment_id() {
    let temp = TempDir::new();
    let database = temp.database();
    let empty = silber_with_database(&["history"], &database);
    assert_eq!(empty.status.code(), Some(0), "stderr: {}", stderr(&empty));
    assert!(stdout(&empty).contains("No saved assessments found."));

    let missing = silber_with_database(&["history", "not-a-real-id"], &database);
    assert_eq!(missing.status.code(), Some(1));
    assert!(stderr(&missing).contains("assessment ID was not found"));
}

#[test]
fn learning_commands_are_offline_and_practice_progress_persists_without_assessments() {
    let temp = TempDir::new();
    let database = temp.database();

    let list = silber_with_database(&["learn", "list"], &database);
    assert_eq!(list.status.code(), Some(0), "stderr: {}", stderr(&list));
    assert!(stdout(&list).contains("networking-basics | Beginner"));
    assert!(stdout(&list).contains("risk-and-evidence | Advanced"));

    let show = silber_with_database(&["learn", "show", "dns-fundamentals"], &database);
    assert_eq!(show.status.code(), Some(0), "stderr: {}", stderr(&show));
    assert!(stdout(&show).contains("DNS Fundamentals"));
    assert!(!stdout(&show).contains("Correct answer:"));
    assert!(!stdout(&show).contains("Explanation:"));

    let practice = silber_with_input(
        &["learn", "practice", "networking-basics"],
        &database,
        b"invalid\n1\n2\n",
    );
    assert_eq!(
        practice.status.code(),
        Some(0),
        "stderr: {}",
        stderr(&practice)
    );
    assert!(stdout(&practice).contains("Invalid choice"));
    assert!(stdout(&practice).contains("Score: 100% (2/2)"));
    assert!(stdout(&practice).contains("Progress saved"));

    let progress = silber_with_database(&["learn", "progress"], &database);
    assert_eq!(
        progress.status.code(),
        Some(0),
        "stderr: {}",
        stderr(&progress)
    );
    assert!(stdout(&progress).contains("networking-basics"));
    assert!(stdout(&progress).contains("attempts: 1"));
    assert!(stdout(&progress).contains("best: 100%"));

    let history = silber_with_database(&["history"], &database);
    assert_eq!(
        history.status.code(),
        Some(0),
        "stderr: {}",
        stderr(&history)
    );
    assert!(stdout(&history).contains("No saved assessments found."));
}

#[test]
fn learning_cli_rejects_unknown_lesson_ids() {
    let temp = TempDir::new();
    let output = silber_with_database(&["learn", "show", "../../not-a-lesson"], &temp.database());
    assert_eq!(output.status.code(), Some(1));
    assert!(stderr(&output).contains("unknown Learning Lab lesson ID"));
}

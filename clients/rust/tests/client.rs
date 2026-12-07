//! The client's failure paths, against stub servers. Every one must come back as a deny
//! verdict, never as an allow and never as a panic.
#![cfg(unix)]

mod common;

use std::io::Write;
use std::sync::atomic::Ordering;
use std::thread;
use std::time::{Duration, Instant};

use agent_airlock_client::{
    refusal, CheckRequest, CheckTool, Client, Decision, Verdict, CHECK_SCHEMA, MAX_ANSWER_BYTES,
    MAX_REQUEST_BYTES, VERDICT_SCHEMA,
};
use common::{stub, stub_raw, stub_with, write_private};
use serde_json::{json, Map, Value};

const ALLOW: &str =
    r#"{"schema":"airlock.verdict/v1","request_id":"r","decision":"allow","input_digest":"d"}"#;

fn sample() -> CheckRequest {
    CheckRequest::new(CheckTool::new("lookup").input_schema(json!({
        "type": "object",
        "properties": {"city": {"type": "string"}},
    })))
    .argument("city", "Pune")
}

fn client(url: &str) -> Client {
    Client::new().with_url(url).with_token("t")
}

#[track_caller]
fn client_error(verdict: &Verdict, retryable: bool, says: &str) {
    assert_eq!(verdict.decision, Decision::Deny, "{verdict:?}");
    assert!(!verdict.is_allowed());
    assert_eq!(
        verdict.rule_id.as_deref(),
        Some("client_error"),
        "{verdict:?}"
    );
    assert_eq!(
        verdict.block_reason.as_deref(),
        Some("policy_indeterminate")
    );
    assert_eq!(verdict.retryable, Some(retryable), "{verdict:?}");
    let reason = verdict.reason.as_deref().unwrap_or("");
    assert!(reason.starts_with("AIRLOCK_BLOCK: "), "{reason}");
    assert!(reason.ends_with(", so the call is refused"), "{reason}");
    assert!(reason.contains(says), "{reason:?} does not say {says:?}");
    assert_eq!(verdict.fix_hints.len(), 1);
    assert!(verdict.updated_arguments.is_none());
}

#[test]
fn an_unreachable_server_is_a_deny() {
    let verdict = Client::new()
        .with_url("unix:/nonexistent/airlock.sock")
        .with_timeout(Duration::from_millis(500))
        .check(&sample());
    client_error(&verdict, true, "could not be asked");
    let closed = Client::new()
        .with_url("http://127.0.0.1:9")
        .with_token("t")
        .check(&sample());
    client_error(&closed, true, "could not be asked");
}

#[test]
fn a_url_it_cannot_use_is_a_deny() {
    for url in [
        "ftp://example.com",
        "https://127.0.0.1:8765",
        "unix:",
        "http://",
        "http://user:pass@127.0.0.1:8765",
    ] {
        client_error(&client(url).check(&sample()), false, "");
    }
}

#[test]
fn the_request_on_the_wire() {
    let server = stub(200, ALLOW);
    let token = "k".repeat(40);
    let verdict = Client::new()
        .with_url(format!("{}/ignored/path?x=1", server.url))
        .with_token(token.clone())
        .check(&sample());
    assert_eq!(verdict.decision, Decision::Allow, "{verdict:?}");
    let raw = server.last.lock().unwrap().clone();
    let at = raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    let head = String::from_utf8(raw[..at].to_vec()).unwrap();
    let body = &raw[at + 4..];
    let mut lines = head.split("\r\n");
    assert_eq!(lines.next(), Some("POST /v1/check HTTP/1.1"));
    let headers: Vec<&str> = lines.collect();
    let port = server.url.rsplit(':').next().unwrap();
    for expected in [
        format!("Host: 127.0.0.1:{port}"),
        "Content-Type: application/json".to_owned(),
        format!("Content-Length: {}", body.len()),
        format!("Authorization: Bearer {token}"),
        "Connection: close".to_owned(),
    ] {
        assert!(
            headers.contains(&expected.as_str()),
            "{expected} not in {headers:?}"
        );
    }
    // airlock serve refuses a chunked body (411).
    assert!(!head.to_ascii_lowercase().contains("transfer-encoding"));
    let sent: Value = serde_json::from_slice(body).unwrap();
    assert_eq!(sent["schema"], CHECK_SCHEMA);
    assert_eq!(sent["tool"]["name"], "lookup");
    assert!(sent.get("request_id").is_none(), "{sent}");
}

#[test]
fn a_deadline_holds_against_a_trickling_server() {
    let server = stub_with(|stream| {
        let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 1000\r\n\r\n");
        for _ in 0..100 {
            if stream.write_all(b" ").is_err() {
                return;
            }
            thread::sleep(Duration::from_millis(100));
        }
    });
    let started = Instant::now();
    let verdict = client(&server.url)
        .with_timeout(Duration::from_millis(500))
        .check(&sample());
    assert!(
        started.elapsed() < Duration::from_secs(3),
        "{:?}",
        started.elapsed()
    );
    client_error(&verdict, true, "no answer in 500 ms");
}

/// Runs `check` on its own thread and waits at most `bound` for it: a check that ignores its
/// deadline fails the test instead of hanging it.
#[track_caller]
fn check_within(client: Client, bound: Duration) -> (Verdict, Duration) {
    let (done, verdict) = std::sync::mpsc::channel();
    let started = Instant::now();
    thread::spawn(move || {
        let _ = done.send(client.check(&sample()));
    });
    let verdict = verdict
        .recv_timeout(bound)
        .unwrap_or_else(|_| panic!("the check ran past {bound:?}: its deadline did not hold"));
    (verdict, started.elapsed())
}

#[test]
fn a_name_lookup_is_held_to_the_deadline() {
    // On macOS a `.local` name goes to multicast DNS, which waits about five seconds before
    // it says no; elsewhere the lookup may fail at once. Either way the check must end at
    // its own deadline. The name is new on each run, so no cached answer is read.
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .subsec_nanos();
    let host = format!("airlock-{}-{nanos}.local", std::process::id());
    let client = client(&format!("http://{host}:8765")).with_timeout(Duration::from_millis(300));
    let (verdict, took) = check_within(client, Duration::from_secs(10));
    assert!(took < Duration::from_secs(2), "{took:?}");
    client_error(&verdict, true, "could not be asked");
}

#[test]
fn a_unix_connect_is_held_to_the_deadline() {
    use std::io::{BufRead, BufReader};
    use std::process::{Command, Stdio};
    // A listener with a backlog of 0 that never accepts, and one connection already
    // queued. Linux then blocks the next connect until a slot frees (af_unix waits on the
    // peer), so only the client's own deadline ends it. macOS queues up to 128 connections
    // whatever the backlog, so there the connect succeeds and the read deadline ends it.
    let dir = common::private_dir();
    let socket = dir.join("s.sock");
    let listen = "import socket, sys\n\
                  s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)\n\
                  s.bind(sys.argv[1])\n\
                  s.listen(0)\n\
                  print('ready', flush=True)\n\
                  sys.stdin.read()\n";
    let mut child = Command::new(common::python())
        .args(["-c", listen])
        .arg(&socket)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("python did not start; set AIRLOCK_PYTHON");
    let mut ready = String::new();
    BufReader::new(child.stdout.take().unwrap())
        .read_line(&mut ready)
        .unwrap();
    assert_eq!(ready.trim(), "ready");
    let _queued = std::os::unix::net::UnixStream::connect(&socket).unwrap();
    let client =
        client(&format!("unix:{}", socket.display())).with_timeout(Duration::from_millis(300));
    let (verdict, took) = check_within(client, Duration::from_secs(10));
    let _ = child.kill();
    let _ = child.wait();
    std::fs::remove_dir_all(&dir).unwrap();
    assert!(took < Duration::from_secs(2), "{took:?}");
    client_error(&verdict, true, "no answer in 300 ms");
}

#[test]
fn a_status_other_than_200_is_a_deny() {
    for (status, retryable) in [
        (400, false),
        (401, false),
        (403, false),
        (411, false),
        (413, false),
        (307, false),
        (429, true),
        (500, true),
        (503, true),
    ] {
        // A non-200 status is a deny even when its body looks like an allow.
        let verdict = client(&stub(status, ALLOW).url).check(&sample());
        client_error(&verdict, retryable, &format!("HTTP {status}"));
    }
    let busy = stub(503, r#"{"error":"too many decisions in flight"}"#);
    client_error(
        &client(&busy.url).check(&sample()),
        true,
        "HTTP 503: too many decisions in flight",
    );
}

#[test]
fn an_answer_that_is_not_a_verdict_is_a_deny() {
    let answers = [
        r#"{"request_id":"r","decision":"deny","decision":"allow","input_digest":""}"#,
        r#"{"request_id":"r","Decision":"allow","input_digest":""}"#,
        r#"{"request_id":"r","decision":"maybe","input_digest":""}"#,
        r#"{"request_id":"r","decision":"allow"}"#,
        r#"{"request_id":null,"decision":"allow","input_digest":""}"#,
        r#"{"request_id":7,"decision":"allow","input_digest":""}"#,
        r#"{"request_id":"r","decision":"allow","input_digest":"","updated_arguments":"x"}"#,
        r#"{"request_id":"r","decision":"allow","input_digest":"","updated_arguments":[1]}"#,
        r#"{"request_id":"r","decision":"allow","input_digest":"","updated_arguments":{"a":1,"a":2}}"#,
        r#"{"request_id":"r","decision":"allow","input_digest":"","fix_hints":[1]}"#,
        r#"{"schema":"airlock.verdict/v2","request_id":"r","decision":"allow","input_digest":""}"#,
        r#"["airlock.verdict/v1","r","allow"]"#,
        "allow",
        "null",
        "",
    ];
    for answer in answers {
        let verdict = client(&stub(200, answer).url).check(&sample());
        assert_eq!(verdict.decision, Decision::Deny, "{answer}: {verdict:?}");
        client_error(&verdict, false, "not a verdict");
    }
    let two = format!("{ALLOW}{ALLOW}");
    client_error(
        &client(&stub(200, &two).url).check(&sample()),
        false,
        "not a verdict",
    );
}

#[test]
fn an_answer_it_does_not_read_is_a_deny() {
    let chunked =
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n".to_vec();
    client_error(
        &client(&stub_raw(chunked).url).check(&sample()),
        false,
        "chunked",
    );
    let garbage = b"SSH-2.0-OpenSSH\r\n\r\n".to_vec();
    client_error(
        &client(&stub_raw(garbage).url).check(&sample()),
        false,
        "not HTTP/1.1",
    );
    let short = format!("HTTP/1.1 200 OK\r\nContent-Length: 500\r\n\r\n{ALLOW}").into_bytes();
    client_error(
        &client(&stub_raw(short).url).check(&sample()),
        true,
        "ended early",
    );
    client_error(
        &client(&stub_raw(Vec::new()).url).check(&sample()),
        true,
        "without an answer",
    );
    let big = "a".repeat(MAX_ANSWER_BYTES + 10);
    client_error(
        &client(&stub(200, &big).url).check(&sample()),
        false,
        "too large",
    );
    // No Content-Length: the body runs to the close, and still has a limit.
    let unbounded = stub_with(|stream| {
        let _ = stream.write_all(b"HTTP/1.1 200 OK\r\n\r\n");
        let chunk = vec![b' '; 64 * 1024];
        for _ in 0..40 {
            if stream.write_all(&chunk).is_err() {
                return;
            }
        }
    });
    client_error(&client(&unbounded.url).check(&sample()), false, "too large");
    let mut long_head = b"HTTP/1.1 200 OK\r\n".to_vec();
    for _ in 0..2000 {
        long_head.extend_from_slice(format!("X-Padding: {}\r\n", "p".repeat(40)).as_bytes());
    }
    client_error(
        &client(&stub_raw(long_head).url).check(&sample()),
        false,
        "header is too large",
    );
    let close_delimited = format!("HTTP/1.1 200 OK\r\n\r\n{ALLOW}").into_bytes();
    let read = client(&stub_raw(close_delimited).url).check(&sample());
    assert_eq!(read.decision, Decision::Allow, "{read:?}");
}

#[test]
fn a_verdict_reads_as_sent() {
    let answer = r#"{"schema":"airlock.verdict/v1","request_id":"r","decision":"deny",
        "reason":"AIRLOCK_BLOCK: no","fix_hints":["ask for less"],"block_reason":"policy_violation",
        "rule_id":"tool_not_allowed","policy_layer":"policy","retryable":false,
        "updated_arguments":{"n":12345678901234567890},"shadow_refusals":[{"layer":"2.5"}],
        "policy_digest":"p","input_digest":"i","added_in_a_later_minor":1}"#;
    let verdict = client(&stub(200, answer).url).check(&sample());
    assert_eq!(verdict.decision, Decision::Deny);
    assert_eq!(verdict.reason.as_deref(), Some("AIRLOCK_BLOCK: no"));
    assert_eq!(verdict.rule_id.as_deref(), Some("tool_not_allowed"));
    assert_eq!(verdict.policy_layer.as_deref(), Some("policy"));
    assert_eq!(verdict.policy_digest.as_deref(), Some("p"));
    assert_eq!(verdict.input_digest, "i");
    assert_eq!(verdict.retryable, Some(false));
    assert_eq!(verdict.fix_hints, ["ask for less"]);
    assert_eq!(verdict.shadow_refusals.len(), 1);
    // An integer keeps its digits.
    assert_eq!(
        verdict.updated_arguments.as_ref().unwrap()["n"].as_u64(),
        Some(12345678901234567890)
    );
}

#[test]
fn updated_arguments_null_and_empty_differ() {
    let original: Map<String, Value> =
        serde_json::from_value(json!({"city": "Pune", "force": true})).unwrap();
    for (answer, want) in [
        (
            r#"{"request_id":"r","decision":"allow","input_digest":"","updated_arguments":null}"#,
            2,
        ),
        (
            r#"{"request_id":"r","decision":"allow","input_digest":"","updated_arguments":{}}"#,
            0,
        ),
        (
            r#"{"request_id":"r","decision":"allow","input_digest":""}"#,
            2,
        ),
    ] {
        let verdict = client(&stub(200, answer).url).check(&sample());
        assert_eq!(verdict.arguments_to_run(&original).len(), want, "{answer}");
    }
}

#[test]
fn a_verdict_for_another_request_is_a_deny() {
    let verdict = client(&stub(200, ALLOW).url).check(&sample().request_id("mine"));
    client_error(&verdict, false, "another request");
    assert_eq!(verdict.request_id, "mine");
}

#[test]
fn a_request_the_server_would_refuse_is_not_sent() {
    let server = stub(200, ALLOW);
    let large = sample().argument("blob", "x".repeat(MAX_REQUEST_BYTES));
    client_error(
        &client(&server.url).check(&large),
        false,
        "over 1048576 bytes",
    );
    let not_an_object = CheckRequest::new(CheckTool::new("lookup").input_schema(json!([1])));
    client_error(
        &client(&server.url).check(&not_an_object),
        false,
        "not a JSON object",
    );
    let bad_token = Client::new()
        .with_url(&server.url)
        .with_token("a\r\nX-Evil: 1");
    client_error(&bad_token.check(&sample()), false, "header");
    assert_eq!(server.hits.load(Ordering::SeqCst), 0);
}

#[test]
fn the_token_is_not_printed() {
    let token = "s".repeat(40);
    let printed = format!("{:?}", Client::new().with_token(token.clone()));
    assert!(!printed.contains(&token), "{printed}");
}

#[test]
fn refusal_is_a_client_deny() {
    let verdict = refusal("no", None, true);
    assert_eq!(verdict.request_id, "client");
    assert_eq!(verdict.schema, VERDICT_SCHEMA);
    assert_eq!(
        verdict.reason.as_deref(),
        Some("AIRLOCK_BLOCK: no, so the call is refused")
    );
    client_error(&verdict, true, "");
    client_error(&refusal("no", Some("id"), false), false, "");
}

#[test]
fn a_token_file_is_read_as_the_server_reads_it() {
    let server = stub(200, ALLOW);
    let dir = common::private_dir();
    let path = dir.join("token");
    let token = "a".repeat(40);
    write_private(
        &path,
        &format!("# airlock serve token\n\n  {token} agent-7 # ops\n"),
    );
    let verdict = Client::new()
        .with_url(&server.url)
        .with_token_file(&path)
        .check(&sample());
    assert_eq!(verdict.decision, Decision::Allow, "{verdict:?}");
    let raw = String::from_utf8_lossy(&server.last.lock().unwrap()).into_owned();
    assert!(
        raw.contains(&format!("Authorization: Bearer {token}\r\n")),
        "{raw}"
    );
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn a_token_file_it_would_not_trust_is_refused() {
    use std::os::unix::fs::PermissionsExt;
    let server = stub(200, ALLOW);
    let dir = common::private_dir();
    let path = dir.join("token");
    write_private(&path, &format!("{}\n", "a".repeat(40)));
    for mode in [0o644, 0o640, 0o604, 0o660] {
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
        let verdict = Client::new()
            .with_url(&server.url)
            .with_token_file(&path)
            .check(&sample());
        client_error(&verdict, false, "mode 0600");
    }
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    let link = dir.join("link");
    std::os::unix::fs::symlink(&path, &link).unwrap();
    let linked = Client::new()
        .with_url(&server.url)
        .with_token_file(&link)
        .check(&sample());
    client_error(&linked, false, "not a regular file");
    let missing = Client::new()
        .with_url(&server.url)
        .with_token_file("/nonexistent/token")
        .check(&sample());
    client_error(&missing, false, "token file");
    let empty = dir.join("empty");
    write_private(&empty, "# no token yet\n");
    let none = Client::new()
        .with_url(&server.url)
        .with_token_file(&empty)
        .check(&sample());
    client_error(&none, false, "holds no token");
    assert_eq!(server.hits.load(Ordering::SeqCst), 0);
    std::fs::remove_dir_all(dir).unwrap();
}

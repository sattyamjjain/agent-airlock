//! Shared test helpers: a real `airlock serve` started from this checkout, and stub HTTP
//! servers for the failure paths.
//!
//! `$AIRLOCK_PYTHON` names the interpreter with agent-airlock installed (default: the
//! repository's `.venv`, else `python3`). A server that does not start fails the test; it
//! is never skipped.

#![allow(dead_code)]

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use serde_json::Value;

pub const TOKEN: &str = "tttttttttttttttttttttttttttttttttttttttt"; // 40 characters

pub fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .canonicalize()
        .unwrap()
}

pub fn python() -> PathBuf {
    if let Some(configured) = std::env::var_os("AIRLOCK_PYTHON").filter(|v| !v.is_empty()) {
        let configured = PathBuf::from(configured);
        // A relative path would be read from the server's own directory (current_dir).
        if configured.components().count() > 1 && configured.is_relative() {
            return std::env::current_dir().unwrap().join(configured);
        }
        return configured;
    }
    let venv = repo_root().join(".venv").join("bin").join("python");
    if venv.exists() {
        venv
    } else {
        PathBuf::from("python3")
    }
}

/// A directory of the test's own, mode 0700 (airlock serve refuses a socket directory
/// open to others), short enough for a socket path on macOS (104 bytes).
pub fn private_dir() -> PathBuf {
    use std::os::unix::fs::DirBuilderExt;
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let name = format!(
        "alkrs-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::SeqCst)
    );
    let dir = std::env::temp_dir().join(name);
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
    dir
}

pub fn write_private(path: &Path, text: &str) {
    use std::os::unix::fs::OpenOptionsExt;
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .unwrap();
    file.write_all(text.as_bytes()).unwrap();
}

/// A running `airlock serve`; dropping it stops the server and removes its directory.
pub struct Served {
    pub url: String,
    pub token_file: Option<PathBuf>,
    pub dir: PathBuf,
    child: Child,
    reader: Option<thread::JoinHandle<()>>,
}

impl Drop for Served {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        if let Some(reader) = self.reader.take() {
            let _ = reader.join();
        }
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// Starts `airlock serve` under `policy`: on loopback TCP with a token file (`tcp`), or on
/// a Unix socket with no token.
pub fn serve(policy: &Value, tcp: bool) -> Served {
    let dir = private_dir();
    let policy_path = dir.join("policy.json");
    write_private(&policy_path, &policy.to_string());
    let mut command = Command::new(python());
    command
        .args(["-m", "agent_airlock.cli", "serve", "--policy"])
        .arg(&policy_path)
        .current_dir(&dir) // anything the server writes stays in dir
        .env("AIRLOCK_STATE_DIR", dir.join("state"))
        .env("AIRLOCK_AUDIT_LOG_PATH", dir.join("audit.json"))
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    let mut token_file = None;
    let mut url = String::new();
    if tcp {
        let path = dir.join("token");
        write_private(&path, &format!("{TOKEN}\n"));
        command.args(["--port", "0", "--token-file"]).arg(&path);
        token_file = Some(path);
    } else {
        let socket = dir.join("s.sock");
        command.arg("--socket").arg(&socket);
        url = format!("unix:{}", socket.display());
    }
    let mut child = command.spawn().unwrap_or_else(|error| {
        panic!("airlock serve did not start ({error}); set AIRLOCK_PYTHON")
    });
    let stderr = child.stderr.take().unwrap();
    let logged = Arc::new(Mutex::new(String::new()));
    let (found, address) = mpsc::channel::<String>();
    let log = Arc::clone(&logged);
    // Read stderr to the end: a server whose log pipe fills would stop answering.
    let reader = thread::spawn(move || {
        let mut sent = false;
        for line in BufReader::new(stderr).lines() {
            let Ok(line) = line else { break };
            {
                let mut log = log.lock().unwrap();
                if log.len() < 64 * 1024 {
                    log.push_str(&line);
                    log.push('\n');
                }
            }
            if !sent {
                if let Some(at) = line.find("listening on ") {
                    let rest = &line[at + "listening on ".len()..];
                    let _ = found.send(rest.split_whitespace().next().unwrap_or("").to_owned());
                    sent = true;
                }
            }
        }
    });
    let served_url = match address.recv_timeout(Duration::from_secs(60)) {
        Ok(where_) if tcp => format!("http://{where_}"),
        Ok(_) => url,
        Err(_) => {
            let _ = child.kill();
            let _ = child.wait();
            let _ = reader.join();
            let _ = std::fs::remove_dir_all(&dir);
            panic!("airlock serve did not start:\n{}", logged.lock().unwrap());
        }
    };
    Served {
        url: served_url,
        token_file,
        dir,
        child,
        reader: Some(reader),
    }
}

/// A stub server that answers every request with `response` (raw bytes, head included),
/// after reading the request. It counts the requests and keeps the last one.
pub struct Stub {
    pub url: String,
    pub hits: Arc<AtomicUsize>,
    pub last: Arc<Mutex<Vec<u8>>>,
}

pub fn stub_raw(response: Vec<u8>) -> Stub {
    stub_with(move |stream| {
        let _ = stream.write_all(&response);
    })
}

pub fn stub(status: u16, body: &str) -> Stub {
    stub_raw(
        format!(
            "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\
             Connection: close\r\n\r\n{body}",
            body.len()
        )
        .into_bytes(),
    )
}

/// A stub whose answer `respond` writes, after the request has been read.
pub fn stub_with(respond: impl Fn(&mut std::net::TcpStream) + Send + Sync + 'static) -> Stub {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let hits = Arc::new(AtomicUsize::new(0));
    let last = Arc::new(Mutex::new(Vec::new()));
    let (count, keep) = (Arc::clone(&hits), Arc::clone(&last));
    let respond = Arc::new(respond);
    thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            count.fetch_add(1, Ordering::SeqCst);
            let request = read_request(&mut stream);
            *keep.lock().unwrap() = request;
            let respond = Arc::clone(&respond);
            thread::spawn(move || respond(&mut stream));
        }
    });
    Stub { url, hits, last }
}

fn read_request(stream: &mut std::net::TcpStream) -> Vec<u8> {
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let mut request = Vec::new();
    let mut buffer = [0u8; 8192];
    loop {
        if let Some(at) = request.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&request[..at]).to_ascii_lowercase();
            let length = head
                .lines()
                .find_map(|line| line.strip_prefix("content-length:"))
                .and_then(|value| value.trim().parse::<usize>().ok())
                .unwrap_or(0);
            if request.len() >= at + 4 + length {
                return request;
            }
        }
        match stream.read(&mut buffer) {
            Ok(0) | Err(_) => return request,
            Ok(read) => request.extend_from_slice(&buffer[..read]),
        }
    }
}

//! A minimal HTTP/1.1 exchange: one POST, one answer, the connection closed. Enough for
//! `airlock serve` (`doors/server.py`), which answers every request with a
//! `Content-Length` body and `Connection: close`, and no more: an answer it would not
//! send (chunked, a header block over 64 KiB, a body over 1 MiB) is refused.

use std::io::{self, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
use std::path::PathBuf;
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

/// The longest answer body the client reads: a verdict is small.
pub const MAX_ANSWER_BYTES: usize = 1_048_576;
const MAX_HEAD_BYTES: usize = 64 * 1024;
const WRITE_CHUNK: usize = 64 * 1024;

/// Why a check could not be made, and whether trying again may help.
#[derive(Debug)]
pub(crate) struct Failure {
    pub(crate) message: String,
    pub(crate) retryable: bool,
}

impl Failure {
    pub(crate) fn new(message: impl Into<String>, retryable: bool) -> Self {
        Failure {
            message: message.into(),
            retryable,
        }
    }
}

/// Where `airlock serve` listens.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Target {
    Tcp { host: String, port: u16 },
    Unix(PathBuf),
}

impl Target {
    pub(crate) fn is_unix(&self) -> bool {
        matches!(self, Target::Unix(_))
    }

    fn host_header(&self) -> String {
        match self {
            Target::Tcp { host, port } if host.contains(':') => format!("[{host}]:{port}"),
            Target::Tcp { host, port } => format!("{host}:{port}"),
            Target::Unix(_) => "localhost".to_owned(),
        }
    }
}

fn strip_prefix_ci<'a>(text: &'a str, prefix: &str) -> Option<&'a str> {
    let head = text.get(..prefix.len())?;
    head.eq_ignore_ascii_case(prefix)
        .then(|| &text[prefix.len()..])
}

/// Reads `http://host[:port][/...]` or `unix:/path`. A path, query or fragment after the
/// authority is ignored: every check goes to `/v1/check`.
pub(crate) fn parse_target(url: &str) -> Result<Target, Failure> {
    let config = |message: &str| Failure::new(message, false);
    if let Some(path) = strip_prefix_ci(url, "unix:") {
        if path.is_empty() {
            return Err(config("the serve URL unix: names no socket"));
        }
        return Ok(Target::Unix(PathBuf::from(path)));
    }
    if strip_prefix_ci(url, "https://").is_some() {
        return Err(config(
            "this client does not speak https: use http on loopback or a unix: socket",
        ));
    }
    let rest = strip_prefix_ci(url, "http://")
        .ok_or_else(|| config("the serve URL is not http or unix:"))?;
    let authority = &rest[..rest.find(['/', '?', '#']).unwrap_or(rest.len())];
    if authority.contains('@') {
        return Err(config("the serve URL carries user information"));
    }
    if authority.bytes().any(|b| !(0x21..=0x7e).contains(&b)) {
        return Err(config(
            "the serve URL's host holds a character a header cannot carry",
        ));
    }
    let (host, port) = if let Some(bracketed) = authority.strip_prefix('[') {
        let close = bracketed
            .find(']')
            .ok_or_else(|| config("the serve URL's IPv6 host is not closed"))?;
        (&bracketed[..close], &bracketed[close + 1..])
    } else {
        match authority.rfind(':') {
            Some(colon) => (&authority[..colon], &authority[colon..]),
            None => (authority, ""),
        }
    };
    if host.is_empty() || (host.contains(':') && !authority.starts_with('[')) {
        return Err(config("the serve URL names no host it can read"));
    }
    let port = match port {
        "" => 80,
        text => text
            .strip_prefix(':')
            .filter(|digits| !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()))
            .and_then(|digits| digits.parse::<u16>().ok())
            .filter(|port| *port != 0)
            .ok_or_else(|| config("the serve URL's port is not a port"))?,
    };
    Ok(Target::Tcp {
        host: host.to_owned(),
        port,
    })
}

/// The socket types an exchange runs over.
trait Conn: Read + Write {
    fn set_read_deadline(&self, timeout: Duration) -> io::Result<()>;
    fn set_write_deadline(&self, timeout: Duration) -> io::Result<()>;
}

impl Conn for TcpStream {
    fn set_read_deadline(&self, timeout: Duration) -> io::Result<()> {
        self.set_read_timeout(Some(timeout))
    }
    fn set_write_deadline(&self, timeout: Duration) -> io::Result<()> {
        self.set_write_timeout(Some(timeout))
    }
}

#[cfg(unix)]
impl Conn for std::os::unix::net::UnixStream {
    fn set_read_deadline(&self, timeout: Duration) -> io::Result<()> {
        self.set_read_timeout(Some(timeout))
    }
    fn set_write_deadline(&self, timeout: Duration) -> io::Result<()> {
        self.set_write_timeout(Some(timeout))
    }
}

/// A deadline for the whole exchange: a server that trickles bytes cannot hold it open.
struct Deadline {
    at: Instant,
    timeout: Duration,
}

impl Deadline {
    fn remaining(&self) -> Result<Duration, Failure> {
        self.at
            .checked_duration_since(Instant::now())
            .filter(|left| !left.is_zero())
            .ok_or_else(|| self.passed())
    }

    fn passed(&self) -> Failure {
        Failure::new(
            format!("no answer in {} ms", self.timeout.as_millis()),
            true,
        )
    }

    fn io(&self, error: io::Error, what: &str) -> Failure {
        match error.kind() {
            io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut => self.passed(),
            _ => Failure::new(format!("{what} ({error})"), true),
        }
    }
}

/// Posts `body` to `path` and returns the status and the answer body.
pub(crate) fn post(
    target: &Target,
    path: &str,
    body: &[u8],
    token: Option<&str>,
    timeout: Duration,
) -> Result<(u16, Vec<u8>), Failure> {
    let deadline = Deadline {
        at: Instant::now() + timeout,
        timeout,
    };
    let mut head = format!(
        "POST {path} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\n\
         Accept: application/json\r\nUser-Agent: agent-airlock-rust\r\n\
         Content-Length: {}\r\nConnection: close\r\n",
        target.host_header(),
        body.len()
    );
    if let Some(token) = token {
        head.push_str("Authorization: Bearer ");
        head.push_str(token);
        head.push_str("\r\n");
    }
    head.push_str("\r\n");
    match target {
        Target::Tcp { host, port } => {
            let conn = connect_tcp(host, *port, &deadline, system_lookup)?;
            exchange(conn, head.as_bytes(), body, &deadline)
        }
        #[cfg(unix)]
        Target::Unix(socket) => {
            let conn = connect_unix(socket, &deadline, unix_connect)?;
            exchange(conn, head.as_bytes(), body, &deadline)
        }
        #[cfg(not(unix))]
        Target::Unix(_) => Err(Failure::new("unix: sockets are read only on Unix", false)),
    }
}

/// Runs `work` on a helper thread and waits for it no longer than the deadline allows. The
/// standard library gives a name lookup and a Unix-socket connect no timeout, and either can
/// block: `getaddrinfo` while a resolver does not answer (on macOS a missing `.local` name
/// takes about five seconds), and on Linux a connect to a socket whose backlog is full
/// until the server accepts. Past the deadline the check is refused; the helper thread
/// finishes on its own and whatever it produced (a connected socket included) is dropped.
fn within<T: Send + 'static>(
    deadline: &Deadline,
    what: &str,
    work: impl FnOnce() -> T + Send + 'static,
) -> Result<T, Failure> {
    let left = deadline.remaining()?;
    // Room for the one answer, so the helper never blocks on a receiver that has gone.
    let (sender, receiver) = mpsc::sync_channel(1);
    thread::Builder::new()
        .name("airlock-connect".to_owned())
        .spawn(move || {
            let _ = sender.send(work());
        })
        .map_err(|error| Failure::new(format!("{what} could not start ({error})"), true))?;
    match receiver.recv_timeout(left) {
        Ok(value) => Ok(value),
        Err(mpsc::RecvTimeoutError::Timeout) => Err(deadline.passed()),
        Err(mpsc::RecvTimeoutError::Disconnected) => {
            Err(Failure::new(format!("{what} stopped with no result"), true))
        }
    }
}

/// How a host name becomes addresses; `system_lookup` outside the tests.
type Lookup = fn(&str, u16) -> io::Result<Vec<SocketAddr>>;

fn system_lookup(host: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
    Ok((host, port).to_socket_addrs()?.collect())
}

/// The addresses `host` names: an IP literal as it is, any other name looked up within the
/// deadline.
fn resolve(
    host: &str,
    port: u16,
    deadline: &Deadline,
    lookup: Lookup,
) -> Result<Vec<SocketAddr>, Failure> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(vec![SocketAddr::new(ip, port)]);
    }
    let name = host.to_owned();
    within(deadline, "the name lookup", move || lookup(&name, port))?
        .map_err(|error| Failure::new(format!("{host} cannot be resolved ({error})"), true))
}

fn connect_tcp(
    host: &str,
    port: u16,
    deadline: &Deadline,
    lookup: Lookup,
) -> Result<TcpStream, Failure> {
    let addresses = resolve(host, port, deadline, lookup)?;
    let mut last = None;
    for address in addresses {
        match TcpStream::connect_timeout(&address, deadline.remaining()?) {
            Ok(stream) => return Ok(stream),
            Err(error) => last = Some(error),
        }
    }
    Err(match last {
        Some(error) => deadline.io(error, "cannot connect"),
        None => Failure::new(format!("{host} resolves to no address"), true),
    })
}

/// How a Unix socket is connected; `unix_connect` outside the tests.
#[cfg(unix)]
type UnixConnect = fn(&std::path::Path) -> io::Result<std::os::unix::net::UnixStream>;

#[cfg(unix)]
fn unix_connect(socket: &std::path::Path) -> io::Result<std::os::unix::net::UnixStream> {
    std::os::unix::net::UnixStream::connect(socket)
}

#[cfg(unix)]
fn connect_unix(
    socket: &std::path::Path,
    deadline: &Deadline,
    connect: UnixConnect,
) -> Result<std::os::unix::net::UnixStream, Failure> {
    let path = socket.to_path_buf();
    within(deadline, "the connect", move || connect(&path))?
        .map_err(|error| Failure::new(format!("cannot connect ({error})"), true))
}

fn exchange<C: Conn>(
    mut conn: C,
    head: &[u8],
    body: &[u8],
    deadline: &Deadline,
) -> Result<(u16, Vec<u8>), Failure> {
    // Both timeouts are set once on the fresh connection, and must take. Later updates
    // only shorten them to what is left of the deadline; one that fails (macOS answers
    // EINVAL once the peer has closed its end) leaves the last, longer value, which still
    // bounds the next read or write.
    let first = deadline.remaining()?;
    conn.set_read_deadline(first)
        .and_then(|()| conn.set_write_deadline(first))
        .map_err(|error| Failure::new(format!("cannot set a timeout ({error})"), true))?;
    for chunk in head.chunks(WRITE_CHUNK).chain(body.chunks(WRITE_CHUNK)) {
        let _ = conn.set_write_deadline(deadline.remaining()?);
        conn.write_all(chunk)
            .map_err(|error| deadline.io(error, "the request could not be sent"))?;
    }
    conn.flush()
        .map_err(|error| deadline.io(error, "the request could not be sent"))?;
    read_answer(&mut conn, deadline)
}

struct Head {
    status: u16,
    length: Option<usize>,
    end: usize,
}

fn read_answer<C: Conn>(conn: &mut C, deadline: &Deadline) -> Result<(u16, Vec<u8>), Failure> {
    let mut answer: Vec<u8> = Vec::new();
    let mut buffer = [0u8; 16 * 1024];
    let mut head: Option<Head> = None;
    loop {
        if let Some(Head {
            length: Some(length),
            end,
            ..
        }) = head
        {
            if answer.len() >= end + length {
                break;
            }
        }
        let _ = conn.set_read_deadline(deadline.remaining()?);
        let read = match conn.read(&mut buffer) {
            Ok(read) => read,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(deadline.io(error, "the answer ended early")),
        };
        if read == 0 {
            break;
        }
        answer.extend_from_slice(&buffer[..read]);
        if head.is_none() {
            if let Some(at) = answer.windows(4).position(|window| window == b"\r\n\r\n") {
                head = Some(parse_head(&answer[..at], at + 4)?);
            } else if answer.len() > MAX_HEAD_BYTES {
                return Err(Failure::new("the answer's header is too large", false));
            }
        }
        let body_so_far = head
            .as_ref()
            .map_or(0, |h| answer.len().saturating_sub(h.end));
        if body_so_far > MAX_ANSWER_BYTES {
            return Err(Failure::new("the answer is too large", false));
        }
    }
    let Some(head) = head else {
        return Err(Failure::new(
            "the connection closed without an answer",
            true,
        ));
    };
    let mut body = answer.split_off(head.end);
    if let Some(length) = head.length {
        if body.len() < length {
            return Err(Failure::new("the answer ended early", true));
        }
        body.truncate(length);
    }
    Ok((head.status, body))
}

fn parse_head(raw: &[u8], end: usize) -> Result<Head, Failure> {
    let malformed = || Failure::new("the answer is not HTTP/1.1", false);
    let text = std::str::from_utf8(raw).map_err(|_| malformed())?;
    let mut lines = text.split("\r\n");
    let status_line = lines.next().ok_or_else(malformed)?;
    let mut words = status_line.splitn(3, ' ');
    let version = words.next().ok_or_else(malformed)?;
    let code = words.next().ok_or_else(malformed)?;
    if !(version == "HTTP/1.1" || version == "HTTP/1.0")
        || code.len() != 3
        || !code.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(malformed());
    }
    let status: u16 = code.parse().map_err(|_| malformed())?;
    let mut length: Option<usize> = None;
    for line in lines {
        let (name, value) = line.split_once(':').ok_or_else(malformed)?;
        let value = value.trim();
        if name.eq_ignore_ascii_case("transfer-encoding") {
            return Err(Failure::new(
                "the answer is chunked, which airlock serve never sends",
                false,
            ));
        }
        if name.eq_ignore_ascii_case("content-length") {
            if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
                return Err(malformed());
            }
            let parsed: usize = value.parse().map_err(|_| malformed())?;
            if length.is_some_and(|seen| seen != parsed) {
                return Err(malformed());
            }
            if parsed > MAX_ANSWER_BYTES {
                return Err(Failure::new("the answer is too large", false));
            }
            length = Some(parsed);
        }
    }
    Ok(Head {
        status,
        length,
        end,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tcp(host: &str, port: u16) -> Target {
        Target::Tcp {
            host: host.to_owned(),
            port,
        }
    }

    #[test]
    fn urls_are_read() {
        assert_eq!(
            parse_target("http://127.0.0.1:8765").unwrap(),
            tcp("127.0.0.1", 8765)
        );
        assert_eq!(
            parse_target("HTTP://localhost:9/x?y#z").unwrap(),
            tcp("localhost", 9)
        );
        assert_eq!(
            parse_target("http://[::1]:8765/").unwrap(),
            tcp("::1", 8765)
        );
        assert_eq!(
            parse_target("http://example.test").unwrap(),
            tcp("example.test", 80)
        );
        assert_eq!(
            parse_target("unix:/run/airlock/serve.sock").unwrap(),
            Target::Unix(PathBuf::from("/run/airlock/serve.sock"))
        );
        assert_eq!(tcp("::1", 8765).host_header(), "[::1]:8765");
    }

    #[test]
    fn urls_it_cannot_use_are_refused() {
        for url in [
            "",
            "ftp://example.com",
            "https://127.0.0.1:8765",
            "unix:",
            "http://",
            "http://:8765",
            "http://user:pass@127.0.0.1:8765",
            "http://127.0.0.1:0",
            "http://127.0.0.1:99999",
            "http://127.0.0.1:x",
            "http://::1:8765",
            "http://[::1:8765",
            "http://127.0.0.1 :8765",
            "http://127.0.0.1\r\nX: 1",
        ] {
            let failure = parse_target(url).expect_err(url);
            assert!(!failure.retryable, "{url}");
        }
    }

    fn deadline(millis: u64) -> Deadline {
        let timeout = Duration::from_millis(millis);
        Deadline {
            at: Instant::now() + timeout,
            timeout,
        }
    }

    fn silent_lookup(_: &str, _: u16) -> io::Result<Vec<SocketAddr>> {
        thread::sleep(Duration::from_secs(5));
        Ok(Vec::new())
    }

    fn failed_lookup(_: &str, _: u16) -> io::Result<Vec<SocketAddr>> {
        Err(io::Error::other("no such host"))
    }

    fn panicking_lookup(_: &str, _: u16) -> io::Result<Vec<SocketAddr>> {
        panic!("the lookup was asked")
    }

    #[test]
    fn a_lookup_that_does_not_answer_is_cut_off_at_the_deadline() {
        let started = Instant::now();
        let failure =
            connect_tcp("airlock.example", 8765, &deadline(200), silent_lookup).unwrap_err();
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "{:?}",
            started.elapsed()
        );
        assert_eq!(failure.message, "no answer in 200 ms");
        assert!(failure.retryable);
    }

    #[test]
    fn a_lookup_that_fails_or_stops_is_a_retryable_failure() {
        let failed = resolve("airlock.example", 1, &deadline(1000), failed_lookup).unwrap_err();
        assert_eq!(
            failed.message,
            "airlock.example cannot be resolved (no such host)"
        );
        assert!(failed.retryable);
        let stopped = resolve("airlock.example", 1, &deadline(1000), panicking_lookup).unwrap_err();
        assert_eq!(stopped.message, "the name lookup stopped with no result");
        assert!(stopped.retryable);
    }

    #[test]
    fn an_ip_literal_is_not_looked_up() {
        for (host, address) in [("127.0.0.1", "127.0.0.1:9"), ("::1", "[::1]:9")] {
            let found = resolve(host, 9, &deadline(1000), panicking_lookup).unwrap();
            assert_eq!(found, [address.parse::<SocketAddr>().unwrap()]);
        }
    }

    #[test]
    fn a_passed_deadline_starts_no_lookup() {
        let gone = Deadline {
            at: Instant::now(),
            timeout: Duration::from_millis(1),
        };
        let failure = resolve("airlock.example", 1, &gone, panicking_lookup).unwrap_err();
        assert_eq!(failure.message, "no answer in 1 ms");
    }

    #[cfg(unix)]
    #[test]
    fn a_unix_connect_that_does_not_finish_is_cut_off_at_the_deadline() {
        fn silent_connect(_: &std::path::Path) -> io::Result<std::os::unix::net::UnixStream> {
            thread::sleep(Duration::from_secs(5));
            Err(io::Error::other("never reached in time"))
        }
        let started = Instant::now();
        let failure = connect_unix(
            std::path::Path::new("/nonexistent/s.sock"),
            &deadline(200),
            silent_connect,
        )
        .unwrap_err();
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "{:?}",
            started.elapsed()
        );
        assert_eq!(failure.message, "no answer in 200 ms");
        assert!(failure.retryable);
        let refused = connect_unix(
            std::path::Path::new("/nonexistent/s.sock"),
            &deadline(1000),
            unix_connect,
        )
        .unwrap_err();
        assert!(
            refused.message.starts_with("cannot connect ("),
            "{}",
            refused.message
        );
        assert!(refused.retryable);
    }

    #[test]
    fn a_head_is_read_strictly() {
        let head = parse_head(
            b"HTTP/1.1 200 OK\r\nContent-Length: 12\r\ncontent-type: x",
            9,
        )
        .unwrap();
        assert_eq!((head.status, head.length), (200, Some(12)));
        for bad in [
            &b"HTTP/2 200 OK"[..],
            b"HTTP/1.1 20 OK",
            b"HTTP/1.1 200 OK\r\nno colon",
            b"HTTP/1.1 200 OK\r\nContent-Length: -1",
            b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nContent-Length: 2",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked",
            b"HTTP/1.1 200 OK\r\nContent-Length: 99999999",
        ] {
            assert!(
                parse_head(bad, 0).is_err(),
                "{}",
                String::from_utf8_lossy(bad)
            );
        }
    }
}

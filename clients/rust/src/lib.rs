//! A client for `airlock serve`: ask [agent-airlock](https://github.com/sattyamjjain/agent-airlock)
//! whether an AI agent's tool call may run, and read back its verdict (allow, deny or ask,
//! the reason and fix hints a model can read, and the arguments the checks passed on).
//!
//! It fails closed. No server, a refused token, a timeout, a status other than 200, an
//! answer that is not an `airlock.verdict/v1` verdict and a token file that cannot be read
//! all come back from [`Client::check`] as a [`Decision::Deny`] verdict, never as an error
//! and never as an allow.
//!
//! The client is blocking and speaks plain HTTP/1.1 over loopback TCP or a Unix socket,
//! with the standard library only (serde and serde_json read and write the JSON). An
//! async caller runs [`Client::check`] on a blocking thread.
//!
//! ```no_run
//! use agent_airlock_client::{CheckRequest, CheckTool, Client};
//! use serde_json::json;
//!
//! let airlock = Client::new().with_url("unix:/run/airlock/serve.sock");
//! let request = CheckRequest::new(CheckTool::new("read_file").input_schema(json!({
//!     "type": "object",
//!     "properties": {"path": {"type": "string"}},
//! })))
//! .argument("path", "./notes.md");
//! let verdict = airlock.check(&request);
//! if !verdict.is_allowed() {
//!     // Give the model verdict.reason and verdict.fix_hints; do not run the tool.
//! }
//! ```
//!
//! The wire contract is `docs/doors/decision-api.md` and
//! `src/agent_airlock/doors/server.py` in the agent-airlock repository.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod http;
mod strict;
mod token;
mod types;

use std::fmt;
use std::path::PathBuf;
use std::time::Duration;

pub use http::MAX_ANSWER_BYTES;
pub use types::{
    refusal, CheckContext, CheckRequest, CheckTool, Decision, Verdict, CHECK_SCHEMA, VERDICT_SCHEMA,
};

use http::{Failure, Target};

/// Where `airlock serve` listens unless told otherwise.
pub const DEFAULT_URL: &str = "http://127.0.0.1:8765";

/// The deadline for one whole check.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(5);

/// The largest body `airlock serve` reads (`doors/wire.py`, `MAX_INPUT_BYTES`); a larger
/// request is refused before it is sent.
pub const MAX_REQUEST_BYTES: usize = 1_048_576;

/// Asks `airlock serve` about tool calls. Cheap to clone and safe to share between
/// threads; each check opens its own connection.
#[derive(Clone)]
pub struct Client {
    url: String,
    token: Option<String>,
    token_file: Option<PathBuf>,
    timeout: Duration,
}

fn env(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|value| !value.is_empty())
}

impl Client {
    /// A client configured from the environment: the URL from `$AIRLOCK_SERVE_URL`, else
    /// [`DEFAULT_URL`]; the token file from `$AIRLOCK_SERVE_TOKEN_FILE`, else the
    /// `serve.token` `airlock serve` creates in its state directory (on a Unix socket, only
    /// when that file exists); a [`DEFAULT_TIMEOUT`] deadline.
    pub fn new() -> Self {
        Client {
            url: env("AIRLOCK_SERVE_URL").unwrap_or_else(|| DEFAULT_URL.to_owned()),
            token: None,
            token_file: env("AIRLOCK_SERVE_TOKEN_FILE").map(PathBuf::from),
            timeout: DEFAULT_TIMEOUT,
        }
    }

    /// Talk to `http://host:port` or `unix:/path/to/socket`. A URL the client cannot use
    /// is not an error here: every check through it is a deny that says why.
    pub fn with_url(mut self, url: impl Into<String>) -> Self {
        self.url = url.into();
        self
    }

    /// Send this bearer token instead of reading a token file. An empty one is ignored.
    pub fn with_token(mut self, token: impl Into<String>) -> Self {
        self.token = Some(token.into()).filter(|token| !token.is_empty());
        self
    }

    /// Read the token from this file on each check: the first `TOKEN` on a line, `#`
    /// starts a comment, as `airlock serve` writes it. It must not be a symlink and must
    /// have mode 0600, or be root's and writable by no one else.
    pub fn with_token_file(mut self, path: impl Into<PathBuf>) -> Self {
        self.token_file = Some(path.into());
        self
    }

    /// The deadline for the whole check, not an idle timeout. A zero duration keeps the
    /// current one.
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        if !timeout.is_zero() {
            self.timeout = timeout;
        }
        self
    }

    /// The serve URL this client talks to.
    pub fn url(&self) -> &str {
        &self.url
    }

    /// Decides one call. Never fails: a check that cannot be made is a deny verdict
    /// (`rule_id` `client_error`). When the request names a `request_id`, a verdict for any
    /// other id is refused too.
    pub fn check(&self, request: &CheckRequest) -> Verdict {
        let id = request.request_id.as_deref();
        let body = match self.exchange(request) {
            Ok(body) => body,
            Err(failure) => {
                let reason = format!("Airlock could not be asked ({})", failure.message);
                return refusal(&reason, id, failure.retryable);
            }
        };
        let verdict = match strict::parse_verdict(&body) {
            Ok(verdict) => verdict,
            Err(why) => {
                let reason =
                    format!("airlock serve answered something that is not a verdict ({why})");
                return refusal(&reason, id, false);
            }
        };
        match id {
            Some(mine) if verdict.request_id != mine => {
                refusal("airlock serve answered for another request", id, false)
            }
            _ => verdict,
        }
    }

    fn exchange(&self, request: &CheckRequest) -> Result<Vec<u8>, Failure> {
        let target = http::parse_target(&self.url)?;
        if let Some(schema) = &request.tool.input_schema {
            if !schema.is_object() && !schema.is_null() {
                return Err(Failure::new(
                    "the tool's input schema is not a JSON object",
                    false,
                ));
            }
        }
        let payload = serde_json::to_vec(request)
            .map_err(|_| Failure::new("the request cannot be written as JSON", false))?;
        if payload.len() > MAX_REQUEST_BYTES {
            let message = format!("the request is over {MAX_REQUEST_BYTES} bytes");
            return Err(Failure::new(message, false));
        }
        let token = self.bearer(&target)?;
        let (status, body) = http::post(
            &target,
            "/v1/check",
            &payload,
            token.as_deref(),
            self.timeout,
        )?;
        if status != 200 {
            return Err(server_error(status, &body));
        }
        Ok(body)
    }

    /// The token to send: the one given, else the token file's first token. On a Unix
    /// socket with no token file configured, a missing default file means no token.
    fn bearer(&self, target: &Target) -> Result<Option<String>, Failure> {
        let token = match &self.token {
            Some(token) => token.clone(),
            None => {
                let path = match &self.token_file {
                    Some(path) => path.clone(),
                    None => {
                        let default = token::state_dir().map(|dir| dir.join("serve.token"));
                        match default {
                            None if target.is_unix() => return Ok(None),
                            None => {
                                let message = "no token: set a token or a token file";
                                return Err(Failure::new(message, false));
                            }
                            Some(path) if target.is_unix() && missing(&path) => return Ok(None),
                            Some(path) => path,
                        }
                    }
                };
                token::read_token_file(&path).map_err(|why| Failure::new(why, false))?
            }
        };
        if !token::header_safe(&token) {
            let message = "the token holds a character a header cannot carry";
            return Err(Failure::new(message, false));
        }
        Ok(Some(token))
    }
}

fn missing(path: &std::path::Path) -> bool {
    matches!(std::fs::symlink_metadata(path), Err(error) if error.kind() == std::io::ErrorKind::NotFound)
}

impl Default for Client {
    fn default() -> Self {
        Client::new()
    }
}

/// Names the client without its token.
impl fmt::Debug for Client {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Client")
            .field("url", &self.url)
            .field("token", &self.token.as_ref().map(|_| "<redacted>"))
            .field("token_file", &self.token_file)
            .field("timeout", &self.timeout)
            .finish()
    }
}

fn server_error(status: u16, body: &[u8]) -> Failure {
    let detail = serde_json::from_slice::<serde_json::Value>(body)
        .ok()
        .and_then(|value| value.get("error")?.as_str().map(str::to_owned))
        .map(|text| format!(": {}", text.chars().take(300).collect::<String>()))
        .unwrap_or_default();
    let retryable = status >= 500 || status == 429;
    Failure::new(
        format!("airlock serve answered HTTP {status}{detail}"),
        retryable,
    )
}

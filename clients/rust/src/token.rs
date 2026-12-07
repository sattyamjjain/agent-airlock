//! The bearer token: read from a token file as `airlock serve` reads it.

use std::path::PathBuf;

/// The most of a token file the client reads.
const MAX_TOKEN_FILE_BYTES: u64 = 64 * 1024;

/// The first token in a token file's text: one `TOKEN [PRINCIPAL]` per line, `#` starts a
/// comment (`load_tokens` in `doors/server.py`).
pub(crate) fn first_token(text: &str) -> Option<&str> {
    text.lines()
        .filter_map(|line| line.split('#').next()?.split_whitespace().next())
        .next()
}

/// Whether a token can be sent in a header: visible ASCII only, so it cannot add a header
/// line of its own.
pub(crate) fn header_safe(token: &str) -> bool {
    !token.is_empty() && token.bytes().all(|b| (0x21..=0x7e).contains(&b))
}

/// The directory `airlock serve` keeps its default token file in
/// (`agent_airlock.doors.default_state_dir`): `$AIRLOCK_STATE_DIR`, else
/// `$XDG_STATE_HOME/agent-airlock`, else `$HOME/.local/state/agent-airlock`.
pub(crate) fn state_dir() -> Option<PathBuf> {
    let set = |name: &str| std::env::var_os(name).filter(|value| !value.is_empty());
    if let Some(dir) = set("AIRLOCK_STATE_DIR") {
        return Some(PathBuf::from(dir));
    }
    if let Some(xdg) = set("XDG_STATE_HOME") {
        return Some(PathBuf::from(xdg).join("agent-airlock"));
    }
    set("HOME").map(|home| PathBuf::from(home).join(".local/state/agent-airlock"))
}

/// Reads the first token from `path`, refusing a symlink and a file open to group or
/// others, unless it is root's and writable by no one else (as `airlock serve` refuses
/// them, `_secret_file_ok`). The standard library cannot read the process's uid, so where
/// the server asks "yours with mode 0600", this asks "mode 0600": a 0600 file this
/// process could open is its own unless it runs as root.
#[cfg(unix)]
pub(crate) fn read_token_file(path: &std::path::Path) -> Result<String, String> {
    use std::io::Read;
    use std::os::unix::fs::MetadataExt;

    let unreadable = || "the token file cannot be read".to_owned();
    let before = std::fs::symlink_metadata(path).map_err(|_| unreadable())?;
    if before.file_type().is_symlink() || !before.is_file() {
        return Err("the token file is not a regular file".to_owned());
    }
    let file = std::fs::File::open(path).map_err(|_| unreadable())?;
    let info = file.metadata().map_err(|_| unreadable())?;
    if info.dev() != before.dev() || info.ino() != before.ino() {
        return Err("the token file changed while it was read".to_owned());
    }
    let mode = info.mode() & 0o777;
    let closed = if info.uid() == 0 {
        mode & 0o022 == 0
    } else {
        mode & 0o077 == 0
    };
    if !closed {
        return Err(
            "the token file must have mode 0600, or be root's and writable by no one else"
                .to_owned(),
        );
    }
    let mut text = String::new();
    file.take(MAX_TOKEN_FILE_BYTES)
        .read_to_string(&mut text)
        .map_err(|_| unreadable())?;
    first_token(&text)
        .map(str::to_owned)
        .ok_or_else(|| "the token file holds no token".to_owned())
}

/// Off Unix every token file is refused: the owner and mode check has no equivalent here,
/// and an unchecked file is not read. Pass the token itself.
#[cfg(not(unix))]
pub(crate) fn read_token_file(_path: &std::path::Path) -> Result<String, String> {
    let _ = MAX_TOKEN_FILE_BYTES;
    Err("token files are read only on Unix; pass the token".to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_first_token_is_read_as_the_server_reads_it() {
        assert_eq!(first_token("abc\n"), Some("abc"));
        assert_eq!(first_token("# a comment\n\nabc def\n"), Some("abc"));
        assert_eq!(first_token("  abc # principal note\n"), Some("abc"));
        assert_eq!(first_token("abc#tail\n"), Some("abc"));
        assert_eq!(first_token("\r\nabc\r\n"), Some("abc"));
        assert_eq!(first_token("# only a comment\n\n"), None);
    }

    #[test]
    fn a_token_must_fit_in_a_header() {
        assert!(header_safe(&"t".repeat(40)));
        assert!(header_safe("Ab0-_.~+/="));
        for bad in ["", "a b", "a\r\nX-Evil: 1", "tok\0", "tök"] {
            assert!(!header_safe(bad), "{bad:?}");
        }
    }
}

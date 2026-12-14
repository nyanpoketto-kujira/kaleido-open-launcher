//! System hosts file management for the KALEIDO redirect block.
//!
//! While a private session runs, the three SDK hostnames must resolve to
//! 127.0.0.1 so the game reaches the local proxy. The block is delimited by
//! `# --- KALEIDO-START ---` / `# --- KALEIDO-END ---` markers so it can be
//! removed again without touching the user's other entries.
//!
//! Linux writes `/etc/hosts` via `pkexec tee` (a polkit prompt) when the
//! launcher is not root. Windows writes
//! `C:\Windows\System32\drivers\etc\hosts` directly, which needs the launcher
//! to run as administrator.

use crate::proxy::DNS_REDIRECT_HOSTS;
use anyhow::{bail, Context, Result};
use std::path::{Path, PathBuf};

pub const KALEIDO_START: &str = "# --- KALEIDO-START ---";
pub const KALEIDO_END: &str = "# --- KALEIDO-END ---";

/// The block written into the system hosts file while a private session runs.
pub fn kaleido_block() -> String {
    let mut text = String::from(KALEIDO_START);
    text.push('\n');
    for host in DNS_REDIRECT_HOSTS {
        text.push_str(&format!("127.0.0.1 {host}\n"));
    }
    text.push_str(KALEIDO_END);
    text.push('\n');
    text
}

pub fn hosts_path() -> PathBuf {
    #[cfg(target_os = "windows")]
    {
        let root = std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".to_string());
        PathBuf::from(root)
            .join("System32")
            .join("drivers")
            .join("etc")
            .join("hosts")
    }
    #[cfg(not(target_os = "windows"))]
    {
        PathBuf::from("/etc/hosts")
    }
}

/// Insert (or replace) the KALEIDO block. Idempotent.
pub fn install_block(content: &str) -> String {
    let block = kaleido_block();
    let mut out = remove_block(content);
    if out.is_empty() {
        out.push_str(&block);
        return out;
    }
    if !out.ends_with('\n') {
        out.push('\n');
    }
    if !out.ends_with("\n\n") {
        out.push('\n');
    }
    out.push_str(&block);
    out
}

/// Remove the KALEIDO block, if present. Idempotent; other entries are kept.
pub fn remove_block(content: &str) -> String {
    let Some(start) = content.find(KALEIDO_START) else {
        return content.to_string();
    };
    let line_start = content[..start].rfind('\n').map(|i| i + 1).unwrap_or(0);
    let after_start = start + KALEIDO_START.len();
    let Some(end_rel) = content[after_start..].find(KALEIDO_END) else {
        // Truncated block: drop everything from the marker line on.
        let mut out = content[..line_start].to_string();
        tidy_trailing(&mut out);
        return out;
    };
    let end_line_end = {
        let after_end = after_start + end_rel + KALEIDO_END.len();
        match content[after_end..].find('\n') {
            Some(rel) => after_end + rel + 1,
            None => content.len(),
        }
    };
    // Drop one adjacent blank line so no double blank remains.
    let mut tail_start = end_line_end;
    if content[..line_start].ends_with("\n\n")
        && tail_start < content.len()
        && content.as_bytes()[tail_start] == b'\n'
    {
        tail_start += 1;
    }
    let mut out = String::with_capacity(content.len());
    out.push_str(&content[..line_start]);
    out.push_str(&content[tail_start..]);
    tidy_trailing(&mut out);
    // A leading blank line (block was at the top) is ours; drop it.
    if let Some(rest) = out.strip_prefix('\n') {
        out = rest.to_string();
    }
    out
}

/// A hosts file ends with exactly one newline (when non-empty).
fn tidy_trailing(out: &mut String) {
    while out.ends_with("\n\n") {
        out.pop();
    }
}

fn write_hosts_file(path: &Path, content: &str) -> Result<()> {
    match std::fs::write(path, content) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::PermissionDenied => {
            elevate_write_hosts(path, content)
        }
        Err(err) => Err(err).with_context(|| format!("failed to write {}", path.display())),
    }
}

#[cfg(target_os = "linux")]
fn elevate_write_hosts(path: &Path, content: &str) -> Result<()> {
    use std::io::Write;
    use std::process::{Command, Stdio};
    let mut child = Command::new("pkexec")
        .arg("tee")
        .arg(path)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .context("failed to run pkexec — is polkit installed?")?;
    {
        let mut stdin = child
            .stdin
            .take()
            .context("pkexec stdin was not piped")?;
        // A broken pipe here means pkexec/tee already exited (e.g. the
        // authorization prompt was cancelled); the wait below reports it.
        let _ = stdin.write_all(content.as_bytes());
    }
    let output = child
        .wait_with_output()
        .context("failed to wait for pkexec")?;
    if output.status.success() {
        Ok(())
    } else {
        let detail = String::from_utf8_lossy(&output.stderr);
        let detail = detail.trim();
        if detail.is_empty() {
            bail!(
                "pkexec failed to write {} (authorization cancelled?)",
                path.display()
            )
        } else {
            bail!("pkexec failed to write {}: {detail}", path.display())
        }
    }
}

#[cfg(target_os = "windows")]
fn elevate_write_hosts(path: &Path, _content: &str) -> Result<()> {
    bail!(
        "cannot write {} without administrator rights — run the launcher as administrator",
        path.display()
    )
}

#[cfg(not(any(target_os = "linux", target_os = "windows")))]
fn elevate_write_hosts(path: &Path, _content: &str) -> Result<()> {
    bail!("cannot write {} on this platform", path.display())
}

/// Install the KALEIDO block into the system hosts file.
/// Returns true when the file changed.
pub fn install_hosts_block() -> Result<bool> {
    let path = hosts_path();
    let current = std::fs::read_to_string(&path)
        .with_context(|| format!("failed to read {}", path.display()))?;
    let updated = install_block(&current);
    if updated == current {
        return Ok(false);
    }
    write_hosts_file(&path, &updated)?;
    log::info!("Installed KALEIDO hosts block in {}", path.display());
    Ok(true)
}

/// Remove the KALEIDO block from the system hosts file.
/// Returns true when the file changed.
pub fn remove_hosts_block() -> Result<bool> {
    let path = hosts_path();
    let current = match std::fs::read_to_string(&path) {
        Ok(text) => text,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(err) => {
            return Err(err).with_context(|| format!("failed to read {}", path.display()));
        }
    };
    let updated = remove_block(&current);
    if updated == current {
        return Ok(false);
    }
    write_hosts_file(&path, &updated)?;
    log::info!("Removed KALEIDO hosts block from {}", path.display());
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn install_is_idempotent_and_preserves_other_entries() {
        let original = "127.0.0.1 localhost\n::1 localhost\n";
        let once = install_block(original);
        assert!(once.contains(KALEIDO_START));
        assert!(once.contains("127.0.0.1 sdkapi-of-global.inutan.com"));
        assert!(once.contains("127.0.0.1 te-of.inutan.com"));
        assert!(once.contains("127.0.0.1 dsp-global-of.inutan.com"));
        assert!(once.starts_with("127.0.0.1 localhost\n::1 localhost\n"));
        assert_eq!(install_block(&once), once);
    }

    #[test]
    fn install_replaces_a_stale_block() {
        let stale = format!(
            "127.0.0.1 localhost\n\n{KALEIDO_START}\n127.0.0.1 old.example.com\n{KALEIDO_END}\n"
        );
        let installed = install_block(&stale);
        assert!(!installed.contains("old.example.com"));
        assert!(installed.contains("127.0.0.1 sdkapi-of-global.inutan.com"));
        assert_eq!(install_block(&installed), installed);
    }

    #[test]
    fn remove_is_idempotent_and_keeps_other_entries() {
        let installed = install_block("127.0.0.1 localhost\n");
        assert_eq!(remove_block(&installed), "127.0.0.1 localhost\n");
        assert_eq!(
            remove_block("127.0.0.1 localhost\n"),
            "127.0.0.1 localhost\n"
        );
        assert_eq!(remove_block(""), "");
    }

    #[test]
    fn remove_handles_block_in_the_middle() {
        let content = format!(
            "127.0.0.1 localhost\n\n{}\n192.168.1.1 router\n",
            kaleido_block()
        );
        assert_eq!(
            remove_block(&content),
            "127.0.0.1 localhost\n\n192.168.1.1 router\n"
        );
    }

    #[test]
    fn remove_drops_a_truncated_block() {
        let content = format!(
            "127.0.0.1 localhost\n{KALEIDO_START}\n127.0.0.1 sdkapi-of-global.inutan.com\n"
        );
        assert_eq!(remove_block(&content), "127.0.0.1 localhost\n");
    }
}

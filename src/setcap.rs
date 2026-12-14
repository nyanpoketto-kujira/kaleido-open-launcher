//! Linux-only startup helper: let the launcher bind the privileged
//! loopback ports (127.0.0.1:443/80) the local MITM proxy needs, WITHOUT
//! asking the user to type `setcap` by hand.
//!
//! A freshly downloaded/updated binary has no file capabilities, so the
//! first bind of :443 fails with `PermissionDenied`. Instead of printing
//! a terminal command for the user, we ask polkit once
//! (`pkexec setcap cap_net_bind_service=+ep <own exe>`) and re-exec
//! ourselves. The user only ever types `chmod +x`.
//!
//! Safety rails:
//! - Only `PermissionDenied` triggers the attempt. Any other bind error
//!   (e.g. something else already listens on :443) is left alone.
//! - At most one attempt per process chain: the env flag
//!   `KALEIDO_SETCAP_TRIED=1` is set before re-exec, and a process that
//!   sees it never retries, so a failing setcap can never loop prompts.
//! - Every failure (no pkexec, cancelled prompt, setcap error, re-exec
//!   failure) falls through to normal startup, where the existing proxy
//!   warnings still apply. This never panics and never aborts startup.

use anyhow::{bail, Context, Result};
use std::ffi::OsString;
use std::io::ErrorKind;
use std::net::TcpListener;
use std::path::Path;
use std::process::Command;

/// Env flag marking that one setcap attempt already happened in this
/// process chain (set before re-exec so the child never retries).
const TRIED_ENV: &str = "KALEIDO_SETCAP_TRIED";

/// Probe the privileged bind and, if (and only if) it fails for lack of
/// privilege, try a single polkit-assisted `setcap` + re-exec. Always
/// returns normally.
pub fn ensure_privileged_bind() {
    if std::env::var_os(TRIED_ENV).is_some() {
        return;
    }
    match TcpListener::bind("127.0.0.1:443") {
        Ok(listener) => {
            // Capability already present (or running as root): nothing to do.
            drop(listener);
        }
        Err(err) if err.kind() == ErrorKind::PermissionDenied => {
            if let Err(err) = apply_setcap() {
                log::warn!("could not apply setcap automatically ({err:#}); the launcher will fall back to the manual setcap warning");
            } else {
                relaunch();
            }
        }
        Err(err) => {
            log::debug!("privileged bind probe failed ({err}); leaving setcap alone");
        }
    }
}

/// Locate the `setcap` binary: the absolute path first (root's sbin),
/// plain `setcap` from PATH as fallback. Checking existence first avoids
/// a second polkit prompt when the first path does not exist.
fn setcap_program() -> &'static str {
    if Path::new("/usr/sbin/setcap").exists() {
        "/usr/sbin/setcap"
    } else {
        "setcap"
    }
}

/// One polkit-assisted `setcap cap_net_bind_service=+ep` on our own
/// executable. The prompt appears once; a cancelled prompt is an error
/// here and the caller falls through to normal startup.
fn apply_setcap() -> Result<()> {
    let exe = std::env::current_exe().context("cannot locate own executable")?;
    let status = Command::new("pkexec")
        .arg(setcap_program())
        .arg("cap_net_bind_service=+ep")
        .arg(&exe)
        .status()
        .context("failed to run pkexec — is polkit installed?")?;
    if status.success() {
        log::info!("applied cap_net_bind_service to {}", exe.display());
        Ok(())
    } else {
        bail!("pkexec setcap exited with status {status} (authorization cancelled?)");
    }
}

/// Re-exec ourselves with the same arguments, marking the attempt so the
/// child never retries. Waits for the child and exits with its status,
/// so the process continues exactly as if it had been launched fresh.
/// If spawning fails, returns and the current process continues normally
/// (the old warning path still applies).
fn relaunch() {
    let Ok(exe) = std::env::current_exe() else {
        log::warn!("cannot locate own executable for relaunch after setcap");
        return;
    };
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();
    match Command::new(&exe)
        .args(&args)
        .env(TRIED_ENV, "1")
        .status()
    {
        Ok(status) => std::process::exit(status.code().unwrap_or(0)),
        Err(err) => {
            log::warn!("relaunch after setcap failed ({err}); continuing without it");
        }
    }
}

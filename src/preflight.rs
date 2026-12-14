//! Structured pre-launch readiness check (Fase 3 P2).
//!
//! The auth pre-flight in `app.rs` only verifies the *credentials* with
//! the server. This module checks everything *around* the launch that
//! used to fail only after PLAY was pressed, and reports each problem
//! with a friendly message plus a concrete fix instead of a raw error:
//!
//! * the game executable exists,
//! * the Proton/Wine prefix and runner exist (Linux),
//! * the launcher CA is present and (on Linux) already trusted in the
//!   prefix's `user.reg` — the pitonpyon case, where a headerless
//!   `user.reg` made Wine reject the whole file so the login WebView
//!   kept failing with `ERR_CERT_AUTHORITY_INVALID`,
//! * the KALEIDO hosts block can be installed (`/etc/hosts` writable
//!   directly, or `pkexec` plus a running polkit agent — the other
//!   pitonpyon failure, where the pkexec prompt failed with
//!   "Not authorized" because no polkit agent was running),
//! * the target server is configured and reachable (TCP + HTTP).
//!
//! `check_readiness` never launches anything and never writes anything:
//! it only reads. Problems that must stop PLAY go into `missing`; things
//! the launch itself will still try to repair (CA install, prefix init)
//! go into `warnings` so the user sees them without being blocked.

use crate::config::LaunchMode;
use crate::hosts::{hosts_path, KALEIDO_END, KALEIDO_START};
use ring::digest;
use std::net::{TcpStream, ToSocketAddrs};
use std::path::Path;
use std::time::Duration;

/// One thing that is wrong (or shaky) before launch, with a fix the user
/// can actually follow. Never a raw OS error string.
#[derive(Debug, Clone)]
pub struct MissingItem {
    /// Short stable id for the check, e.g. `"game_exe"`.
    pub check: &'static str,
    /// What is wrong, in plain language.
    pub message: String,
    /// What to do about it.
    pub fix: String,
}

impl MissingItem {
    fn new(check: &'static str, message: String, fix: String) -> Self {
        Self { check, message, fix }
    }
}

/// Outcome of [`check_readiness`]. PLAY is blocked while `missing` is
/// non-empty; `warnings` are shown in the log but do not block.
#[derive(Debug, Default)]
pub struct Readiness {
    pub missing: Vec<MissingItem>,
    pub warnings: Vec<MissingItem>,
}

impl Readiness {
    pub fn ready(&self) -> bool {
        self.missing.is_empty()
    }
}

/// Everything the readiness check needs. Built by the caller from the
/// live `Config` + `LocalCa` at PLAY time so the check always sees the
/// current settings, not a stale copy.
pub struct ReadinessInput<'a> {
    pub game_path: Option<&'a Path>,
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub launch_mode: LaunchMode,
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub proton_prefix: Option<&'a Path>,
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub proton_path: Option<&'a Path>,
    pub ca_der: Option<Vec<u8>>,
    pub server_host: &'a str,
    pub server_port: u16,
    /// True when PLAY targets a private server (incl. offline local).
    pub private: bool,
    /// True when PLAY targets the local server (`PlayTarget::Offline`).
    pub offline: bool,
    pub local_server_exe: Option<&'a Path>,
    pub repo_path: Option<&'a Path>,
    /// Whether PLAY installs the KALEIDO hosts block (`auto_hosts`).
    pub auto_hosts: bool,
}

/// SHA-1 thumbprint of a DER certificate, uppercase hex without colons —
/// the same identity `install_ca` looks for in the Wine registry.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub fn ca_thumbprint(ca_der: &[u8]) -> String {
    let hash = digest::digest(&digest::SHA1_FOR_LEGACY_USE_ONLY, ca_der);
    hash.as_ref()
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect()
}

/// State of the KALEIDO block inside a hosts file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostsBlockState {
    Absent,
    Present,
    /// Start marker without an end marker: a previous install was
    /// interrupted, or the file was hand-edited. Must be fixed, not
    /// blindly appended to.
    Malformed,
}

pub fn hosts_block_state(text: &str) -> HostsBlockState {
    match text.find(KALEIDO_START) {
        None => HostsBlockState::Absent,
        Some(start) => {
            if text[start + KALEIDO_START.len()..].contains(KALEIDO_END) {
                HostsBlockState::Present
            } else {
                HostsBlockState::Malformed
            }
        }
    }
}

/// Registry text with NUL bytes stripped, so the check works whether
/// `user.reg` is plain text or UTF-16LE (NULs between ASCII bytes).
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn reg_text(bytes: &[u8]) -> String {
    let cleaned: Vec<u8> = bytes.iter().copied().filter(|b| *b != 0).collect();
    String::from_utf8_lossy(&cleaned).into_owned()
}

#[cfg(target_os = "linux")]
fn binary_in_path(name: &str) -> bool {
    std::env::var_os("PATH").map_or(false, |paths| {
        std::env::split_paths(&paths).any(|dir| dir.join(name).is_file())
    })
}

#[cfg(target_os = "linux")]
fn polkit_agent_running() -> bool {
    // Desktop polkit agents. `polkitd` is the daemon, not the agent that
    // shows the password prompt, so it is deliberately not listed: a
    // running daemon with no agent is exactly the pitonpyon failure.
    const AGENTS: [&str; 7] = [
        "polkit-gnome-authentication-agent-1",
        "lxpolkit",
        "hyprpolkitagent",
        "polkit-kde-authentication-agent-1",
        "mate-polkit",
        "xfce-polkit",
        "gnome-shell",
    ];
    let Ok(entries) = std::fs::read_dir("/proc") else {
        return false;
    };
    for entry in entries.flatten() {
        let Ok(comm) = std::fs::read_to_string(entry.path().join("comm")) else {
            continue;
        };
        if AGENTS.contains(&comm.trim()) {
            return true;
        }
    }
    false
}

fn hosts_writable(path: &Path) -> bool {
    // Open for append and close again without writing: proves the file
    // can be edited without going through pkexec.
    std::fs::OpenOptions::new().append(true).open(path).is_ok()
}

/// Run every readiness check. Read-only: no process is started and no
/// file is written. Network checks use short timeouts (TCP 2s, HTTP 3s)
/// so a dead server fails fast instead of hanging the UI.
pub fn check_readiness(input: &ReadinessInput) -> Readiness {
    let mut out = Readiness::default();

    check_game_exe(input, &mut out);
    check_runner(input, &mut out);
    if input.private {
        check_ca(input, &mut out);
        if input.auto_hosts {
            check_hosts(&mut out);
        }
    }
    if input.private && !input.offline {
        check_server(input, &mut out);
    }
    if input.offline {
        check_local_server(input, &mut out);
    }

    out
}

fn check_game_exe(input: &ReadinessInput, out: &mut Readiness) {
    // A configured path that does not exist is a failure even if
    // auto-detection would find another copy: the launch uses the
    // configured path. Only a missing path falls back to detection.
    let found = match input.game_path {
        Some(path) => path.is_file(),
        None => {
            #[cfg(target_os = "linux")]
            {
                crate::platform::detect_game_exe().is_some()
            }
            #[cfg(not(target_os = "linux"))]
            {
                false
            }
        }
    };
    if !found {
        out.missing.push(MissingItem::new(
            "game_exe",
            "Game executable not found.".to_string(),
            "In Settings, set the game path to the OverField install \
             (Steam: .../steamapps/common/OverField/launcher.exe or \
             OverField.exe), then press PLAY again."
                .to_string(),
        ));
    }
}

fn check_runner(input: &ReadinessInput, out: &mut Readiness) {
    #[cfg(target_os = "linux")]
    {
        match input.launch_mode {
            LaunchMode::Proton => {
                match input.proton_prefix {
                    Some(prefix) if prefix.is_dir() => {}
                    _ => out.missing.push(MissingItem::new(
                        "proton_prefix",
                        "Proton prefix not found.".to_string(),
                        "In Settings, set the Proton prefix to the OverField \
                         compatdata folder (Steam: .../steamapps/compatdata/3879660/pfx), \
                         or launch the game once from Steam so it is created."
                            .to_string(),
                    )),
                }
                let runner_ok = match input.proton_path {
                    Some(path) if path.is_file() => true,
                    _ => crate::platform::detect_proton_binary().is_some(),
                };
                if !runner_ok {
                    out.missing.push(MissingItem::new(
                        "proton_binary",
                        "No Proton runner found.".to_string(),
                        "Install a Proton version in Steam (e.g. Proton Experimental), \
                         then set it in Settings — or pick Wine mode if you use plain Wine."
                            .to_string(),
                    ));
                }
            }
            LaunchMode::Wine => {
                match input.proton_prefix {
                    Some(prefix) if prefix.is_dir() => {}
                    _ => out.missing.push(MissingItem::new(
                        "proton_prefix",
                        "Wine prefix not found.".to_string(),
                        "In Settings, set the Wine prefix folder (the folder containing \
                         user.reg), or run `wineboot -u` once to create it."
                            .to_string(),
                    )),
                }
                if !binary_in_path("wine64") && !binary_in_path("wine") {
                    out.missing.push(MissingItem::new(
                        "wine_binary",
                        "wine / wine64 not found in PATH.".to_string(),
                        "Install Wine for your distro, or switch the launch mode to Proton."
                            .to_string(),
                    ));
                }
            }
            LaunchMode::Native => {
                // Native mode is a Windows launch mode; on Linux it cannot
                // run the Windows game, so the CA step below will refuse.
                // Surface it here instead of failing later with a raw error.
                out.missing.push(MissingItem::new(
                    "launch_mode",
                    "Native launch mode does not work on Linux.".to_string(),
                    "In Settings, change the launch mode to Proton (or Wine)."
                        .to_string(),
                ));
            }
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        // Windows runs the game natively; there is no prefix/runner to check.
        let _ = input;
        let _ = out;
    }
}

fn check_ca(input: &ReadinessInput, out: &mut Readiness) {
    let Some(ca_der) = &input.ca_der else {
        out.missing.push(MissingItem::new(
            "local_ca",
            "Launcher CA is not loaded, so the game login cannot be secured.".to_string(),
            "Restart the launcher. If it keeps failing, check that the launcher \
             can write its data folder, then press PLAY again."
                .to_string(),
        ));
        return;
    };

    // On Linux the CA only takes effect if Wine trusts it, i.e. the
    // thumbprint is in the prefix's user.reg. The launch itself injects
    // it, so a missing thumbprint is a warning, not a blocker — but a
    // headerless user.reg (the pitonpyon case) means Wine rejects the
    // whole file, so warn loudly with the manual workaround.
    #[cfg(target_os = "linux")]
    if let Some(prefix) = input.proton_prefix {
        let reg_path = prefix.join("user.reg");
        match std::fs::read(&reg_path) {
            Err(_) => out.warnings.push(MissingItem::new(
                "ca_user_reg",
                "No user.reg in this Wine prefix yet.".to_string(),
                "The launcher will initialise the prefix when you press PLAY. \
                 If login still fails with ERR_CERT_AUTHORITY_INVALID afterwards, \
                 launch the game once from Steam so Wine creates the prefix, then PLAY again."
                    .to_string(),
            )),
            Ok(bytes) => {
                let text = reg_text(&bytes);
                if !text.trim_start().starts_with("WINE REGISTRY Version 2") {
                    out.warnings.push(MissingItem::new(
                        "ca_user_reg",
                        "user.reg is not a valid Wine registry file (missing header), so Wine ignores it and the CA never takes effect.".to_string(),
                        "Back up and delete user.reg in the prefix, launch the game once from Steam so Wine recreates a valid one, then PLAY again from the launcher."
                            .to_string(),
                    ));
                } else if !text.contains(&ca_thumbprint(ca_der)) {
                    out.warnings.push(MissingItem::new(
                        "ca_trust",
                        "Launcher CA is not in this prefix's trust store yet.".to_string(),
                        "It will be installed when you press PLAY. If login still fails with \
                         ERR_CERT_AUTHORITY_INVALID afterwards, check the prefix is the one Steam \
                         uses (steamapps/compatdata/3879660/pfx)."
                            .to_string(),
                    ));
                }
            }
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = ca_der;
    }
}

fn check_hosts(out: &mut Readiness) {
    let path = hosts_path();
    let text = match std::fs::read_to_string(&path) {
        Ok(text) => text,
        Err(err) => {
            out.missing.push(MissingItem::new(
                "hosts_read",
                format!("Cannot read the hosts file ({}): {err}.", path.display()),
                "Run the launcher as administrator (Windows) or check the file exists and is readable (Linux: /etc/hosts)."
                    .to_string(),
            ));
            return;
        }
    };
    match hosts_block_state(&text) {
        HostsBlockState::Present => {}
        HostsBlockState::Malformed => out.missing.push(MissingItem::new(
            "hosts_block",
            "The KALEIDO hosts block is damaged (start marker without end marker).".to_string(),
            "Open the hosts file, delete everything between the KALEIDO-START and KALEIDO-END \
             lines (or the dangling start marker), save, then press PLAY again."
                .to_string(),
        )),
        HostsBlockState::Absent => {
            if hosts_writable(&path) {
                return;
            }
            #[cfg(target_os = "linux")]
            {
                if !binary_in_path("pkexec") {
                    out.missing.push(MissingItem::new(
                        "hosts_pkexec",
                        "Cannot write /etc/hosts and pkexec is not installed.".to_string(),
                        "Install polkit (e.g. sudo apt install policykit-1) so the launcher can \
                         ask for permission to write /etc/hosts, then press PLAY again."
                            .to_string(),
                    ));
                } else if !polkit_agent_running() {
                    // pkexec exists but nothing shows the prompt: this is the
                    // pitonpyon failure ("Not authorized"). Warn, do not
                    // block — the prompt may still work on some desktops.
                    out.warnings.push(MissingItem::new(
                        "hosts_polkit",
                        "No polkit agent detected, so the /etc/hosts password prompt may fail.".to_string(),
                        "Start your desktop's polkit agent before PLAY (polkit-gnome, \
                         hyprpolkitagent, lxpolkit, or your desktop's built-in agent), then \
                         enter your user password when asked."
                            .to_string(),
                    ));
                }
            }
            #[cfg(not(target_os = "linux"))]
            {
                out.missing.push(MissingItem::new(
                    "hosts_write",
                    "Cannot write the hosts file.".to_string(),
                    "Run the launcher as administrator, then press PLAY again.".to_string(),
                ));
            }
        }
    }
}

fn check_server(input: &ReadinessInput, out: &mut Readiness) {
    let host = input.server_host.trim();
    if host.is_empty() {
        out.missing.push(MissingItem::new(
            "server_config",
            "No server address configured.".to_string(),
            "Pick a server on the Servers tab (or fix the server entry's address), then press PLAY again."
                .to_string(),
        ));
        return;
    }
    if input.server_port == 0 {
        out.missing.push(MissingItem::new(
            "server_config",
            "Server port is 0, which is not a valid port.".to_string(),
            "Fix the server entry's port on the Servers tab, then press PLAY again.".to_string(),
        ));
        return;
    }

    // TCP first: a refused/timeout connect means nothing else matters.
    let addr = match format!("{host}:{}", input.server_port).to_socket_addrs() {
        Ok(mut iter) => match iter.next() {
            Some(addr) => addr,
            None => {
                out.missing.push(MissingItem::new(
                    "server_dns",
                    format!("Cannot resolve the server address {host}."),
                    "Check the server address for a typo and your internet connection, then press PLAY again."
                        .to_string(),
                ));
                return;
            }
        },
        Err(_) => {
            out.missing.push(MissingItem::new(
                "server_dns",
                format!("Cannot resolve the server address {host}."),
                "Check the server address for a typo and your internet connection, then press PLAY again."
                    .to_string(),
            ));
            return;
        }
    };
    if let Err(err) = TcpStream::connect_timeout(&addr, Duration::from_secs(2)) {
        out.missing.push(MissingItem::new(
            "server_reachable",
            format!("Cannot reach {host}:{} ({err}).", input.server_port),
            "Check your internet connection and that the server is online — it may be down for a restart. Try again in a minute."
                .to_string(),
        ));
        return;
    }

    // TCP is up: prove the API layer answers HTTP too. Any status counts
    // (even 404/405 proves the HTTP server is there); only a missing
    // response is a failure.
    let client = reqwest::blocking::Client::builder()
        .timeout(Duration::from_secs(3))
        .build();
    let Ok(client) = client else {
        return; // TCP already proved reachability; do not block on this.
    };
    let url = format!("http://{host}:{}/", input.server_port);
    if let Err(err) = client.get(&url).send() {
        out.missing.push(MissingItem::new(
            "server_http",
            format!("Server {host}:{} accepts TCP but its API did not answer HTTP ({err}).", input.server_port),
            "The API port may be down while the login port is up. Try again in a minute; if it persists, the server needs a restart."
                .to_string(),
        ));
    }
}

fn check_local_server(input: &ReadinessInput, out: &mut Readiness) {
    let exe_ok = input
        .local_server_exe
        .is_some_and(|path| path.is_file());
    let repo_ok = input.repo_path.is_some_and(|path| path.is_dir());
    if !exe_ok && !repo_ok {
        out.missing.push(MissingItem::new(
            "local_server",
            "Offline mode needs a local server, but none is configured.".to_string(),
            "In Settings, set the local server executable or the of-ps repo path, then press PLAY again."
                .to_string(),
        ));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn thumbprint_is_uppercase_sha1_hex() {
        // SHA-1 of the empty string, a well-known constant.
        assert_eq!(
            ca_thumbprint(b""),
            "DA39A3EE5E6B4B0D3255BFEF95601890AFD80709"
        );
        let thumb = ca_thumbprint(b"fake-der");
        assert_eq!(thumb.len(), 40);
        assert!(thumb.chars().all(|c| c.is_ascii_hexdigit()));
        assert!(thumb.chars().all(|c| !c.is_ascii_lowercase()));
    }

    #[test]
    fn hosts_block_states() {
        assert_eq!(hosts_block_state("127.0.0.1 localhost\n"), HostsBlockState::Absent);
        assert_eq!(
            hosts_block_state(&format!("{KALEIDO_START}\n127.0.0.1 x\n{KALEIDO_END}\n")),
            HostsBlockState::Present
        );
        assert_eq!(
            hosts_block_state(&format!("{KALEIDO_START}\n127.0.0.1 x\n")),
            HostsBlockState::Malformed
        );
    }

    #[test]
    fn reg_text_strips_nul_bytes() {
        // UTF-16LE-style bytes for "WINE REGISTRY Version 2".
        let raw: Vec<u8> = "WINE REGISTRY Version 2"
            .bytes()
            .flat_map(|b| [b, 0])
            .collect();
        assert!(reg_text(&raw).starts_with("WINE REGISTRY Version 2"));
    }
}

use super::{proxy_server_arg, CertInstallContext, GameLaunchContext, ProxySettings, RestoreFn};
use crate::config::LaunchMode;
use anyhow::{anyhow, bail, Context, Result};
use ring::digest;
use std::env;
use std::ffi::OsString;
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::Command;

const APP_ID: &str = "3879660";
const INTERNET_SETTINGS_SECTION: &str =
    r"[Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings]";
const PROXY_KEYS: [&str; 3] = ["ProxyEnable", "ProxyServer", "ProxyOverride"];

/// Steam roots (install dirs + extra libraries from libraryfolders.vdf).
fn steam_roots() -> Vec<PathBuf> {
    let mut roots = Vec::new();

    if let Some(home) = env::var_os("HOME") {
        let home = PathBuf::from(home);
        for rel in [".local/share/Steam", ".steam/steam", ".steam/root"] {
            roots.push(home.join(rel));
        }
    }
    for key in ["STEAM_PATH", "STEAM_ROOT"] {
        if let Ok(path) = env::var(key) {
            roots.push(PathBuf::from(path));
        }
    }
    if let Ok(extra) = env::var("STEAM_LIBRARY") {
        roots.push(PathBuf::from(extra));
    }

    let mut expanded = roots.clone();
    for root in &roots {
        let vdf = root.join("steamapps/libraryfolders.vdf");
        if let Ok(text) = fs::read_to_string(&vdf) {
            expanded.extend(parse_vdf_paths(&text));
        }
    }

    let mut unique = Vec::new();
    for path in expanded {
        if path.is_dir() && !unique.contains(&path) {
            unique.push(path);
        }
    }
    unique
}

fn parse_vdf_paths(text: &str) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if !line.to_ascii_lowercase().starts_with("\"path\"") {
            continue;
        }
        let mut parts = line.split('"');
        let _ = parts.next();
        let _ = parts.next();
        if let Some(value) = parts.next() {
            let path = value.trim();
            if !path.is_empty() {
                out.push(PathBuf::from(path));
            }
        }
    }
    out
}

/// Steam install root, used for STEAM_COMPAT_CLIENT_INSTALL_PATH.
pub fn detect_steam_install_path() -> Option<PathBuf> {
    steam_roots()
        .into_iter()
        .find(|root| root.join("steamapps").is_dir())
}

/// Find a Proton/Wine prefix for OverField inside common Steam library locations.
pub fn detect_proton_prefix() -> Option<PathBuf> {
    for root in steam_roots() {
        let pfx = root
            .join("steamapps")
            .join("compatdata")
            .join(APP_ID)
            .join("pfx");
        if pfx.is_dir() {
            log::info!("Detected Proton prefix: {}", pfx.display());
            return Some(pfx);
        }
    }
    None
}

fn proton_priority(dir_name: &str) -> u8 {
    let name = dir_name.to_ascii_lowercase();
    if name.contains("experimental") {
        3
    } else if name.contains("ge") {
        2
    } else {
        1
    }
}

/// Find a Proton runner script, e.g. steamapps/common/Proton - Experimental/proton.
pub fn detect_proton_binary() -> Option<PathBuf> {
    let mut candidates: Vec<(u8, String, PathBuf)> = Vec::new();

    for root in steam_roots() {
        let common = root.join("steamapps").join("common");
        let Ok(entries) = fs::read_dir(common) else {
            continue;
        };
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if !name.to_ascii_lowercase().starts_with("proton") {
                continue;
            }
            let runner = entry.path().join("proton");
            if runner.is_file() {
                candidates.push((proton_priority(&name), name, runner));
            }
        }
    }

    candidates.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));
    let found = candidates.into_iter().next().map(|(_, _, path)| path);
    if let Some(path) = &found {
        log::info!("Detected Proton runner: {}", path.display());
    }
    found
}

/// Best-effort detection of the Windows game executable inside Steam libraries.
pub fn detect_game_exe() -> Option<PathBuf> {
    for root in steam_roots() {
        let common = root.join("steamapps").join("common");
        for dir in ["OverField", "Overfield", "overfield"] {
            for exe in ["OverField.exe", "launcher.exe"] {
                let candidate = common.join(dir).join(exe);
                if candidate.is_file() {
                    return Some(candidate);
                }
            }
        }
    }
    None
}

fn find_binary(name: &str) -> Option<PathBuf> {
    let path = env::var_os("PATH")?;
    for dir in env::split_paths(&path) {
        let candidate = dir.join(name);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

/// Prefer the Wine binary bundled with the selected Proton runner.
fn wine_program(proton_path: Option<&Path>) -> Result<PathBuf> {
    if let Some(proton) = proton_path {
        let bin_dir = proton.parent().map(|p| p.join("files/bin"));
        if let Some(bin_dir) = bin_dir {
            for name in ["wine64", "wine"] {
                let candidate = bin_dir.join(name);
                if candidate.is_file() {
                    return Ok(candidate);
                }
            }
        }
    }
    find_binary("wine64")
        .or_else(|| find_binary("wine"))
        .or_else(|| {
            detect_proton_binary().and_then(|proton| {
                let bin = proton.parent()?.join("files/bin");
                ["wine64", "wine"]
                    .iter()
                    .map(|name| bin.join(name))
                    .find(|path| path.is_file())
            })
        })
        .ok_or_else(|| anyhow!("wine64/wine not found; select a Proton runner in the launcher"))
}

/// System `wine`/`wine64` from PATH. Used only for Wine standalone mode; Proton
/// mode must go through the Proton runner instead.
fn system_wine_program() -> Result<PathBuf> {
    find_binary("wine64")
        .or_else(|| find_binary("wine"))
        .ok_or_else(|| anyhow!("wine/wine64 not found in PATH; install Wine for standalone mode"))
}

fn with_prefix<'a>(cmd: &'a mut Command, prefix: Option<&Path>) -> &'a mut Command {
    if let Some(prefix) = prefix {
        cmd.env("WINEPREFIX", prefix);
    }
    cmd
}

fn proxy_env(port: u16) -> Vec<(String, String)> {
    let proxy = format!("http://127.0.0.1:{port}");
    vec![
        ("http_proxy".into(), proxy.clone()),
        ("https_proxy".into(), proxy.clone()),
        ("HTTP_PROXY".into(), proxy.clone()),
        ("HTTPS_PROXY".into(), proxy),
        ("NO_PROXY".into(), "localhost,127.0.0.1".into()),
        ("no_proxy".into(), "localhost,127.0.0.1".into()),
    ]
}

fn proton_runner(proton_path: Option<&Path>) -> Result<PathBuf> {
    let proton = match proton_path {
        Some(path) => path.to_path_buf(),
        None => detect_proton_binary()
            .ok_or_else(|| anyhow!("Proton runner not found; set it in the launcher"))?,
    };
    if !proton.is_file() {
        bail!("Proton runner not found: {}", proton.display());
    }
    Ok(proton)
}

/// Resolve the Steam install root from config, the Proton path, or auto-detection.
fn steam_root(steam_path: Option<&Path>, proton_path: Option<&Path>) -> Result<PathBuf> {
    if let Some(path) = steam_path {
        return Ok(path.to_path_buf());
    }
    if let Some(proton) = proton_path {
        // <steam>/steamapps/common/Proton .../proton
        if let Some(root) = proton.ancestors().nth(4) {
            return Ok(root.to_path_buf());
        }
    }
    detect_steam_install_path()
        .ok_or_else(|| anyhow!("Steam install path not found; set it in the launcher"))
}

/// Wine's `certutil.exe` is a stub: every command except `-decodehex` logs
/// `WINE_FIXME("stub:")` and exits 0, so `-addstore` never installs anything.
/// Write the certificate store blob directly into `<prefix>/user.reg` instead.
const CERT_SHA1_HASH_PROP_ID: u32 = 3;
const CERT_CERT_PROP_ID: u32 = 32;
const ROOT_CERT_SECTION_PREFIX: &str =
    r"[Software\\Microsoft\\SystemCertificates\\Root\\Certificates\\";

fn push_cert_prop(buf: &mut Vec<u8>, prop_id: u32, data: &[u8]) {
    buf.extend_from_slice(&prop_id.to_le_bytes());
    buf.extend_from_slice(&1u32.to_le_bytes()); // WINE_CERT_PROP_HEADER.unknown
    buf.extend_from_slice(&(data.len() as u32).to_le_bytes());
    buf.extend_from_slice(data);
}

/// Build the serialized certificate context stored in the registry `Blob` value.
///
/// Wine requires both the SHA-1 hash property (used to match the registry key)
/// and the encoded certificate itself; the subkey name must be that same hash.
fn cert_registry_blob(ca_der: &[u8]) -> Result<(String, Vec<u8>)> {
    if ca_der.is_empty() {
        bail!("CA DER is empty; cannot install into the Wine certificate store");
    }
    let digest = digest::digest(&digest::SHA1_FOR_LEGACY_USE_ONLY, ca_der);
    let hash = digest.as_ref();
    let thumb = hash
        .iter()
        .map(|byte| format!("{byte:02X}"))
        .collect::<String>();

    let mut blob = Vec::new();
    push_cert_prop(&mut blob, CERT_SHA1_HASH_PROP_ID, hash);
    push_cert_prop(&mut blob, CERT_CERT_PROP_ID, ca_der);
    Ok((thumb, blob))
}

fn reg_hex_value(bytes: &[u8]) -> String {
    let mut value = String::from("hex:");
    for (index, byte) in bytes.iter().enumerate() {
        if index > 0 {
            value.push(',');
        }
        value.push_str(&format!("{byte:02X}"));
    }
    value
}

/// Insert or replace only our CA subkey in `user.reg`, preserving BOM/UTF-16
/// encoding and every other registry value (including proxy settings).
fn inject_ca_into_user_reg(original: &[u8], ca_der: &[u8]) -> Result<Vec<u8>> {
    if original.is_empty() {
        bail!("refusing to create user.reg from scratch: the file would lack the WINE REGISTRY Version 2 header and Wine would reject it; initialize the prefix first");
    }
    let (thumb, blob) = cert_registry_blob(ca_der)?;
    let section = format!("{ROOT_CERT_SECTION_PREFIX}{thumb}]");
    let blob_line = format!("\"Blob\"={}", reg_hex_value(&blob));

    let decoded = RegText::decode(original);
    let eol = if decoded.text.contains("\r\n") {
        "\r\n"
    } else {
        "\n"
    };
    let trailing_newline = decoded.text.ends_with('\n');
    let mut lines: Vec<String> = decoded.text.lines().map(str::to_string).collect();

    let start = lines
        .iter()
        .position(|line| line.trim().eq_ignore_ascii_case(&section));
    match start {
        Some(start) => {
            let mut end = lines.len();
            for index in start + 1..lines.len() {
                if is_any_section(&lines[index]) {
                    end = index;
                    break;
                }
            }
            let mut replaced = false;
            for line in &mut lines[start + 1..end] {
                if line.trim_start().to_ascii_lowercase().starts_with("\"blob\"=") {
                    *line = blob_line.clone();
                    replaced = true;
                    break;
                }
            }
            if !replaced {
                lines.insert(start + 1, blob_line);
            }
        }
        None => {
            if lines.last().map(|line| !line.is_empty()).unwrap_or(false) {
                lines.push(String::new());
            }
            lines.push(section);
            lines.push(blob_line);
        }
    }

    let mut text = lines.join(eol);
    if trailing_newline {
        text.push_str(eol);
    }
    Ok(decoded.encode(&text))
}

/// Force a running Wine server to exit so it cannot overwrite our registry
/// write when it shuts down. Failure is non-fatal: a stopped server is fine.
fn stop_wineserver(ctx: &CertInstallContext) {
    let server = match ctx.launch_mode {
        LaunchMode::Proton => ctx
            .proton_path
            .and_then(|proton| proton.parent())
            .map(|bin| bin.join("files/bin/wineserver"))
            .filter(|path| path.is_file()),
        LaunchMode::Wine => system_wine_program()
            .ok()
            .and_then(|wine| wine.parent().map(|bin| bin.join("wineserver")))
            .filter(|path| path.is_file())
            .or_else(|| find_binary("wineserver")),
        LaunchMode::Native => None,
    };
    let Some(server) = server else {
        return;
    };

    let mut cmd = Command::new(&server);
    cmd.arg("-k");
    with_prefix(&mut cmd, ctx.proton_prefix);
    if ctx.launch_mode == LaunchMode::Proton {
        if let Some(prefix) = ctx.proton_prefix {
            let (compat_data, _) = compat_data_and_pfx(prefix);
            cmd.env("STEAM_COMPAT_DATA_PATH", compat_data);
        }
        if let Ok(steam) = steam_root(ctx.steam_path, ctx.proton_path) {
            cmd.env("STEAM_COMPAT_CLIENT_INSTALL_PATH", steam);
        }
    }
    match cmd.status() {
        Ok(status) if status.success() => log::info!("Stopped Wine server to flush prefix registry"),
        Ok(status) => log::debug!("wineserver -k exited with {status}; continuing"),
        Err(err) => log::debug!("wineserver -k unavailable: {err}"),
    }
}

/// A Wine registry file must start with `WINE REGISTRY Version 2` (a UTF-8
/// BOM and leading whitespace are tolerated). A file without it — e.g. one
/// created from scratch with only our CA section — is rejected wholesale by
/// Wine ("user.reg is not a valid registry file"), so the installed CA never
/// takes effect and the game keeps failing with ERR_CERT_AUTHORITY_INVALID.
fn user_reg_is_valid(bytes: &[u8]) -> bool {
    let decoded = RegText::decode(bytes);
    decoded
        .text
        .trim_start()
        .starts_with("WINE REGISTRY Version 2")
}

/// Run a command with a timeout. `Command::status()` would block forever;
/// poll `try_wait()` instead so a stuck prefix init cannot hang the launcher.
fn run_with_timeout(
    cmd: &mut Command,
    timeout: std::time::Duration,
) -> Result<std::process::ExitStatus> {
    let mut child = cmd.spawn().context("failed to start prefix init command")?;
    let start = std::time::Instant::now();
    loop {
        match child.try_wait().context("failed to wait for prefix init")? {
            Some(status) => return Ok(status),
            None => {
                if start.elapsed() > timeout {
                    let _ = child.kill();
                    let _ = child.wait();
                    bail!("prefix init timed out after {}s", timeout.as_secs());
                }
                std::thread::sleep(std::time::Duration::from_millis(200));
            }
        }
    }
}

/// Initialize a Wine/Proton prefix so it has a valid `user.reg` before we
/// inject the CA. Wine standalone: `wineboot -u`. Proton: `proton run cmd
/// /c exit` (a no-op that forces prefix creation). Fails with a clear error
/// on any problem; never hangs (180s timeout).
fn init_wine_prefix(ctx: &CertInstallContext) -> Result<()> {
    const INIT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(180);
    match ctx.launch_mode {
        LaunchMode::Proton => {
            let proton = proton_runner(ctx.proton_path)?;
            let steam = steam_root(ctx.steam_path, ctx.proton_path)?;
            let prefix = ctx
                .proton_prefix
                .ok_or_else(|| anyhow!("Wine/Proton prefix is required to init the prefix"))?;
            let (compat_data, pfx) = compat_data_and_pfx(prefix);
            let mut cmd = Command::new(&proton);
            cmd.arg("run")
                .arg("cmd")
                .arg("/c")
                .arg("exit")
                .env("STEAM_COMPAT_CLIENT_INSTALL_PATH", steam)
                .env("STEAM_COMPAT_DATA_PATH", compat_data)
                .env("WINEPREFIX", pfx);
            log::info!("Initializing Proton prefix with `proton run cmd /c exit`");
            let status =
                run_with_timeout(&mut cmd, INIT_TIMEOUT).context("failed to init Proton prefix")?;
            if !status.success() {
                bail!("`proton run cmd /c exit` failed with {status}; prefix was not initialized");
            }
            Ok(())
        }
        LaunchMode::Wine => {
            let wineboot = system_wine_program()
                .ok()
                .and_then(|wine| wine.parent().map(|bin| bin.join("wineboot")))
                .filter(|path| path.is_file())
                .or_else(|| find_binary("wineboot"))
                .ok_or_else(|| {
                    anyhow!("wineboot not found; install Wine to initialize the prefix")
                })?;
            let mut cmd = Command::new(&wineboot);
            with_prefix(&mut cmd, ctx.proton_prefix);
            cmd.arg("-u");
            log::info!("Initializing Wine prefix with `wineboot -u`");
            let status =
                run_with_timeout(&mut cmd, INIT_TIMEOUT).context("failed to init Wine prefix")?;
            if !status.success() {
                bail!("`wineboot -u` failed with {status}; prefix was not initialized");
            }
            Ok(())
        }
        LaunchMode::Native => {
            bail!("Certificate installation requires Proton or Wine standalone launch mode on Linux")
        }
    }
}

/// Install CA into the Wine/Proton prefix, NOT the host Linux trust store.
pub fn install_ca(ctx: &CertInstallContext) -> Result<()> {
    let prefix = ctx.proton_prefix.ok_or_else(|| {
        anyhow!("Wine/Proton prefix is required to install the certificate on Linux")
    })?;
    if !prefix.is_dir() {
        bail!("Wine prefix does not exist: {}", prefix.display());
    }
    if ctx.launch_mode == LaunchMode::Native {
        bail!("Certificate installation requires Proton or Wine standalone launch mode on Linux");
    }

    let reg_path = prefix.join("user.reg");
    if !user_reg_is_valid(&fs::read(&reg_path).unwrap_or_default()) {
        // A missing or headerless user.reg is rejected wholesale by Wine
        // ("user.reg is not a valid registry file"), so a CA injected into
        // it would never take effect. Initialize the prefix first so Wine
        // creates a valid registry file, and never write a headerless one.
        log::warn!(
            "user.reg is missing or not a valid Wine registry file; initializing the prefix first"
        );
        if reg_path.exists() {
            let backup = prefix.join("user.reg.invalid.bak");
            match fs::copy(&reg_path, &backup) {
                Ok(_) => log::info!("Backed up invalid user.reg to {}", backup.display()),
                Err(err) => log::warn!("Could not back up invalid user.reg: {err}"),
            }
        }
        init_wine_prefix(ctx)?;
        if !user_reg_is_valid(&fs::read(&reg_path).unwrap_or_default()) {
            bail!(
                "user.reg is still not a valid Wine registry file after prefix init ({}); refusing to write a headerless registry file",
                reg_path.display()
            );
        }
        log::info!("Prefix initialized; user.reg is a valid Wine registry file now");
    }

    stop_wineserver(ctx);

    let original = match fs::read(&reg_path) {
        Ok(bytes) => bytes,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        Err(err) => {
            return Err(err).with_context(|| format!("failed to read {}", reg_path.display()))
        }
    };
    let updated = inject_ca_into_user_reg(&original, ctx.ca_der)?;
    if updated != original {
        fs::write(&reg_path, &updated)
            .with_context(|| format!("failed to write {}", reg_path.display()))?;
    }

    let (thumb, _) = cert_registry_blob(ctx.ca_der)?;
    let written = fs::read(&reg_path)?;
    if !RegText::decode(&written).text.contains(&thumb) {
        bail!(
            "CA thumbprint {thumb} was not found in {} after installation",
            reg_path.display()
        );
    }
    log::info!(
        "Installed CA thumbprint {thumb} into Wine registry {} (Wine certutil is a stub)",
        reg_path.display()
    );
    Ok(())
}

/// Open `wine control` so the player can import the CA manually if needed.
pub fn open_cert_manager(proton_prefix: Option<&Path>, proton_path: Option<&Path>) -> Result<()> {
    let prefix = proton_prefix.ok_or_else(|| anyhow!("No Wine/Proton prefix configured"))?;
    let wine = wine_program(proton_path)?;
    let mut cmd = Command::new(&wine);
    with_prefix(&mut cmd, Some(prefix));
    cmd.arg("control")
        .spawn()
        .context("failed to start Wine cert manager")?;
    Ok(())
}

pub fn capture_proxy_settings() -> Result<ProxySettings> {
    // Environment proxies are inherited by children only; nothing global to restore.
    Ok(ProxySettings::default())
}

pub fn apply_proxy(_addr: SocketAddr) -> Result<()> {
    Ok(())
}

pub fn restore_proxy(_previous: &ProxySettings) -> Result<()> {
    Ok(())
}

// ---------------------------------------------------------------------------
// Wine prefix registry proxy injection (user.reg)
// ---------------------------------------------------------------------------

#[derive(Clone, Default)]
struct ProxyRegValues {
    enable: Option<String>,
    server: Option<String>,
    override_list: Option<String>,
}

impl ProxyRegValues {
    fn private(port: u16) -> Self {
        Self {
            enable: Some("dword:00000001".to_string()),
            server: Some(format!("\"127.0.0.1:{port}\"")),
            override_list: Some("\"<local>\"".to_string()),
        }
    }

    fn get(&self, key: &str) -> Option<&str> {
        match key {
            "ProxyEnable" => self.enable.as_deref(),
            "ProxyServer" => self.server.as_deref(),
            "ProxyOverride" => self.override_list.as_deref(),
            _ => None,
        }
    }

    fn set(&mut self, key: &str, value: String) {
        match key {
            "ProxyEnable" => self.enable = Some(value),
            "ProxyServer" => self.server = Some(value),
            "ProxyOverride" => self.override_list = Some(value),
            _ => {}
        }
    }

    fn has_any(&self) -> bool {
        self.enable.is_some() || self.server.is_some() || self.override_list.is_some()
    }
}

struct RegText {
    utf16: bool,
    bom: bool,
    text: String,
}

impl RegText {
    fn decode(bytes: &[u8]) -> Self {
        if bytes.starts_with(&[0xff, 0xfe]) {
            let units: Vec<u16> = bytes[2..]
                .chunks_exact(2)
                .map(|chunk| u16::from_le_bytes([chunk[0], chunk[1]]))
                .collect();
            Self {
                utf16: true,
                bom: true,
                text: String::from_utf16_lossy(&units),
            }
        } else {
            let bom = bytes.starts_with(&[0xef, 0xbb, 0xbf]);
            let body = if bom { &bytes[3..] } else { bytes };
            Self {
                utf16: false,
                bom,
                text: String::from_utf8_lossy(body).into_owned(),
            }
        }
    }

    fn encode(&self, text: &str) -> Vec<u8> {
        if self.utf16 {
            let mut out = vec![0xff, 0xfe];
            for unit in text.encode_utf16() {
                out.extend_from_slice(&unit.to_le_bytes());
            }
            out
        } else {
            let mut out = Vec::new();
            if self.bom {
                out.extend_from_slice(&[0xef, 0xbb, 0xbf]);
            }
            out.extend_from_slice(text.as_bytes());
            out
        }
    }
}

fn is_section_line(line: &str) -> bool {
    line.trim().eq_ignore_ascii_case(INTERNET_SETTINGS_SECTION)
}

fn is_any_section(line: &str) -> bool {
    line.trim_start().starts_with('[')
}

fn classify_key(line: &str) -> Option<(&'static str, String)> {
    let line = line.trim_start();
    for key in PROXY_KEYS {
        let prefix = format!("\"{key}\"=");
        if line.len() >= prefix.len() && line[..prefix.len()].eq_ignore_ascii_case(&prefix) {
            let value = line[prefix.len()..].trim().to_string();
            return Some((key, value));
        }
    }
    None
}

fn parse_proxy_values(original: &[u8]) -> (ProxyRegValues, bool) {
    let decoded = RegText::decode(original);
    let mut values = ProxyRegValues::default();
    let mut section_existed = false;
    let mut in_section = false;

    for line in decoded.text.lines() {
        if is_any_section(line) {
            in_section = is_section_line(line);
            if in_section {
                section_existed = true;
            }
            continue;
        }
        if in_section {
            if let Some((key, value)) = classify_key(line) {
                values.set(key, value);
            }
        }
    }
    (values, section_existed)
}

/// Replace only the proxy keys inside the Internet Settings section. Existing
/// Wine data (including imported certificates) is preserved.
fn rewrite_proxy_values(
    original: &[u8],
    desired: &ProxyRegValues,
    remove_empty_section: bool,
) -> Vec<u8> {
    let decoded = RegText::decode(original);
    let eol = if decoded.text.contains("\r\n") {
        "\r\n"
    } else {
        "\n"
    };
    let trailing_newline = decoded.text.ends_with('\n');
    let mut lines: Vec<String> = decoded.text.lines().map(str::to_string).collect();

    let section_index = match lines.iter().position(|line| is_section_line(line)) {
        Some(index) => Some(index),
        None if desired.has_any() => {
            if lines.last().map(|line| !line.is_empty()).unwrap_or(false) {
                lines.push(String::new());
            }
            lines.push(INTERNET_SETTINGS_SECTION.to_string());
            Some(lines.len() - 1)
        }
        None => return original.to_vec(),
    };
    let start = section_index.expect("section index is initialized above");

    let mut end = lines.len();
    for index in start + 1..lines.len() {
        if is_any_section(&lines[index]) {
            end = index;
            break;
        }
    }

    let mut body = Vec::new();
    let mut seen = ProxyRegValues::default();
    for line in &lines[start + 1..end] {
        if let Some((key, _)) = classify_key(line) {
            if let Some(value) = desired.get(key) {
                body.push(format!("\"{key}\"={value}"));
                seen.set(key, value.to_string());
            } else {
                // Mark as handled, but drop the line so the old value is cleared.
                seen.set(key, String::new());
            }
            continue;
        }
        body.push(line.clone());
    }

    for key in PROXY_KEYS {
        if let Some(value) = desired.get(key) {
            if seen.get(key).is_none() {
                body.push(format!("\"{key}\"={value}"));
            }
        }
    }

    let keep_section = desired.has_any() || !body.is_empty() || !remove_empty_section;
    let mut output = lines[..start].to_vec();
    if keep_section {
        output.push(INTERNET_SETTINGS_SECTION.to_string());
        output.extend(body);
    }
    output.extend_from_slice(&lines[end..]);

    let mut text = output.join(eol);
    if trailing_newline {
        text.push_str(eol);
    }
    decoded.encode(&text)
}

/// Patch `<prefix>/user.reg` and return a closure that restores only the
/// previous proxy values when the game exits.
pub fn install_session_extras(
    addr: SocketAddr,
    proton_prefix: Option<&Path>,
) -> Result<Option<RestoreFn>> {
    let Some(prefix) = proton_prefix else {
        return Ok(None);
    };
    if !prefix.is_dir() {
        log::warn!(
            "Wine prefix {} does not exist; skipping user.reg proxy injection",
            prefix.display()
        );
        return Ok(None);
    }

    let reg_path = prefix.join("user.reg");
    let original = match fs::read(&reg_path) {
        Ok(bytes) => bytes,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        Err(err) => {
            return Err(err).with_context(|| format!("failed to read {}", reg_path.display()))
        }
    };

    let (previous, section_existed) = parse_proxy_values(&original);
    let desired = ProxyRegValues::private(addr.port());
    let updated = rewrite_proxy_values(&original, &desired, false);
    if updated != original {
        fs::write(&reg_path, &updated)
            .with_context(|| format!("failed to write {}", reg_path.display()))?;
    }
    log::info!(
        "Injected proxy into Wine prefix registry: {}",
        reg_path.display()
    );

    Ok(Some(Box::new(move || {
        let current = match fs::read(&reg_path) {
            Ok(bytes) => bytes,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Vec::new(),
            Err(err) => {
                return Err(err).with_context(|| format!("failed to read {}", reg_path.display()))
            }
        };
        let restored = rewrite_proxy_values(&current, &previous, !section_existed);
        if restored != current {
            fs::write(&reg_path, &restored)
                .with_context(|| format!("failed to restore {}", reg_path.display()))?;
        }
        log::info!("Restored Wine prefix registry: {}", reg_path.display());
        Ok(())
    })))
}

/// Reset a leftover launcher proxy in the Wine prefix registry to off.
/// Only touches the prefix when the current proxy is a loopback proxy
/// (i.e. ours); a foreign proxy is left alone. The CA section is untouched.
pub fn reset_proxy_to_official(proton_prefix: Option<&Path>) -> Result<()> {
    let Some(prefix) = proton_prefix else {
        return Ok(());
    };
    if !prefix.is_dir() {
        return Ok(());
    }
    let reg_path = prefix.join("user.reg");
    let current = match fs::read(&reg_path) {
        Ok(bytes) => bytes,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(err) => {
            return Err(err).with_context(|| format!("failed to read {}", reg_path.display()));
        }
    };
    let (values, section_existed) = parse_proxy_values(&current);
    if !section_existed {
        return Ok(());
    }
    let is_loopback = values.enable.as_deref() == Some("dword:00000001")
        && values.server.as_deref().is_some_and(|server| {
            let server = server.trim_matches('"');
            server.starts_with("127.0.0.1:") || server.starts_with("localhost:")
        });
    if !is_loopback {
        return Ok(());
    }
    let off = ProxyRegValues {
        enable: Some("dword:00000000".to_string()),
        server: None,
        override_list: None,
    };
    let restored = rewrite_proxy_values(&current, &off, true);
    if restored != current {
        fs::write(&reg_path, &restored)
            .with_context(|| format!("failed to restore {}", reg_path.display()))?;
        log::info!("Reset Wine prefix proxy to official: {}", reg_path.display());
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Game launch
// ---------------------------------------------------------------------------

/// Normalize a user-provided prefix into `(STEAM_COMPAT_DATA_PATH, WINEPREFIX)`.
///
/// Proton appends `/pfx` to STEAM_COMPAT_DATA_PATH itself, so a path ending in
/// `/pfx` must be stripped before being passed as STEAM_COMPAT_DATA_PATH.
fn compat_data_and_pfx(prefix: &Path) -> (PathBuf, PathBuf) {
    let ends_with_pfx = prefix
        .file_name()
        .and_then(|name| name.to_str())
        .map(|name| name.eq_ignore_ascii_case("pfx"))
        .unwrap_or(false);

    if ends_with_pfx {
        let compat_data = prefix.parent().unwrap_or(prefix).to_path_buf();
        (compat_data, prefix.to_path_buf())
    } else {
        (prefix.to_path_buf(), prefix.join("pfx"))
    }
}

fn steam_install_path(ctx: &GameLaunchContext) -> Result<PathBuf> {
    steam_root(ctx.steam_path, ctx.proton_path)
}

pub fn build_game_command(ctx: &GameLaunchContext) -> Result<Command> {
    let mut cmd = match ctx.launch_mode {
        LaunchMode::Proton => {
            let prefix = ctx
                .proton_prefix
                .ok_or_else(|| anyhow!("Wine/Proton prefix is required for Proton mode"))?;
            let game = match ctx.game_path {
                Some(path) => path.to_path_buf(),
                None => detect_game_exe()
                    .ok_or_else(|| anyhow!("Select OverField.exe for Proton mode"))?,
            };
            if !game.is_file() {
                bail!("Game executable not found: {}", game.display());
            }

            let proton = proton_runner(ctx.proton_path)?;
            let steam = steam_install_path(ctx)?;
            let (compat_data, pfx) = compat_data_and_pfx(prefix);

            let mut command = Command::new(&proton);
            command
                .arg("run")
                .arg(&game)
                .env("STEAM_COMPAT_CLIENT_INSTALL_PATH", steam)
                .env("STEAM_COMPAT_DATA_PATH", compat_data)
                .env("WINEPREFIX", pfx);
            if let Some(parent) = game.parent() {
                command.current_dir(parent);
            }
            command
        }
        LaunchMode::Wine => {
            let prefix = ctx
                .proton_prefix
                .ok_or_else(|| anyhow!("Wine prefix is required for Wine launch mode"))?;
            let game = match ctx.game_path {
                Some(path) => path.to_path_buf(),
                None => detect_game_exe()
                    .ok_or_else(|| anyhow!("Select the Windows game executable for Wine mode"))?,
            };
            let wine = wine_program(ctx.proton_path)?;
            let mut command = Command::new(wine);
            command.env("WINEPREFIX", prefix).arg(game);
            command
        }
        LaunchMode::Native => {
            let game = ctx
                .game_path
                .ok_or_else(|| anyhow!("Select the game executable"))?;
            Command::new(game)
        }
    };

    if let Some(port) = ctx.proxy_port {
        for (key, value) in proxy_env(port) {
            cmd.env(key, OsString::from(value));
        }
        let arg = proxy_server_arg(port);
        log::info!("Injecting WebView proxy switch: {arg}");
        cmd.arg(arg);
    }
    Ok(cmd)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::ffi::OsStr;

    #[test]
    fn normalizes_pfx_path_for_compat_data() {
        let pfx = Path::new("/home/user/.local/share/Steam/steamapps/compatdata/3879660/pfx");
        let (compat_data, wine_prefix) = compat_data_and_pfx(pfx);
        assert_eq!(
            compat_data,
            Path::new("/home/user/.local/share/Steam/steamapps/compatdata/3879660")
        );
        assert_eq!(wine_prefix, pfx);

        let compat_dir = Path::new("/home/user/.local/share/Steam/steamapps/compatdata/3879660");
        let (compat_data, wine_prefix) = compat_data_and_pfx(compat_dir);
        assert_eq!(compat_data, compat_dir);
        assert_eq!(wine_prefix, compat_dir.join("pfx"));
    }

    #[test]
    fn registry_blob_contains_sha1_and_cert_properties() {
        let der = b"dummy DER payload";
        let (thumb, blob) = cert_registry_blob(der).unwrap();
        assert_eq!(thumb.len(), 40);
        assert_eq!(thumb, thumb.to_uppercase());

        let expected_hash = digest::digest(&digest::SHA1_FOR_LEGACY_USE_ONLY, der);
        let mut expected = Vec::new();
        push_cert_prop(&mut expected, CERT_SHA1_HASH_PROP_ID, expected_hash.as_ref());
        push_cert_prop(&mut expected, CERT_CERT_PROP_ID, der);
        assert_eq!(blob, expected);
    }

    #[test]
    fn user_reg_header_check() {
        assert!(user_reg_is_valid(
            b"WINE REGISTRY Version 2\n;; All keys relative to \\\\User\\\\S-1-5-21-0-0-0-1000\n\n[Software\\\\Foo]\n"
        ));
        assert!(user_reg_is_valid(b"\xef\xbb\xbfWINE REGISTRY Version 2\n"));
        assert!(!user_reg_is_valid(b""));
        assert!(!user_reg_is_valid(
            b"[Software\\\\Microsoft\\\\SystemCertificates\\\\Root\\\\Certificates\\\\AABBCC]\n\"Blob\"=hex:00\n"
        ));
    }

    #[test]
    fn ca_inject_preserves_wine_header() {
        let original: &[u8] = b"WINE REGISTRY Version 2\n;; All keys relative to \\\\User\\\\S-1-5-21-0-0-0-1000\n\n[Software\\\\Foo]\n\"Bar\"=\"baz\"\n";
        let updated = inject_ca_into_user_reg(original, b"dummy DER payload").unwrap();
        let text = String::from_utf8(updated).unwrap();
        assert!(text.starts_with("WINE REGISTRY Version 2"));
        assert!(user_reg_is_valid(text.as_bytes()));
        assert!(text.contains("\"Bar\"=\"baz\""));
    }

    #[test]
    fn ca_inject_refuses_empty_registry() {
        assert!(inject_ca_into_user_reg(b"", b"dummy DER payload").is_err());
    }

    #[test]
    fn injects_ca_section_into_user_reg_preserving_other_values() {
        let original: &[u8] = br#"WINE_REGISTRY_HEADER 1

[Software\\Microsoft\\Windows\\CurrentVersion\\Explorer]
"Foo"="bar"
"#;
        let der = b"dummy DER payload";
        let (thumb, blob) = cert_registry_blob(der).unwrap();
        let updated = inject_ca_into_user_reg(original, der).unwrap();
        let text = String::from_utf8(updated).unwrap();

        assert!(text.contains("\"Foo\"=\"bar\""));
        assert!(text.contains(&format!("Root\\\\Certificates\\\\{thumb}]")));
        assert!(text.contains(&format!("\"Blob\"={}", reg_hex_value(&blob))));

        let second = inject_ca_into_user_reg(text.as_bytes(), der).unwrap();
        assert_eq!(
            String::from_utf8(second).unwrap().matches(&thumb).count(),
            1,
            "repeated installs must not duplicate the CA subkey"
        );
    }

    #[test]
    fn injects_and_restores_user_reg_proxy_values() {
        let original: &[u8] = br#"WINE_REGISTRY_HEADER 1

[Software\\Microsoft\\Windows\\CurrentVersion\\Explorer]
"Foo"="bar"
"#;

        let (previous, section_existed) = parse_proxy_values(original);
        assert!(!section_existed);

        let desired = ProxyRegValues::private(8080);
        let updated = rewrite_proxy_values(original, &desired, false);
        let updated_text = String::from_utf8(updated.clone()).unwrap();
        assert!(updated_text.contains(INTERNET_SETTINGS_SECTION));
        assert!(updated_text.contains("\"ProxyEnable\"=dword:00000001"));
        assert!(updated_text.contains("\"ProxyServer\"=\"127.0.0.1:8080\""));
        assert!(updated_text.contains("\"ProxyOverride\"=\"<local>\""));
        assert!(updated_text.contains("\"Foo\"=\"bar\""));

        let (current, _) = parse_proxy_values(&updated);
        assert_eq!(current.enable.as_deref(), Some("dword:00000001"));
        assert_eq!(current.server.as_deref(), Some("\"127.0.0.1:8080\""));

        let restored = rewrite_proxy_values(&updated, &previous, !section_existed);
        let restored_text = String::from_utf8(restored).unwrap();
        assert!(!restored_text.contains(INTERNET_SETTINGS_SECTION));
        assert!(restored_text.contains("\"Foo\"=\"bar\""));
    }

    #[test]
    fn preserves_existing_proxy_values_for_restore() {
        let original: &[u8] = br#"[Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings]
"ProxyEnable"=dword:00000000
"ProxyServer"="10.0.0.1:3128"
"#;

        let (previous, section_existed) = parse_proxy_values(original);
        assert!(section_existed);
        assert_eq!(previous.enable.as_deref(), Some("dword:00000000"));
        assert_eq!(previous.server.as_deref(), Some("\"10.0.0.1:3128\""));

        let updated = rewrite_proxy_values(original, &ProxyRegValues::private(8080), false);
        let restored = rewrite_proxy_values(&updated, &previous, !section_existed);
        assert_eq!(restored, original);
    }

    #[test]
    fn game_command_injects_webview_proxy_switch() {
        let base = std::env::temp_dir().join(format!("ofps-game-test-{}", std::process::id()));
        fs::create_dir_all(&base).unwrap();
        let game = base.join("OverField.exe");
        fs::write(&game, "#!/bin/sh\n").unwrap();

        let ctx = GameLaunchContext {
            game_path: Some(&game),
            proxy_port: Some(8080),
            proton_prefix: None,
            proton_path: None,
            steam_path: None,
            launch_mode: LaunchMode::Native,
        };
        let cmd = build_game_command(&ctx).unwrap();

        let args: Vec<OsString> = cmd.get_args().map(OsString::from).collect();
        assert_eq!(
            args,
            vec![OsString::from("--proxy-server=http://127.0.0.1:8080")]
        );

        let envs: HashMap<&OsStr, Option<&OsStr>> = cmd.get_envs().collect();
        assert_eq!(
            envs[OsStr::new("HTTPS_PROXY")],
            Some(OsStr::new("http://127.0.0.1:8080"))
        );
        assert_eq!(
            envs[OsStr::new("HTTP_PROXY")],
            Some(OsStr::new("http://127.0.0.1:8080"))
        );

        fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn reset_turns_off_a_leftover_loopback_proxy() {
        let prefix =
            std::env::temp_dir().join(format!("ofps-reset-test-{}", std::process::id()));
        // Build the registry the same way the installer does, so the section
        // header matches the format the parser recognises.
        let base = b"[Other]\n\"Foo\"=\"bar\"\n";
        let installed = rewrite_proxy_values(base, &ProxyRegValues::private(8080), false);
        let installed_text = String::from_utf8(installed.clone()).unwrap();
        assert!(installed_text.contains("\"ProxyEnable\"=dword:00000001"));
        assert!(installed_text.contains("\"ProxyServer\"=\"127.0.0.1:8080\""));
        fs::create_dir_all(&prefix).unwrap();
        fs::write(prefix.join("user.reg"), installed).unwrap();

        reset_proxy_to_official(Some(&prefix)).unwrap();
        let text = fs::read_to_string(prefix.join("user.reg")).unwrap();
        assert!(text.contains("\"ProxyEnable\"=dword:00000000"));
        assert!(!text.contains("127.0.0.1:8080"));
        assert!(!text.contains("ProxyServer"));
        assert!(text.contains("\"Foo\"=\"bar\""));
        // A second call is a no-op.
        reset_proxy_to_official(Some(&prefix)).unwrap();
        assert_eq!(fs::read_to_string(prefix.join("user.reg")).unwrap(), text);
        fs::remove_dir_all(&prefix).unwrap();
    }

    #[test]
    fn reset_leaves_a_foreign_proxy_alone() {
        let prefix = std::env::temp_dir().join(format!(
            "ofps-reset-foreign-test-{}",
            std::process::id()
        ));
        // The section header comes from the same constant the parser uses.
        let original = format!(
            "{section}\n\"ProxyEnable\"=dword:00000001\n\"ProxyServer\"=\"10.0.0.1:3128\"\n",
            section = INTERNET_SETTINGS_SECTION
        );
        fs::create_dir_all(&prefix).unwrap();
        fs::write(prefix.join("user.reg"), &original).unwrap();
        reset_proxy_to_official(Some(&prefix)).unwrap();
        assert_eq!(
            fs::read_to_string(prefix.join("user.reg")).unwrap(),
            original
        );
        fs::remove_dir_all(&prefix).unwrap();
    }

    #[test]
    fn reset_is_a_noop_without_a_prefix_or_registry() {
        reset_proxy_to_official(None).unwrap();
        let missing = std::env::temp_dir().join(format!(
            "ofps-reset-missing-{}",
            std::process::id()
        ));
        reset_proxy_to_official(Some(&missing)).unwrap();
    }
}


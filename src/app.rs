use crate::cert::LocalCa;
use crate::config::{Config, LaunchMode, PlayTarget, ServerMode};
use crate::i18n::{labels, Labels, Locale};
use crate::local_server::{detect, RunningLocalServer};
use crate::login;
use crate::platform::{
    build_game_command, install_ca, open_cert_manager, CertInstallContext, GameLaunchContext,
    ProxyGuard,
};
#[cfg(target_os = "linux")]
use crate::platform::{
    detect_game_exe, detect_proton_binary, detect_proton_prefix, detect_steam_install_path,
};
use crate::proxy::{LoginCreds, RunningProxy, SharedLoginCreds};
use crate::servers::{self, ServerEntry, ServerSource};
use crate::style;
use anyhow::{anyhow, Context, Result};
use egui::{Color32, CornerRadius, Margin, RichText, Shadow, Stroke, TextureHandle};
use std::collections::{HashMap, VecDeque};

use std::path::PathBuf;
use std::process::{Child, Command};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
enum Tab {
    #[default]
    Play,
    Servers,
    Settings,
}

struct GameExit {
    code: Option<i32>,
    message: String,
}

struct RemoteFetchResult {
    entries: Result<Vec<ServerEntry>, String>,
}

/// Launch inputs held while the pre-flight auth runs in a background
/// thread. Consumed by `launch_after_preflight()` once the server has
/// accepted the credentials.
#[derive(Debug)]
struct PendingLaunch {
    username: String,
    server_host: String,
    server_port: u16,
    private: bool,
}

/// Progress reports from the pre-flight thread, delivered through a
/// channel and picked up by `poll_background()` each frame.
#[derive(Debug)]
enum PreflightUpdate {
    /// The server said "busy" (or the request timed out); the thread is
    /// backing off and will try again. `retry` is 1-based, `total` is the
    /// number of retries the policy allows.
    Retrying { retry: u32, total: u32 },
    /// The pre-flight finished: `Ok` means the credentials are accepted,
    /// `Err` carries the message to show in the login card.
    Done(Result<(), String>),
}

/// Retry policy for the pre-flight login/register check. `backoffs[i]` is
/// the sleep before retry `i + 1`, so the number of retries is
/// `backoffs.len()`.
struct PreflightPolicy {
    backoffs: [Duration; 3],
    total_budget: Duration,
    request_timeout: Duration,
}

impl PreflightPolicy {
    /// Production policy: up to 3 retries, backoff 1s / 2s / 4s, a 30s
    /// total budget, and 12s per request. The 12s request timeout is
    /// longer than the server's token-bucket wait (10s) so the launcher
    /// receives the server's fail-fast "busy" reply instead of timing
    /// out first while the server is still waiting for a token.
    fn standard() -> Self {
        Self {
            backoffs: [
                Duration::from_secs(1),
                Duration::from_secs(2),
                Duration::from_secs(4),
            ],
            total_budget: Duration::from_secs(30),
            request_timeout: Duration::from_secs(12),
        }
    }
}

/// The server's fail-fast reply when its login token bucket is empty.
/// Matched exactly: any other failure message is a definite answer
/// (wrong password, unknown user, taken username) and is not retried.
const SERVER_BUSY_MSG: &str = "Server is busy. Please try again.";

struct PingResult {
    server_id: String,
    online: bool,
    latency_ms: Option<u64>,
}

#[derive(Default)]
struct ServerForm {
    open: bool,
    edit_id: Option<String>,
    name: String,
    address: String,
    description: String,
    region: String,
}

/// Login vs Register mode of the login card. Register creates the
/// account on the server at PLAY time (pre-flight); Login only verifies it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LoginMode {
    Login,
    Register,
}

pub struct LauncherApp {
    config: Config,
    data_dir: PathBuf,
    ca: Option<LocalCa>,
    background: Option<TextureHandle>,
    tab: Tab,

    proxy: Option<RunningProxy>,
    proxy_guard: Option<ProxyGuard>,
    child: Option<Arc<Mutex<Option<Child>>>>,
    stop_flag: Option<Arc<AtomicBool>>,
    exit_rx: Option<Receiver<GameExit>>,

    local_server: Option<RunningLocalServer>,
    local_server_status: String,

    status: String,
    cert_note: String,
    logs: VecDeque<String>,
    launching: bool,

    server_status: HashMap<String, bool>,
    server_latency: HashMap<String, u64>,
    last_check: Instant,
    ping_rx: Option<Receiver<PingResult>>,
    ping_inflight: bool,

    remote_fetch_rx: Option<Receiver<RemoteFetchResult>>,
    remote_fetching: bool,

    server_form: ServerForm,
    settings_server_addr: String,
    settings_server_sync: Option<String>,
    server_search: String,

    show_setup: bool,
    advanced: bool,
    login_username: String,
    /// Session password. Memory-only; never written to config.toml.
    login_password: String,
    /// Register password confirmation. Memory-only; cleared with login_password.
    login_password2: String,
    remember_login: bool,
    login_mode: LoginMode,
    logged_in: bool,
    /// Last pre-flight failure, shown in red in the login card. Empty means none.
    login_error: String,
    /// Credentials shared with the running proxy. The UI rewrites these on
    /// every frame, so edits apply to the next oauth page load live.
    login_creds: Option<SharedLoginCreds>,
    /// Pre-flight auth running in a background thread (private PLAY
    /// only). The thread reports retries and the final result here;
    /// `poll_background()` picks them up each frame so the retry status
    /// is visible while the UI stays responsive.
    preflight_rx: Option<Receiver<PreflightUpdate>>,
    /// Launch inputs held while the pre-flight runs.
    pending_launch: Option<PendingLaunch>,
}

impl LauncherApp {
    pub fn new(cc: &eframe::CreationContext<'_>) -> Self {
        cc.egui_ctx.set_visuals(style::visuals());

        let config = Config::load_or_create().unwrap_or_else(|err| {
            log::error!("config load failed: {err:#}");
            Config::default()
        });
        let data_dir = Config::data_dir();
        let ca = match LocalCa::load_or_create(&data_dir) {
            Ok(ca) => Some(ca),
            Err(err) => {
                log::error!("CA init failed: {err:#}");
                None
            }
        };
        let background = style::load_background(&cc.egui_ctx, config.custom_background());

        let login_username = config.saved_username.clone().unwrap_or_default();
        let remember_login = config.remember_login;
        let login_password = if remember_login && !login_username.is_empty() {
            login::load_remembered(&login_username).unwrap_or_default()
        } else {
            String::new()
        };

        let needs_setup = config.game_path.is_none()
            || (cfg!(target_os = "linux")
                && config.launch_mode == LaunchMode::Proton
                && config.proton_prefix.is_none());
        let advanced = config.show_advanced;

        let mut app = Self {
            config,
            data_dir,
            ca,
            background,
            tab: Tab::Play,
            proxy: None,
            proxy_guard: None,
            child: None,
            stop_flag: None,
            exit_rx: None,
            local_server: None,
            local_server_status: String::new(),
            status: String::new(),
            cert_note: String::new(),
            logs: VecDeque::with_capacity(500),
            launching: false,
            server_status: HashMap::new(),
            server_latency: HashMap::new(),
            last_check: Instant::now() - Duration::from_secs(10),
            ping_rx: None,
            ping_inflight: false,
            remote_fetch_rx: None,
            remote_fetching: false,
            server_form: ServerForm::default(),
            settings_server_addr: String::new(),
            settings_server_sync: None,
            server_search: String::new(),
            show_setup: needs_setup,
            advanced,
            login_username,
            login_password,
            login_password2: String::new(),
            remember_login,
            login_mode: LoginMode::Login,
            logged_in: false,
            login_error: String::new(),
            login_creds: None,
            preflight_rx: None,
            pending_launch: None,
        };
        let ready = labels(app.config.locale).status_ready.to_string();
        app.status = ready;
        app.log("Launcher ready");
        app
    }

    fn t(&self) -> Labels {
        labels(self.config.locale)
    }

    fn log(&mut self, msg: impl Into<String>) {
        let line = msg.into();
        log::info!("{line}");
        self.logs.push_back(line);
        while self.logs.len() > 500 {
            self.logs.pop_front();
        }
    }

    fn is_playing(&self) -> bool {
        self.child.is_some()
    }

    fn all_servers(&self) -> Vec<ServerEntry> {
        servers::merge(&self.config.manual_servers, &self.config.remote_servers)
    }

    fn selected_server(&self) -> Option<ServerEntry> {
        let id = match &self.config.play_target {
            PlayTarget::Server(id) => id.clone(),
            _ => return None,
        };
        self.all_servers().into_iter().find(|s| s.id == id)
    }

    fn selected_target_label(&self) -> String {
        match &self.config.play_target {
            PlayTarget::Offline => self.t().offline.to_string(),
            PlayTarget::Official => self.t().official.to_string(),
            PlayTarget::Server(_) => self
                .selected_server()
                .map(|s| format!("{} ({})", s.name, s.address()))
                .unwrap_or_else(|| self.t().no_server.to_string()),
        }
    }

    fn save_config(&mut self) {
        self.config.show_advanced = self.advanced;
        if let Err(err) = self.config.save() {
            self.log(format!("save config failed: {err:#}"));
        }
    }

    fn trigger_ping(&mut self) {
        if self.ping_inflight {
            return;
        }
        let servers = self.all_servers();
        let local_port = self.config.local_server_port;
        let (tx, rx): (Sender<PingResult>, Receiver<PingResult>) = mpsc::channel();
        self.ping_inflight = true;
        self.ping_rx = Some(rx);
        std::thread::spawn(move || {
            for server in servers {
                let latency = servers::ping_ms(&server.host, server.port);
                let _ = tx.send(PingResult {
                    server_id: server.id,
                    online: latency.is_some(),
                    latency_ms: latency.map(|ms| ms as u64),
                });
            }
            // The Offline target has no entry in all_servers(): ping the
            // local server port under the synthetic id "offline-local" so
            // the status pill can show its latency too.
            let local_latency = servers::ping_ms("127.0.0.1", local_port);
            let _ = tx.send(PingResult {
                server_id: "offline-local".to_string(),
                online: local_latency.is_some(),
                latency_ms: local_latency.map(|ms| ms as u64),
            });
        });
    }

    fn poll_background(&mut self) {
        if let Some(rx) = &self.exit_rx {
            if let Ok(exit) = rx.try_recv() {
                self.handle_game_exit(exit);
            }
        }

        if let Some(local) = &self.local_server {
            while let Ok(line) = local.log_rx.try_recv() {
                self.logs.push_back(format!("[server] {line}"));
                while self.logs.len() > 500 {
                    self.logs.pop_front();
                }
            }
            if let Ok(exit) = local.exit_rx.try_recv() {
                let msg = match exit.code {
                    Some(code) => format!("{} (exit {code})", self.t().server_exited),
                    None => self.t().server_exited.to_string(),
                };
                self.log(msg.clone());
                self.local_server_status = msg;
                self.local_server = None;
            }
        }

        if self.last_check.elapsed() > Duration::from_secs(4) {
            self.trigger_ping();
            self.last_check = Instant::now();
        }
        if let Some(rx) = &self.ping_rx {
            let mut done = false;
            loop {
                match rx.try_recv() {
                    Ok(ping) => {
                        self.server_status.insert(ping.server_id.clone(), ping.online);
                        match ping.latency_ms {
                            Some(ms) => {
                                self.server_latency.insert(ping.server_id, ms);
                            }
                            None => {
                                self.server_latency.remove(&ping.server_id);
                            }
                        }
                    }
                    Err(mpsc::TryRecvError::Empty) => break,
                    Err(mpsc::TryRecvError::Disconnected) => {
                        done = true;
                        break;
                    }
                }
            }
            if done {
                self.ping_rx = None;
                self.ping_inflight = false;
            }
        }

        if let Some(rx) = &self.remote_fetch_rx {
            match rx.try_recv() {
                Ok(result) => {
                    self.remote_fetching = false;
                    self.remote_fetch_rx = None;
                    match result.entries {
                        Ok(entries) => {
                            self.log(format!("Remote server list: {} entries", entries.len()));
                            self.config.remote_servers = entries;
                            self.save_config();
                        }
                        Err(err) => {
                            let msg = format!("{}: {err}", self.t().err_fetch);
                            self.status = msg.clone();
                            self.log(msg);
                        }
                    }
                }
                Err(mpsc::TryRecvError::Empty) => {}
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.remote_fetching = false;
                    self.remote_fetch_rx = None;
                }
            }
        }

        // Pre-flight auth runs in a background thread; pick up its retry
        // progress and final result each frame.
        if let Some(rx) = &self.preflight_rx {
            match rx.try_recv() {
                Ok(PreflightUpdate::Retrying { retry, total }) => {
                    let msg = self
                        .t()
                        .login_retrying
                        .replacen("{retry}", &retry.to_string(), 1)
                        .replacen("{total}", &total.to_string(), 1);
                    self.status = msg.clone();
                    self.log(msg);
                }
                Ok(PreflightUpdate::Done(result)) => {
                    self.preflight_rx = None;
                    match result {
                        Ok(()) => {
                            self.login_error.clear();
                            self.logged_in = true;
                            if let Some(pending) = self.pending_launch.take() {
                                if let Err(err) = self.launch_after_preflight(pending) {
                                    let msg = format!("{}: {err:#}", self.t().launch_failed);
                                    self.status = msg.clone();
                                    self.log(msg);
                                    self.cleanup_session();
                                }
                            }
                            self.launching = false;
                        }
                        Err(msg) => {
                            self.pending_launch = None;
                            self.login_error = msg;
                            self.status = self.t().status_ready.to_string();
                            self.launching = false;
                        }
                    }
                }
                Err(mpsc::TryRecvError::Empty) => {}
                Err(mpsc::TryRecvError::Disconnected) => {
                    // The pre-flight thread died without a result.
                    self.preflight_rx = None;
                    self.pending_launch = None;
                    self.login_error = self.t().login_unreachable.to_string();
                    self.status = self.t().status_ready.to_string();
                    self.launching = false;
                }
            }
        }
    }

    fn fetch_remote_servers(&mut self) {
        let Some(url) = self.config.remote_servers_url.clone().filter(|u| !u.trim().is_empty()) else {
            return;
        };
        if self.remote_fetching {
            return;
        }
        self.remote_fetching = true;
        let (tx, rx) = mpsc::channel();
        self.remote_fetch_rx = Some(rx);
        std::thread::spawn(move || {
            let entries = servers::fetch_remote(&url);
            let _ = tx.send(RemoteFetchResult { entries });
        });
    }

    fn ensure_local_server(&mut self) -> Result<()> {
        if self.local_server.is_some() {
            return Ok(());
        }
        let kind = detect(self.config.repo_path(), self.config.local_server_exe())
            .ok_or_else(|| anyhow!(self.t().err_repo_missing))?;
        self.log(format!("Starting local server: {}", kind.describe()));
        let running = RunningLocalServer::start(&kind)?;
        self.local_server_status = self.t().server_starting.to_string();
        self.local_server = Some(running);

        // Wait briefly for port to open so the game does not connect too early.
        let deadline = Instant::now() + Duration::from_secs(12);
        while Instant::now() < deadline {
            if servers::ping("127.0.0.1", self.config.local_server_port) {
                self.local_server_status = self.t().server_running.to_string();
                self.log("Local server is accepting connections");
                return Ok(());
            }
            std::thread::sleep(Duration::from_millis(250));
        }
        self.log("Local server started but port not ready yet; continuing");
        Ok(())
    }

    fn play(&mut self) {
        if self.launching || self.is_playing() {
            return;
        }
        self.launching = true;
        self.status = self.t().starting.to_string();
        if let Err(err) = self.start_session() {
            let msg = format!("{}: {err:#}", self.t().launch_failed);
            self.status = msg.clone();
            self.log(msg);
            self.cleanup_session();
            self.launching = false;
        } else if self.preflight_rx.is_none() {
            // No background pre-flight was started (official mode, or the
            // launch was refused before any server call): the launch is
            // done. A pending pre-flight keeps `launching` set until
            // poll_background() resolves it, so PLAY cannot be pressed
            // twice while the server is being retried.
            self.launching = false;
        }
    }

    fn target_server(&self) -> (ServerMode, String, u16) {
        match &self.config.play_target {
            PlayTarget::Official => (ServerMode::Official, String::new(), 0),
            PlayTarget::Offline => (
                ServerMode::Private,
                "127.0.0.1".into(),
                self.config.local_server_port,
            ),
            PlayTarget::Server(id) => {
                let server = self.all_servers().into_iter().find(|s| &s.id == id);
                if let Some(s) = server {
                    (ServerMode::Private, s.host, s.port)
                } else {
                    (ServerMode::Private, self.config.server_ip.clone(), self.config.server_port)
                }
            }
        }
    }

    /// Keep the proxy's credentials in sync with the login card while the
    /// game is running, so edits apply to the next oauth page load live.
    fn sync_login_creds(&mut self) {
        let Some(shared) = &self.login_creds else {
            return;
        };
        let username = self.login_username.trim();
        let Ok(mut guard) = shared.write() else {
            return;
        };
        if guard.username != username
            || guard.password != self.login_password
            || guard.remember != self.remember_login
        {
            guard.username = username.to_string();
            guard.password = self.login_password.clone();
            guard.remember = self.remember_login;
        }
    }

    /// Remove the KALEIDO hosts block and restore a leftover loopback
    /// proxy to the official (unproxied) state. Used when PLAY targets
    /// the official server and by the Settings reset button (crash
    /// recovery). Both steps are attempted; the first error is returned.
    fn reset_to_official(&mut self) -> Result<()> {
        let mut first_error = None;
        match crate::hosts::remove_hosts_block() {
            Ok(true) => self.log("Removed KALEIDO hosts block"),
            Ok(false) => {}
            Err(err) => {
                self.log(format!("hosts cleanup failed: {err:#}"));
                first_error = Some(err.context("failed to clean the KALEIDO hosts block"));
            }
        }
        if let Err(err) =
            crate::platform::reset_proxy_to_official(self.config.proton_prefix())
        {
            self.log(format!("proxy restore failed: {err:#}"));
            if first_error.is_none() {
                first_error = Some(err.context("failed to restore the system proxy"));
            }
        } else {
            self.log("System proxy restored to official");
        }
        match first_error {
            Some(err) => Err(err),
            None => Ok(()),
        }
    }

    fn start_session(&mut self) -> Result<()> {
        // Only the username is persisted. The password stays in RAM, or in
        // the OS keyring when "remember" is on; it is never written to
        // config.toml.
        let username = self.login_username.trim().to_string();
        self.config.saved_username = if username.is_empty() { None } else { Some(username.clone()) };
        self.config.remember_login = self.remember_login;
        if self.remember_login {
            if !username.is_empty() && !self.login_password.is_empty() {
                login::save_remembered(&username, &self.login_password);
            }
        } else {
            login::forget_remembered(&username);
        }
        self.save_config();

        let (mode, server_host, server_port) = self.target_server();
        let private = mode == ServerMode::Private;

        // Structured readiness pre-flight (Fase 3 P2): catch failures
        // that used to surface only after PLAY — missing game exe /
        // Proton prefix, an untrusted CA, an unwritable hosts file, an
        // unreachable server — BEFORE anything is started, with a
        // friendly message and fix for each. Nothing has been mutated
        // yet at this point, so aborting here is side-effect free.
        {
            let offline = matches!(self.config.play_target, PlayTarget::Offline);
            let input = crate::preflight::ReadinessInput {
                game_path: self.config.game_path(),
                launch_mode: self.config.launch_mode,
                proton_prefix: self.config.proton_prefix(),
                proton_path: self.config.proton_path(),
                ca_der: self.ca.as_ref().map(|ca| ca.cert_der()),
                server_host: &server_host,
                server_port,
                private,
                offline,
                local_server_exe: self.config.local_server_exe(),
                repo_path: self.config.repo_path(),
                auto_hosts: self.config.auto_hosts,
            };
            let readiness = crate::preflight::check_readiness(&input);
            for item in &readiness.warnings {
                self.log(format!(
                    "Pre-flight warning ({}): {} Fix: {}",
                    item.check, item.message, item.fix
                ));
            }
            if !readiness.ready() {
                for item in &readiness.missing {
                    self.log(format!("Pre-flight: {} Fix: {}", item.message, item.fix));
                }
                let first = &readiness.missing[0];
                self.status = format!(
                    "Cannot play yet: {} (see log for the full list)",
                    first.message
                );
                return Ok(());
            }
        }

        if private && matches!(self.config.play_target, PlayTarget::Offline) {
            self.ensure_local_server()?;
        }

        // A fresh login is only trusted after the server accepts it:
        // a failed pre-flight must not leave the Play card unlocked.
        self.logged_in = false;

        // Pre-flight: verify the credentials with the server before the
        // game is started, so a typo or a wrong password shows a red error
        // here instead of a mysterious failure in-game. The check runs in
        // a background thread with retries (see preflight_auth_with_retry),
        // so the UI stays responsive and shows the retry status; the
        // launch continues in launch_after_preflight() once the server
        // accepts the credentials.
        let pending = PendingLaunch {
            username,
            server_host,
            server_port,
            private,
        };
        if private && !self.config.preflight {
            // Pre-flight disabled in Settings: trust the credentials
            // and launch straight away.
            self.logged_in = true;
            return self.launch_after_preflight(pending);
        }
        if private {
            if pending.username.is_empty() || self.login_password.is_empty() {
                self.login_error = self.t().login_empty.to_string();
                return Ok(());
            }
            if self.login_mode == LoginMode::Register
                && self.login_password != self.login_password2
            {
                self.login_error = self.t().password_mismatch.to_string();
                return Ok(());
            }
            self.login_error.clear();
            let endpoint = match self.login_mode {
                LoginMode::Login => "login",
                LoginMode::Register => "register",
            };
            let url = format!(
                "http://{}:{}/api/{endpoint}",
                pending.server_host, pending.server_port
            );
            let username = pending.username.clone();
            let password = self.login_password.clone();
            let unreachable = self.t().login_unreachable.to_string();
            let (tx, rx) = mpsc::channel();
            self.preflight_rx = Some(rx);
            self.pending_launch = Some(pending);
            std::thread::spawn(move || {
                let policy = PreflightPolicy::standard();
                let result = preflight_auth_with_retry(
                    url,
                    username,
                    password,
                    unreachable,
                    &policy,
                    tx.clone(),
                );
                let _ = tx.send(PreflightUpdate::Done(result));
            });
            return Ok(());
        }

        self.launch_after_preflight(pending)
    }

    /// The rest of the launch after the pre-flight auth has accepted the
    /// credentials (private mode), or the whole launch for official mode
    /// (no pre-flight). Installs the CA, starts the proxy, installs the
    /// KALEIDO hosts block, and spawns the game.
    fn launch_after_preflight(&mut self, pending: PendingLaunch) -> Result<()> {
        let PendingLaunch {
            username,
            server_host,
            server_port,
            private,
        } = pending;

        let mut proxy_port = None;
        if private {
            let ca = self
                .ca
                .clone()
                .ok_or_else(|| anyhow!(self.t().err_no_ca))?;

            let cer_path = crate::cert::LocalCa::ca_cer_path(&self.data_dir);
            ca.export_der(&cer_path)?;
            let ca_der = ca.cert_der();

            install_ca(&CertInstallContext {
                ca_der: &ca_der,
                ca_cer_path: &cer_path,
                proton_prefix: self.config.proton_prefix(),
                proton_path: self.config.proton_path(),
                steam_path: self.config.steam_path(),
                launch_mode: self.config.launch_mode,
            })
            .context("certificate installation failed")?;
            self.cert_note = format!("{}: {}", self.t().cert_installed, cer_path.display());

            // Build a proxy config clone pointing at the chosen server.
            let mut proxy_cfg = self.config.clone();
            proxy_cfg.server_ip = server_host.clone();
            proxy_cfg.server_port = server_port;

            // (Re)build the credentials shared with the proxy. The same Arc
            // is kept across PLAY presses so the UI can keep updating it live.
            let login_creds = {
                let fresh = LoginCreds {
                    username,
                    password: self.login_password.clone(),
                    remember: self.remember_login,
                };
                if let Some(shared) = &self.login_creds {
                    if let Ok(mut guard) = shared.write() {
                        *guard = fresh;
                    }
                    Some(shared.clone())
                } else {
                    let shared = Arc::new(RwLock::new(fresh));
                    self.login_creds = Some(shared.clone());
                    Some(shared)
                }
            };

            let proxy = RunningProxy::start(ca, proxy_cfg, login_creds)?;
            proxy_port = Some(proxy.addr.port());
            let direct_443 = proxy.direct_443;
            let direct_80 = proxy.direct_80;
            self.proxy_guard =
                Some(ProxyGuard::install(proxy.addr, self.config.proton_prefix())?);
            self.proxy = Some(proxy);
            self.log(format!("Proxy started on 127.0.0.1:{}", proxy_port.unwrap()));
            if direct_443 {
                self.log("DNS redirect listener ready: 127.0.0.1:443 (TLS)");
            } else {
                self.log("WARNING: 127.0.0.1:443 unavailable — setcap + relaunch required");
            }
            if direct_80 {
                self.log("DNS redirect listener ready: 127.0.0.1:80 (HTTP)");
            }
            // The game resolves the SDK hosts via the system hosts file;
            // install our block now so the WebView reaches the local proxy.
            // cleanup_session removes it again (game exit / STOP / close).
            if self.config.auto_hosts {
                crate::hosts::install_hosts_block()
                    .context("failed to install the KALEIDO hosts block")?;
                self.log("Installed KALEIDO hosts block");
            }
        }

        if !private {
            // Official mode: make sure no private-session leftovers (hosts
            // block, loopback proxy) redirect the game to the local proxy.
            self.reset_to_official()?;
        }

        let command = build_game_command(&GameLaunchContext {
            game_path: self.config.game_path(),
            proxy_port,
            proton_prefix: self.config.proton_prefix(),
            proton_path: self.config.proton_path(),
            steam_path: self.config.steam_path(),
            launch_mode: self.config.launch_mode,
        })?;

        let child = spawn_game(command)?;
        let child_shared = Arc::new(Mutex::new(Some(child)));
        let stop_flag = Arc::new(AtomicBool::new(false));
        let (tx, rx): (Sender<GameExit>, Receiver<GameExit>) = mpsc::channel();

        let monitor_child = child_shared.clone();
        let monitor_flag = stop_flag.clone();
        std::thread::spawn(move || loop {
            let mut guard = match monitor_child.lock() {
                Ok(guard) => guard,
                Err(_) => break,
            };
            let Some(child) = guard.as_mut() else { break };
            match child.try_wait() {
                Ok(Some(status)) => {
                    let _ = tx.send(GameExit {
                        code: status.code(),
                        message: "Game exited.".to_string(),
                    });
                    break;
                }
                Ok(None) => {}
                Err(err) => {
                    let _ = tx.send(GameExit {
                        code: None,
                        message: format!("failed to poll game: {err}"),
                    });
                    break;
                }
            }
            drop(guard);
            if monitor_flag.load(Ordering::Relaxed) {
                if let Ok(mut guard) = monitor_child.lock() {
                    if let Some(child) = guard.as_mut() {
                        let _ = child.kill();
                    }
                }
            }
            std::thread::sleep(Duration::from_millis(300));
        });

        self.child = Some(child_shared);
        self.stop_flag = Some(stop_flag);
        self.exit_rx = Some(rx);
        self.status = if !private {
            self.t().official_running.to_string()
        } else {
            self.t().private_running.to_string()
        };
        self.log(self.status.clone());
        Ok(())
    }

    fn stop_game(&mut self) {
        if let Some(flag) = &self.stop_flag {
            flag.store(true, Ordering::Relaxed);
        }
        if let Some(child) = &self.child {
            if let Ok(mut guard) = child.lock() {
                if let Some(process) = guard.as_mut() {
                    let _ = process.kill();
                }
            }
        }
        self.status = self.t().status_stopping.to_string();
        self.log("Stop requested");
    }

    fn stop_local_server(&mut self) {
        if let Some(server) = self.local_server.take() {
            server.stop();
        }
        self.local_server_status = self.t().server_stopped.to_string();
        self.log("Local server stopped");
    }

    /// Drop a pending pre-flight auth check (STOP / close / launch
    /// failure). The background thread is bounded by its retry budget and
    /// its result is discarded once the receiver is gone.
    fn cancel_preflight(&mut self) {
        self.preflight_rx = None;
        self.pending_launch = None;
    }

    fn cleanup_session(&mut self) {
        self.child = None;
        self.stop_flag = None;
        self.exit_rx = None;
        self.cancel_preflight();
        if let Err(err) = crate::hosts::remove_hosts_block() {
            self.log(format!("hosts cleanup failed: {err:#}"));
        }
        if let Some(mut guard) = self.proxy_guard.take() {
            if let Err(err) = guard.restore() {
                self.log(format!("proxy restore failed: {err:#}"));
            }
        }
        if let Some(proxy) = self.proxy.take() {
            proxy.stop();
        }
    }

    fn handle_game_exit(&mut self, exit: GameExit) {
        let code = match exit.code {
            Some(code) => format!("exit code {code}"),
            None => "unknown status".to_string(),
        };
        let msg = format!("{} ({code})", exit.message);
        self.status = msg.clone();
        self.log(msg);
        self.cleanup_session();
    }

    fn install_certificate(&mut self) {
        let Some(ca) = self.ca.clone() else {
            self.cert_note = self.t().err_no_ca.to_string();
            return;
        };
        let cer_path = crate::cert::LocalCa::ca_cer_path(&self.data_dir);
        let ca_der = ca.cert_der();
        let result = (|| -> Result<()> {
            ca.export_der(&cer_path)?;
            install_ca(&CertInstallContext {
                ca_der: &ca_der,
                ca_cer_path: &cer_path,
                proton_prefix: self.config.proton_prefix(),
                proton_path: self.config.proton_path(),
                steam_path: self.config.steam_path(),
                launch_mode: self.config.launch_mode,
            })
        })();
        self.cert_note = match result {
            Ok(()) => format!("{}: {}", self.t().cert_installed, cer_path.display()),
            Err(err) => {
                let msg = format!("{}: {err:#}", self.t().cert_failed);
                self.log(msg.clone());
                msg
            }
        };
    }

    fn open_cert_manager(&mut self) {
        if let Err(err) = open_cert_manager(self.config.proton_prefix(), self.config.proton_path())
        {
            self.cert_note = format!("Cannot open cert manager: {err:#}");
        }
    }
}

fn spawn_game(mut command: Command) -> Result<Child> {
    if let Some(program) = command.get_program().to_str() {
        if let Some(parent) = PathBuf::from(program).parent() {
            if !parent.as_os_str().is_empty() {
                command.current_dir(parent);
            }
        }
    }
    command.spawn().context("failed to launch game process")
}

/// Outcome of one pre-flight attempt.
enum PreflightFail {
    /// The server is loaded: its "busy" fail-fast, or the request could
    /// not be completed (a timeout counts as loaded). Worth retrying.
    Retryable(String),
    /// A definite answer (wrong password, unknown user, taken username)
    /// or an unreadable reply. Retrying will not change it.
    Fatal(String),
}

/// One pre-flight attempt: POST the credentials and classify the outcome.
/// `timeout` bounds this single request; `unreachable` is the message
/// shown when the server cannot be reached at all.
fn preflight_attempt(
    client: &reqwest::blocking::Client,
    url: &str,
    username: &str,
    password: &str,
    timeout: Duration,
    unreachable: &str,
) -> Result<(), PreflightFail> {
    let resp = client
        .post(url)
        .json(&serde_json::json!({"username": username, "password": password}))
        .timeout(timeout)
        .send()
        .map_err(|_| PreflightFail::Retryable(unreachable.to_string()))?;
    let body: serde_json::Value = resp
        .json()
        .map_err(|_| PreflightFail::Fatal(unreachable.to_string()))?;
    if body
        .get("success")
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
    {
        Ok(())
    } else {
        let msg = body
            .get("msg")
            .or_else(|| body.get("detail"))
            .and_then(|v| v.as_str())
            .unwrap_or("Login failed.")
            .to_string();
        if msg == SERVER_BUSY_MSG {
            Err(PreflightFail::Retryable(msg))
        } else {
            Err(PreflightFail::Fatal(msg))
        }
    }
}

/// Run the pre-flight auth check with retries. The first attempt runs
/// immediately; on a retryable failure it backs off (see the policy) and
/// tries again, reporting each retry through `progress` so the UI can
/// show it. The whole check is bounded by the policy's total budget.
/// Runs in a background thread: it takes only owned data, never `&self`.
fn preflight_auth_with_retry(
    url: String,
    username: String,
    password: String,
    unreachable: String,
    policy: &PreflightPolicy,
    progress: Sender<PreflightUpdate>,
) -> Result<(), String> {
    let client = reqwest::blocking::Client::builder()
        .build()
        .map_err(|_| unreachable.clone())?;
    let deadline = Instant::now() + policy.total_budget;
    let mut last_error = unreachable.clone();
    for attempt in 0..=policy.backoffs.len() {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if attempt > 0 && remaining.is_zero() {
            break;
        }
        let timeout = policy
            .request_timeout
            .min(remaining.max(Duration::from_millis(1)));
        match preflight_attempt(&client, &url, &username, &password, timeout, &unreachable) {
            Ok(()) => return Ok(()),
            Err(PreflightFail::Fatal(msg)) => return Err(msg),
            Err(PreflightFail::Retryable(msg)) => {
                last_error = msg;
                if attempt == policy.backoffs.len() {
                    break;
                }
                let retry = (attempt + 1) as u32;
                let _ = progress.send(PreflightUpdate::Retrying {
                    retry,
                    total: policy.backoffs.len() as u32,
                });
                let backoff = policy.backoffs[attempt]
                    .min(deadline.saturating_duration_since(Instant::now()));
                std::thread::sleep(backoff);
            }
        }
    }
    Err(last_error)
}

// ======== v5 UI: header, right card, status pill, version pill ========
impl eframe::App for LauncherApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();
        self.poll_background();
        self.sync_login_creds();
        ctx.request_repaint_after(Duration::from_millis(500));

        egui::CentralPanel::default()
            .frame(egui::Frame::NONE)
            .show(ui, |ui| {
                style::paint_background(ui, self.background.as_ref());
                let rect = ui.max_rect();

                // ---- Top bar: solid white, logo + flat tabs ----
                let top_rect = egui::Rect::from_min_max(
                    rect.min,
                    egui::pos2(rect.max.x, rect.min.y + 60.0),
                );
                ui.painter()
                    .rect_filled(top_rect, CornerRadius::ZERO, style::WHITE_96);
                ui.painter().line_segment(
                    [
                        egui::pos2(rect.min.x, rect.min.y + 60.0),
                        egui::pos2(rect.max.x, rect.min.y + 60.0),
                    ],
                    Stroke::new(1.0, style::LINE),
                );
                let mut top_ui = ui.new_child(
                    egui::UiBuilder::new().max_rect(top_rect.shrink2(egui::vec2(28.0, 0.0))),
                );
                top_ui.horizontal_centered(|ui| {
                    let (mark_rect, _) =
                        ui.allocate_exact_size(egui::vec2(34.0, 34.0), egui::Sense::hover());
                    ui.painter()
                        .rect_filled(mark_rect, CornerRadius::same(10), style::ACCENT);
                    ui.painter().text(
                        mark_rect.center(),
                        egui::Align2::CENTER_CENTER,
                        "K",
                        egui::FontId::proportional(19.0),
                        style::INK,
                    );
                    ui.label(RichText::new("Kaleido").size(20.0).strong().color(style::INK));
                    ui.add_space(30.0);
                    let nav = [
                        (Tab::Play, self.t().tab_play),
                        (Tab::Servers, self.t().tab_servers),
                        (Tab::Settings, self.t().tab_settings),
                    ];
                    for (tab, label) in nav {
                        let active = self.tab == tab;
                        let resp = ui.add(
                            egui::Button::new(
                                RichText::new(label)
                                    .size(15.0)
                                    .strong()
                                    .color(if active { style::INK } else { style::SLATE }),
                            )
                            .frame(false),
                        );
                        if active {
                            let r = resp.rect;
                            ui.painter().line_segment(
                                [
                                    egui::pos2(r.min.x, r.max.y + 2.0),
                                    egui::pos2(r.max.x, r.max.y + 2.0),
                                ],
                                Stroke::new(3.0, style::ACCENT),
                            );
                        }
                        if resp.clicked() {
                            self.tab = tab;
                        }
                        ui.add_space(26.0);
                    }
                });

                // ---- Right panel: ONE white card (~340px) ----
                let panel_rect = egui::Rect::from_min_max(
                    egui::pos2(rect.max.x - 32.0 - 340.0, rect.min.y + 88.0),
                    egui::pos2(rect.max.x - 32.0, rect.max.y - 56.0),
                );
                let mut panel_ui = ui.new_child(egui::UiBuilder::new().max_rect(panel_rect));
                let panel_max_h = rect.height() - 88.0 - 56.0 - 48.0;
                style::card_frame().show(&mut panel_ui, |ui| {
                    egui::ScrollArea::vertical()
                        .max_height(panel_max_h)
                        .show(ui, |ui| match self.tab {
                            Tab::Play => self.ui_play(ui),
                            Tab::Servers => self.ui_servers(ui),
                            Tab::Settings => self.ui_settings(ui),
                        });
                });

                // ---- Status pill (bottom-left) ----
                let (pill_online, pill_text) = self.status_pill();
                egui::Area::new(egui::Id::new("status-pill"))
                    .anchor(egui::Align2::LEFT_BOTTOM, egui::vec2(24.0, -22.0))
                    .show(&ctx, |ui| {
                        egui::Frame {
                            inner_margin: Margin::symmetric(16, 10),
                            outer_margin: Margin::ZERO,
                            corner_radius: CornerRadius::same(19),
                            shadow: Shadow {
                                offset: [0, 4],
                                blur: 12,
                                spread: 0,
                                color: Color32::from_black_alpha(30),
                            },
                            fill: style::WHITE_95,
                            stroke: Stroke::new(1.0, style::LINE),
                        }
                        .show(ui, |ui| {
                            ui.horizontal(|ui| {
                                style::dot(ui, pill_online, 4.5);
                                ui.label(
                                    RichText::new(pill_text)
                                        .size(13.5)
                                        .strong()
                                        .color(style::INK),
                                );
                            });
                        });
                    });

                // ---- Version pill (bottom-right, the only version on screen) ----
                egui::Area::new(egui::Id::new("version-pill"))
                    .anchor(egui::Align2::RIGHT_BOTTOM, egui::vec2(-24.0, -22.0))
                    .show(&ctx, |ui| {
                        egui::Frame {
                            inner_margin: Margin::symmetric(10, 5),
                            outer_margin: Margin::ZERO,
                            corner_radius: CornerRadius::same(12),
                            shadow: Shadow::NONE,
                            fill: Color32::from_rgba_unmultiplied(255, 255, 255, 230),
                            stroke: Stroke::NONE,
                        }
                        .show(ui, |ui| {
                            ui.label(
                                RichText::new(format!("v{}", env!("CARGO_PKG_VERSION")))
                                    .size(11.0)
                                    .strong()
                                    .color(style::SLATE),
                            );
                        });
                    });

                self.ui_setup_modal(&ctx);
            });
    }

    fn on_exit(&mut self) {
        self.login_password.clear();
        self.login_password2.clear();
        if let Some(shared) = &self.login_creds {
            if let Ok(mut guard) = shared.write() {
                guard.password.clear();
            }
        }
        self.stop_game();
        self.stop_local_server();
        self.cleanup_session();
        self.save_config();
    }
}

// ======== v5 panel helpers ========
impl LauncherApp {
    /// Whether the Play card (instead of the login card) is shown.
    /// Private servers need a verified login; Official/Offline do not.
    fn show_play_card(&self) -> bool {
        self.logged_in || !matches!(self.config.play_target, PlayTarget::Server(_))
    }

    /// (online, text) for the bottom-left status pill: one line only.
    fn status_pill(&self) -> (bool, String) {
        let t = self.t();
        match &self.config.play_target {
            PlayTarget::Official => (true, format!("{} • {}", t.server_online, t.official)),
            PlayTarget::Offline => {
                let online = self
                    .server_status
                    .get("offline-local")
                    .copied()
                    .unwrap_or(false);
                let mut text = format!(
                    "{} • 127.0.0.1:{}",
                    if online { t.server_online } else { t.server_offline },
                    self.config.local_server_port
                );
                if let Some(ms) = self.server_latency.get("offline-local").copied() {
                    text.push_str(&format!(" • {ms} ms"));
                }
                (online, text)
            }
            PlayTarget::Server(id) => {
                let server = self.all_servers().into_iter().find(|s| s.id == *id);
                let Some(s) = server else {
                    return (false, t.no_server.to_string());
                };
                let online = self.server_status.get(&s.id).copied().unwrap_or(false);
                let mut text = format!(
                    "{} • {}",
                    if online { t.server_online } else { t.server_offline },
                    s.host
                );
                if let Some(ms) = self.server_latency.get(&s.id).copied() {
                    text.push_str(&format!(" • {ms} ms"));
                }
                (online, text)
            }
        }
    }

    /// Small transient status under a panel card (retries, saved, ...).
    /// Hidden when the status is the idle "ready" text.
    fn status_line(&self, ui: &mut egui::Ui) {
        let ready = self.t().status_ready;
        if !self.status.is_empty() && self.status != ready {
            ui.add_space(8.0);
            ui.label(RichText::new(&self.status).size(12.5).color(style::SLATE));
        }
    }

    // ======== Play tab ========
    fn ui_play(&mut self, ui: &mut egui::Ui) {
        if self.show_play_card() {
            self.ui_play_card(ui);
        } else {
            self.ui_login_card(ui);
        }
    }

    fn ui_login_card(&mut self, ui: &mut egui::Ui) {
        let t = self.t();
        let (title, sub, cta) = match self.login_mode {
            LoginMode::Login => (t.login_heading, t.login_sub, t.login_cta),
            LoginMode::Register => (t.register_heading, t.register_sub, t.register_cta),
        };
        let user_label = t.username;
        let pass_label = t.password;
        let confirm_label = t.confirm_password;
        let confirm_hint = t.confirm_hint;
        let remember_label = t.remember_me;
        let mode_link = match self.login_mode {
            LoginMode::Login => t.create_account,
            LoginMode::Register => t.already_have,
        };
        let forgot = t.forgot_password;

        style::section_title(ui, title);
        ui.add_space(5.0);
        style::panel_sub(ui, sub);

        if style::text_field(ui, user_label, &mut self.login_username, false, user_label)
            .changed()
        {
            self.login_error.clear();
        }
        if style::text_field(ui, pass_label, &mut self.login_password, true, pass_label)
            .changed()
        {
            self.login_error.clear();
        }
        if self.login_mode == LoginMode::Register {
            style::text_field(
                ui,
                confirm_label,
                &mut self.login_password2,
                true,
                confirm_hint,
            );
        }

        ui.add_space(16.0);
        ui.checkbox(&mut self.remember_login, remember_label);

        let cta_resp = ui
            .add_enabled_ui(!self.launching, |ui| style::accent_button(ui, cta))
            .inner;
        if cta_resp.clicked() {
            self.play();
        }

        ui.add_space(16.0);
        ui.horizontal(|ui| {
            if style::link(ui, mode_link).clicked() {
                self.login_mode = match self.login_mode {
                    LoginMode::Login => LoginMode::Register,
                    LoginMode::Register => LoginMode::Login,
                };
                self.login_error.clear();
            }
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                let _ = style::link(ui, forgot);
            });
        });

        if !self.login_error.is_empty() {
            ui.add_space(8.0);
            ui.colored_label(egui::Color32::RED, &self.login_error);
        }
        self.status_line(ui);
    }

    fn ui_play_card(&mut self, ui: &mut egui::Ui) {
        let t = self.t();
        let username = self.login_username.clone();
        let initial = username
            .chars()
            .next()
            .map(|c| c.to_ascii_uppercase().to_string())
            .unwrap_or_else(|| "?".to_string());
        let hello = if username.is_empty() {
            t.hello.to_string()
        } else {
            format!("{}, {}", t.hello, username)
        };
        let subtitle = match &self.config.play_target {
            PlayTarget::Official => t.official.to_string(),
            PlayTarget::Offline => t.offline.to_string(),
            PlayTarget::Server(_) => self
                .selected_server()
                .map(|s| s.name)
                .unwrap_or_else(|| t.no_server.to_string()),
        };

        ui.horizontal(|ui| {
            let (av_rect, _) =
                ui.allocate_exact_size(egui::vec2(56.0, 56.0), egui::Sense::hover());
            ui.painter().circle_filled(av_rect.center(), 28.0, style::ACCENT);
            ui.painter().text(
                av_rect.center(),
                egui::Align2::CENTER_CENTER,
                initial,
                egui::FontId::proportional(26.0),
                style::INK,
            );
            ui.add_space(14.0);
            ui.vertical(|ui| {
                ui.label(RichText::new(hello).size(20.0).strong().color(style::INK));
                ui.label(
                    RichText::new(subtitle)
                        .size(13.0)
                        .strong()
                        .color(style::SLATE),
                );
            });
        });

        ui.add_space(18.0);
        ui.separator();
        ui.add_space(6.0);

        // Status row: dot + Online/Offline (right side)
        let (online, status_word) = match &self.config.play_target {
            PlayTarget::Official => (true, t.server_online),
            PlayTarget::Offline => (
                self.server_status
                    .get("offline-local")
                    .copied()
                    .unwrap_or(false),
                if self
                    .server_status
                    .get("offline-local")
                    .copied()
                    .unwrap_or(false)
                {
                    t.server_online
                } else {
                    t.server_offline
                },
            ),
            PlayTarget::Server(id) => {
                let on = self.server_status.get(id).copied().unwrap_or(false);
                (
                    on,
                    if on { t.server_online } else { t.server_offline },
                )
            }
        };
        ui.horizontal(|ui| {
            ui.label(RichText::new(t.status_label).size(14.0).color(style::SLATE));
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                ui.label(
                    RichText::new(status_word)
                        .size(14.0)
                        .strong()
                        .color(if online {
                            style::ONLINE_TEXT
                        } else {
                            style::OFFLINE_RED
                        }),
                );
                style::dot(ui, online, 4.5);
            });
        });
        ui.separator();

        let (srv_label, srv_host) = match &self.config.play_target {
            PlayTarget::Official => (t.server_field, t.official.to_string()),
            PlayTarget::Offline => (
                t.server_field,
                format!("127.0.0.1:{}", self.config.local_server_port),
            ),
            PlayTarget::Server(_) => (
                t.server_field,
                self.selected_server()
                    .map(|s| s.host)
                    .unwrap_or_else(|| t.no_server.to_string()),
            ),
        };
        style::kv_row(ui, srv_label, &srv_host);
        ui.separator();

        let ping_text = match &self.config.play_target {
            PlayTarget::Official => t.unknown.to_string(),
            PlayTarget::Offline => self
                .server_latency
                .get("offline-local")
                .copied()
                .map(|ms| format!("{ms} ms"))
                .unwrap_or_else(|| t.unknown.to_string()),
            PlayTarget::Server(id) => self
                .server_latency
                .get(id)
                .copied()
                .map(|ms| format!("{ms} ms"))
                .unwrap_or_else(|| t.unknown.to_string()),
        };
        style::kv_row(ui, t.ping, &ping_text);

        let playing = self.is_playing();
        if playing {
            let stop_resp = style::dark_button(ui, t.stop);
            if stop_resp.clicked() {
                self.stop_game();
            }
        } else {
            let main_resp = ui
                .add_enabled_ui(!self.launching, |ui| {
                    style::accent_button(ui, t.main_button)
                })
                .inner;
            if main_resp.clicked() {
                self.play();
            }
        }

        if matches!(self.config.play_target, PlayTarget::Server(_)) {
            if style::ghost_button(ui, t.logout).clicked() {
                self.logged_in = false;
                self.login_password.clear();
                self.login_password2.clear();
                if self.remember_login && !self.login_username.is_empty() {
                    self.login_password =
                        login::load_remembered(&self.login_username).unwrap_or_default();
                }
            }
        }

        self.status_line(ui);
    }

    // ======== Servers tab ========
    fn ui_servers(&mut self, ui: &mut egui::Ui) {
        let t = self.t();
        let title = t.tab_servers;
        let sub = t.servers_sub;
        let search_hint = t.search;
        let refresh_label = t.refresh;
        let add_label = format!("+ {}", t.add_server);
        let fetching = t.fetching;

        style::section_title(ui, title);
        ui.add_space(5.0);
        style::panel_sub(ui, sub);
        ui.add_space(16.0);

        style::bare_field(ui, &mut self.server_search, search_hint);
        ui.add_space(12.0);
        ui.horizontal(|ui| {
            if style::small_button(ui, refresh_label).clicked() {
                self.fetch_remote_servers();
                self.trigger_ping();
            }
            if style::small_button(ui, &add_label).clicked() {
                self.server_form = ServerForm {
                    open: true,
                    edit_id: None,
                    name: String::new(),
                    address: String::new(),
                    description: String::new(),
                    region: String::new(),
                };
            }
            if self.remote_fetching {
                ui.spinner();
                ui.small(fetching);
            }
        });

        ui.add_space(12.0);
        let query = self.server_search.to_lowercase();
        let servers_list = self.all_servers();
        let mut delete_id: Option<String> = None;
        let mut edit_entry: Option<ServerEntry> = None;
        let mut select_target: Option<PlayTarget> = None;

        let local_online = self
            .server_status
            .get("offline-local")
            .copied()
            .unwrap_or(false);
        if self.server_row_special(
            ui,
            PlayTarget::Official,
            t.official,
            t.official_note,
            true,
        ) {
            select_target = Some(PlayTarget::Official);
        }
        if self.server_row_special(ui, PlayTarget::Offline, t.offline, t.offline_note, local_online)
        {
            select_target = Some(PlayTarget::Offline);
        }
        for server in &servers_list {
            let hay = format!(
                "{} {} {} {}",
                server.name, server.host, server.region, server.description
            )
            .to_lowercase();
            if !query.is_empty() && !hay.contains(&query) {
                continue;
            }
            let selected = self.config.play_target == PlayTarget::Server(server.id.clone());
            let online = self.server_status.get(&server.id).copied();
            let (clicked, del, edit) = self.server_row(ui, server, selected, online);
            if clicked {
                select_target = Some(PlayTarget::Server(server.id.clone()));
            }
            if let Some(id) = del {
                delete_id = Some(id);
            }
            if let Some(entry) = edit {
                edit_entry = Some(entry);
            }
            ui.add_space(6.0);
        }

        if let Some(target) = select_target {
            self.config.play_target = target;
            self.save_config();
        }
        if let Some(id) = delete_id {
            self.config.manual_servers.retain(|s| s.id != id);
            if self.config.play_target == PlayTarget::Server(id.clone()) {
                self.config.play_target = PlayTarget::default();
            }
            self.save_config();
        }
        if let Some(entry) = edit_entry {
            self.server_form = ServerForm {
                open: true,
                address: entry.address(),
                edit_id: Some(entry.id),
                name: entry.name,
                description: entry.description,
                region: entry.region,
            };
        }
        if self.server_form.open {
            self.ui_server_form_inline(ui);
        }
        self.status_line(ui);
    }

    fn server_row(
        &mut self,
        ui: &mut egui::Ui,
        server: &ServerEntry,
        selected: bool,
        online: Option<bool>,
    ) -> (bool, Option<String>, Option<ServerEntry>) {
        let t = self.t();
        let mut clicked = false;
        let mut delete_id = None;
        let mut edit_entry = None;
        let frame = egui::Frame {
            inner_margin: Margin::symmetric(16, 14),
            outer_margin: Margin::ZERO,
            corner_radius: CornerRadius::same(10),
            shadow: Shadow::NONE,
            fill: if selected { style::INPUT } else { style::CARD },
            stroke: Stroke::new(
                if selected { 2.0 } else { 1.0 },
                if selected { style::ACCENT } else { style::LINE },
            ),
        };
        frame.show(ui, |ui| {
            ui.horizontal(|ui| {
                style::dot(ui, online.unwrap_or(false), 5.0);
                ui.vertical(|ui| {
                    ui.horizontal(|ui| {
                        ui.label(
                            RichText::new(&server.name)
                                .size(15.5)
                                .strong()
                                .color(style::INK),
                        );
                        ui.small(
                            RichText::new(format!(
                                "[{}]",
                                match server.source {
                                    ServerSource::Bundled => t.bundled,
                                    ServerSource::Manual => t.manual,
                                    ServerSource::Remote => t.remote,
                                }
                            ))
                            .color(style::SLATE),
                        );
                        if !server.region.is_empty() {
                            ui.small(
                                RichText::new(&server.region).color(style::ACCENT_DEEP),
                            );
                        }
                    });
                    ui.small(RichText::new(server.address()).color(style::SLATE));
                    if !server.description.is_empty() {
                        ui.small(RichText::new(&server.description).color(style::SLATE));
                    }
                });
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    let status = match online {
                        Some(true) => t.server_online,
                        Some(false) => t.server_offline,
                        None => t.checking,
                    };
                    ui.label(
                        RichText::new(status)
                            .size(13.5)
                            .strong()
                            .color(if online.unwrap_or(false) {
                                style::ONLINE_TEXT
                            } else {
                                style::SLATE
                            }),
                    );
                    if server.source == ServerSource::Manual {
                        ui.horizontal(|ui| {
                            if ui.small_button(t.delete).clicked() {
                                delete_id = Some(server.id.clone());
                            }
                            if ui.small_button(t.edit).clicked() {
                                edit_entry = Some(server.clone());
                            }
                        });
                    }
                    if ui
                        .small_button(if selected { "✓" } else { t.select })
                        .clicked()
                    {
                        clicked = true;
                    }
                });
            });
        });
        (clicked, delete_id, edit_entry)
    }

    fn server_row_special(
        &mut self,
        ui: &mut egui::Ui,
        target: PlayTarget,
        name: &str,
        desc: &str,
        online: bool,
    ) -> bool {
        let t = self.t();
        let selected = self.config.play_target == target;
        let mut clicked = false;
        let frame = egui::Frame {
            inner_margin: Margin::symmetric(16, 14),
            outer_margin: Margin::ZERO,
            corner_radius: CornerRadius::same(10),
            shadow: Shadow::NONE,
            fill: if selected { style::INPUT } else { style::CARD },
            stroke: Stroke::new(
                if selected { 2.0 } else { 1.0 },
                if selected { style::ACCENT } else { style::LINE },
            ),
        };
        frame.show(ui, |ui| {
            ui.horizontal(|ui| {
                style::dot(ui, online, 5.0);
                ui.vertical(|ui| {
                    ui.label(
                        RichText::new(name)
                            .size(15.5)
                            .strong()
                            .color(style::INK),
                    );
                    ui.small(RichText::new(desc).color(style::SLATE));
                });
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.label(
                        RichText::new(if online { t.server_online } else { t.server_offline })
                            .size(13.5)
                            .strong()
                            .color(if online {
                                style::ONLINE_TEXT
                            } else {
                                style::SLATE
                            }),
                    );
                    if ui
                        .small_button(if selected { "✓" } else { t.select })
                        .clicked()
                    {
                        clicked = true;
                    }
                });
            });
        });
        ui.add_space(6.0);
        clicked
    }

    /// The add/edit server form, inline at the bottom of the Servers panel
    /// (v5 mockup: the modal became an inline form).
    fn ui_server_form_inline(&mut self, ui: &mut egui::Ui) {
        let t = self.t();
        let title = if self.server_form.edit_id.is_some() {
            t.edit
        } else {
            t.add_server
        };
        let save_label = t.save.to_uppercase();
        let cancel_label = t.cancel;
        ui.add_space(16.0);
        ui.label(RichText::new(title).size(16.0).strong().color(style::INK));
        style::text_field(ui, t.name, &mut self.server_form.name, false, "");
        style::text_field(
            ui,
            t.address,
            &mut self.server_form.address,
            false,
            "nyanpo.my.id:30035",
        );
        style::text_field(ui, t.region, &mut self.server_form.region, false, "");
        style::text_field(ui, t.description, &mut self.server_form.description, false, "");
        if style::dark_button(ui, &save_label).clicked() {
            let port_default = 30035u16;
            let (host, port) =
                servers::parse_address(&self.server_form.address, port_default)
                    .unwrap_or((self.server_form.address.clone(), port_default));
            let id = self
                .server_form
                .edit_id
                .clone()
                .unwrap_or_else(servers::new_id);
            let entry = ServerEntry {
                id: id.clone(),
                name: if self.server_form.name.trim().is_empty() {
                    host.clone()
                } else {
                    self.server_form.name.clone()
                },
                host,
                port,
                description: self.server_form.description.clone(),
                region: self.server_form.region.clone(),
                source: ServerSource::Manual,
            };
            if let Some(existing) = self
                .config
                .manual_servers
                .iter_mut()
                .find(|s| s.id == id)
            {
                *existing = entry;
            } else {
                self.config.manual_servers.push(entry);
            }
            self.config.play_target = PlayTarget::Server(id);
            self.server_form.open = false;
            self.save_config();
        }
        if style::ghost_button(ui, cancel_label).clicked() {
            self.server_form.open = false;
        }
    }

    // ======== Settings tab ========
    fn ui_settings(&mut self, ui: &mut egui::Ui) {
        let t = self.t();
        let back_label = format!("‹ {}", t.back);
        if style::link(ui, &back_label).clicked() {
            self.tab = Tab::Play;
        }

        style::section_title(ui, t.settings_title);

        // Sync the Server field with the selected server (only when it changed).
        if let PlayTarget::Server(id) = &self.config.play_target {
            if self.settings_server_sync.as_deref() != Some(id.as_str()) {
                if let Some(s) = self
                    .all_servers()
                    .into_iter()
                    .find(|s| &s.id == id)
                {
                    self.settings_server_addr = s.address();
                }
                self.settings_server_sync = Some(id.clone());
            }
        } else {
            self.settings_server_sync = None;
        }

        // --- Server (address of the selected server; editable for manual ones) ---
        let server_editable = matches!(self.config.play_target, PlayTarget::Server(_));
        let mut addr = match &self.config.play_target {
            PlayTarget::Server(_) => self.settings_server_addr.clone(),
            PlayTarget::Official => t.official.to_string(),
            PlayTarget::Offline => format!("127.0.0.1:{}", self.config.local_server_port),
        };
        ui.add_enabled_ui(server_editable, |ui| {
            style::text_field(ui, t.server_field, &mut addr, false, "nyanpo.my.id:30035");
        });
        if server_editable {
            self.settings_server_addr = addr;
        }

        // --- Executable game (path + browse) ---
        let mut game_path = self.config.game_path.clone().unwrap_or_default();
        style::text_field(ui, t.game_executable, &mut game_path, false, "");
        ui.horizontal(|ui| {
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if style::small_button(ui, t.browse).clicked() {
                    if let Some(path) = rfd::FileDialog::new()
                        .add_filter("Executable", &["exe"])
                        .add_filter("Semua file", &["*"])
                        .pick_file()
                    {
                        game_path = path.to_string_lossy().to_string();
                    }
                }
            });
        });
        self.config.game_path = if game_path.trim().is_empty() {
            None
        } else {
            Some(game_path)
        };

        // --- Setrows (toggles): remember / pre-flight / auto-hosts ---
        let mut remember = self.config.remember_login;
        Self::setrow(ui, t.remember_password, &mut remember);
        self.config.remember_login = remember;

        let mut preflight = self.config.preflight;
        Self::setrow(ui, t.preflight_check, &mut preflight);
        self.config.preflight = preflight;

        let mut auto_hosts = self.config.auto_hosts;
        Self::setrow(ui, t.auto_hosts, &mut auto_hosts);
        self.config.auto_hosts = auto_hosts;

        // --- SIMPAN ---
        let save_label = t.save.to_uppercase();
        if style::dark_button(ui, &save_label).clicked() {
            self.apply_settings_server_field();
            self.save_config();
            self.status = t.saved.to_string();
        }

        // --- Secondary settings (stacked, no grid) ---
        ui.add_space(8.0);
        ui.separator();
        ui.add_space(8.0);

        // Language (config.locale).
        let mut locale = self.config.locale;
        ui.label(RichText::new(t.language).size(12.5).strong().color(style::INK));
        ui.add_space(6.0);
        ui.horizontal(|ui| {
            if ui
                .selectable_label(locale == Locale::Id, "Indonesia")
                .clicked()
            {
                locale = Locale::Id;
            }
            if ui
                .selectable_label(locale == Locale::En, "English")
                .clicked()
            {
                locale = Locale::En;
            }
        });
        self.config.locale = locale;

        #[cfg(target_os = "linux")]
        {
            let mut mode = self.config.launch_mode;
            ui.add_space(16.0);
            ui.label(
                RichText::new(t.launch_mode)
                    .size(12.5)
                    .strong()
                    .color(style::INK),
            );
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                for (m, label) in [
                    (LaunchMode::Proton, "Proton"),
                    (LaunchMode::Wine, "Wine"),
                    (LaunchMode::Native, "Native"),
                ] {
                    if ui.selectable_label(mode == m, label).clicked() {
                        mode = m;
                    }
                }
            });
            self.config.launch_mode = mode;

            let mut prefix = self.config.proton_prefix.clone().unwrap_or_default();
            style::text_field(ui, t.proton_prefix, &mut prefix, false, "");
            self.config.proton_prefix = if prefix.trim().is_empty() {
                None
            } else {
                Some(prefix)
            };

            let mut proton = self.config.proton_path.clone().unwrap_or_default();
            style::text_field(ui, t.proton_bin, &mut proton, false, "");
            self.config.proton_path = if proton.trim().is_empty() {
                None
            } else {
                Some(proton)
            };

            let mut steam = self.config.steam_path.clone().unwrap_or_default();
            style::text_field(ui, t.steam_root, &mut steam, false, "");
            self.config.steam_path = if steam.trim().is_empty() {
                None
            } else {
                Some(steam)
            };

            ui.add_space(16.0);
            if style::small_button(ui, t.auto_detect).clicked() {
                if let Some(prefix) = detect_proton_prefix() {
                    self.config.proton_prefix = Some(prefix.to_string_lossy().into_owned());
                }
                if let Some(bin) = detect_proton_binary() {
                    self.config.proton_path = Some(bin.to_string_lossy().into_owned());
                }
                if let Some(path) = detect_steam_install_path() {
                    self.config.steam_path = Some(path.to_string_lossy().into_owned());
                }
                if let Some(exe) = detect_game_exe() {
                    self.config.game_path = Some(exe.to_string_lossy().into_owned());
                }
                self.save_config();
                self.status = t.saved.to_string();
            }
        }

        let mut proxy_port = self.config.proxy_port;
        ui.add_space(16.0);
        ui.label(
            RichText::new(t.proxy_port)
                .size(12.5)
                .strong()
                .color(style::INK),
        );
        ui.add_space(6.0);
        ui.add(egui::DragValue::new(&mut proxy_port).range(1..=65535));
        self.config.proxy_port = proxy_port;

        let mut remote_url = self.config.remote_servers_url.clone().unwrap_or_default();
        style::text_field(ui, t.remote_list_url, &mut remote_url, false, "");
        self.config.remote_servers_url = if remote_url.trim().is_empty() {
            None
        } else {
            Some(remote_url)
        };

        // --- Advanced (collapsible) ---
        ui.add_space(16.0);
        if style::small_button(
            ui,
            if self.advanced {
                t.hide_advanced
            } else {
                t.show_advanced
            },
        )
        .clicked()
        {
            self.advanced = !self.advanced;
        }
        if self.advanced {
            let mut background = self.config.custom_background.clone().unwrap_or_default();
            style::text_field(ui, t.custom_background, &mut background, false, "");
            ui.horizontal(|ui| {
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if style::small_button(ui, t.browse).clicked() {
                        if let Some(path) = rfd::FileDialog::new()
                            .add_filter("Gambar", &["png", "jpg", "jpeg", "webp"])
                            .add_filter("Semua file", &["*"])
                            .pick_file()
                        {
                            background = path.to_string_lossy().to_string();
                            self.config.custom_background = Some(background.clone());
                            self.background =
                                style::load_background(ui.ctx(), self.config.custom_background());
                        }
                    }
                });
            });
            self.config.custom_background = if background.trim().is_empty() {
                None
            } else {
                Some(background)
            };

            ui.add_space(16.0);
            ui.horizontal(|ui| {
                if style::small_button(ui, t.install_cert).clicked() {
                    self.install_certificate();
                }
                if style::small_button(ui, t.open_cert_manager).clicked() {
                    self.open_cert_manager();
                }
            });
            if !self.cert_note.is_empty() {
                ui.add_space(8.0);
                ui.label(
                    RichText::new(&self.cert_note)
                        .size(12.5)
                        .color(style::SLATE),
                );
            }
        }

        // --- Server lokal (Offline) ---
        ui.add_space(16.0);
        ui.label(
            RichText::new(t.offline_title)
                .size(16.0)
                .strong()
                .color(style::INK),
        );
        ui.add_space(6.0);
        ui.label(RichText::new(t.offline_desc).size(13.5).color(style::SLATE));
        ui.add_space(12.0);
        let local_running = self.local_server.is_some();
        let detected = detect(self.config.repo_path(), self.config.local_server_exe());
        ui.horizontal(|ui| {
            let status = if local_running {
                t.server_running
            } else {
                t.server_stopped
            };
            ui.label(
                RichText::new(status)
                    .size(13.5)
                    .strong()
                    .color(if local_running {
                        style::ONLINE_TEXT
                    } else {
                        style::SLATE
                    }),
            );
            if !self.local_server_status.is_empty() {
                ui.small(&self.local_server_status);
            }
        });
        ui.add_space(8.0);
        match &detected {
            Some(kind) => {
                ui.label(RichText::new(kind.describe()).size(12.5).color(style::SLATE));
            }
            None => {
                ui.colored_label(
                    egui::Color32::from_rgb(232, 180, 110),
                    t.err_repo_missing,
                );
            }
        }

        let mut repo = self.config.repo_path.clone().unwrap_or_default();
        style::text_field(ui, t.repo_path, &mut repo, false, "");
        self.config.repo_path = if repo.trim().is_empty() {
            None
        } else {
            Some(repo)
        };

        let mut local_exe = self.config.local_server_exe.clone().unwrap_or_default();
        style::text_field(ui, t.server_exe, &mut local_exe, false, "");
        self.config.local_server_exe = if local_exe.trim().is_empty() {
            None
        } else {
            Some(local_exe)
        };

        let mut local_port = self.config.local_server_port;
        ui.add_space(16.0);
        ui.label(
            RichText::new(t.local_port)
                .size(12.5)
                .strong()
                .color(style::INK),
        );
        ui.add_space(6.0);
        ui.add(egui::DragValue::new(&mut local_port).range(1..=65535));
        self.config.local_server_port = local_port;

        ui.add_space(16.0);
        ui.horizontal(|ui| {
            if style::small_button(ui, t.detect).clicked() {
                if let Some(found) = crate::local_server::detect_repo(self.config.repo_path()) {
                    self.config.repo_path = Some(found.to_string_lossy().into_owned());
                    self.save_config();
                    self.log(format!("Repo detected: {}", found.display()));
                }
            }
            if style::small_button(ui, t.save).clicked() {
                self.save_config();
                self.status = t.saved.to_string();
            }
            if !local_running {
                if style::small_button(ui, t.start_server).clicked() {
                    match detect(self.config.repo_path(), self.config.local_server_exe()) {
                        Some(kind) => match RunningLocalServer::start(&kind) {
                            Ok(server) => {
                                self.local_server = Some(server);
                                self.local_server_status = t.server_starting.to_string();
                                self.log(format!("Local server started: {}", kind.describe()));
                            }
                            Err(err) => {
                                self.log(format!("Local server start failed: {err:#}"));
                                self.local_server_status =
                                    format!("{}: {err:#}", t.launch_failed);
                            }
                        },
                        None => {
                            self.local_server_status = t.err_repo_missing.to_string();
                        }
                    }
                }
            } else if style::small_button(ui, t.stop_server).clicked() {
                self.stop_local_server();
            }
        });

        // --- Log ---
        ui.add_space(16.0);
        ui.horizontal(|ui| {
            ui.label(
                RichText::new(t.logs_title)
                    .size(16.0)
                    .strong()
                    .color(style::INK),
            );
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if style::small_button(ui, t.clear_logs).clicked() {
                    self.logs.clear();
                }
            });
        });
        ui.add_space(8.0);
        let logs = self.logs.clone();
        egui::ScrollArea::vertical()
            .max_height(140.0)
            .stick_to_bottom(true)
            .show(ui, |ui| {
                for line in &logs {
                    ui.label(
                        RichText::new(line)
                            .size(12.0)
                            .color(style::SLATE)
                            .monospace(),
                    );
                }
            });

        // --- Reset ---
        ui.add_space(16.0);
        ui.label(RichText::new(t.reset_official_hint).size(12.5).color(style::SLATE));
        ui.add_space(8.0);
        if style::small_button(ui, t.reset_official).clicked() {
            match self.reset_to_official() {
                Ok(()) => {
                    let msg = t.reset_done.to_string();
                    self.status = msg.clone();
                    self.log(msg);
                }
                Err(err) => {
                    let msg = format!("{err:#}");
                    self.status = msg.clone();
                    self.log(msg);
                }
            }
        }

        self.status_line(ui);
    }

    /// One toggle row (mockup `.setrow`): label on the left, a toggle on
    /// the right, divider below. The label itself toggles the switch.
    fn setrow(ui: &mut egui::Ui, label: &str, on: &mut bool) {
        ui.add_space(13.0);
        ui.horizontal(|ui| {
            let label_resp = ui.add(
                egui::Label::new(RichText::new(label).size(14.5).strong().color(style::INK))
                    .sense(egui::Sense::click()),
            );
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                style::toggle(ui, on);
            });
            if label_resp.clicked() {
                *on = !*on;
            }
        });
        ui.add_space(13.0);
        ui.separator();
    }

    /// Apply the Settings "Server" field to the selected server entry.
    /// Only writes when the address actually changed (a manual override is
    /// created); the bundled entry itself is never mutated.
    fn apply_settings_server_field(&mut self) {
        let PlayTarget::Server(id) = self.config.play_target.clone() else {
            return;
        };
        let addr = self.settings_server_addr.trim().to_string();
        if addr.is_empty() {
            return;
        }
        let Ok((host, port)) = servers::parse_address(&addr, 30035) else {
            return;
        };
        let canonical = format!("{host}:{port}");
        if self
            .selected_server()
            .map(|s| s.address())
            .as_deref()
            == Some(canonical.as_str())
        {
            return;
        }
        let name = self
            .selected_server()
            .map(|s| s.name)
            .unwrap_or_else(|| host.clone());
        let description = self
            .selected_server()
            .map(|s| s.description)
            .unwrap_or_default();
        let region = self
            .selected_server()
            .map(|s| s.region)
            .unwrap_or_default();
        let entry = ServerEntry {
            id: id.clone(),
            name,
            host,
            port,
            description,
            region,
            source: ServerSource::Manual,
        };
        if let Some(existing) = self
            .config
            .manual_servers
            .iter_mut()
            .find(|s| s.id == id)
        {
            *existing = entry.clone();
        } else {
            self.config.manual_servers.push(entry.clone());
        }
        self.settings_server_addr = entry.address();
        self.settings_server_sync = Some(id);
    }

    // ======== Setup modal (white card) ========
    fn ui_setup_modal(&mut self, ctx: &egui::Context) {
        if !self.show_setup {
            return;
        }
        let t = self.t();
        let mut close = false;
        let mut go_settings = false;
        let mut pick_game = false;
        let mut game_path = self.config.game_path.clone().unwrap_or_default();
        egui::Window::new(t.setup_title)
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
            .show(ctx, |ui| {
                ui.set_width(430.0);
                ui.add_space(6.0);
                ui.label(RichText::new(t.setup_body).size(14.0).color(style::INK));
                ui.add_space(12.0);
                style::text_field(ui, t.game_executable, &mut game_path, false, "");
                ui.add_space(12.0);
                ui.horizontal(|ui| {
                    if style::small_button(ui, t.browse).clicked() {
                        pick_game = true;
                    }
                    if style::small_button(ui, t.auto_detect).clicked() {
                        #[cfg(target_os = "linux")]
                        {
                            if self.config.game_path.is_none() {
                                if let Some(p) = detect_game_exe() {
                                    self.config.game_path =
                                        Some(p.to_string_lossy().into_owned());
                                }
                            }
                            if self.config.proton_prefix.is_none() {
                                if let Some(p) = detect_proton_prefix() {
                                    self.config.proton_prefix =
                                        Some(p.to_string_lossy().into_owned());
                                }
                            }
                            if self.config.proton_path.is_none() {
                                if let Some(p) = detect_proton_binary() {
                                    self.config.proton_path =
                                        Some(p.to_string_lossy().into_owned());
                                }
                            }
                            if self.config.steam_path.is_none() {
                                if let Some(p) = detect_steam_install_path() {
                                    self.config.steam_path =
                                        Some(p.to_string_lossy().into_owned());
                                }
                            }
                        }
                        self.save_config();
                    }
                    if style::small_button(ui, t.tab_settings).clicked() {
                        go_settings = true;
                    }
                });
                ui.add_space(12.0);
                if style::dark_button(ui, &t.save.to_uppercase()).clicked() {
                    close = true;
                }
                if style::ghost_button(ui, t.cancel).clicked() {
                    close = true;
                }
            });
        if pick_game {
            if let Some(path) = rfd::FileDialog::new()
                .add_filter("Executable", &["exe"])
                .add_filter("Semua file", &["*"])
                .pick_file()
            {
                game_path = path.to_string_lossy().to_string();
            }
        }
        self.config.game_path = if game_path.trim().is_empty() {
            None
        } else {
            Some(game_path)
        };
        if close {
            self.show_setup = false;
            self.save_config();
        }
        if go_settings {
            self.show_setup = false;
            self.tab = Tab::Settings;
            self.save_config();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::atomic::AtomicUsize;

    /// Tiny HTTP server for the pre-flight tests: every request gets the
    /// same canned JSON body (after `delay`, if any). Returns the login
    /// URL and the number of requests received so far. Each connection is
    /// handled on its own thread so a slow reply cannot stall the next
    /// request.
    fn mock_server(body: &'static str, delay: Duration) -> (String, Arc<AtomicUsize>) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock server");
        let port = listener.local_addr().expect("mock addr").port();
        let count = Arc::new(AtomicUsize::new(0));
        let count_clone = count.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else {
                    continue;
                };
                let count = count_clone.clone();
                std::thread::spawn(move || {
                    let mut buf = [0u8; 4096];
                    let _ = stream.read(&mut buf);
                    count.fetch_add(1, Ordering::Relaxed);
                    if !delay.is_zero() {
                        std::thread::sleep(delay);
                    }
                    let response = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = stream.write_all(response.as_bytes());
                });
            }
        });
        (format!("http://127.0.0.1:{port}/api/login"), count)
    }

    /// Fast policy so the retry tests finish in ~1s instead of ~30s.
    fn fast_policy() -> PreflightPolicy {
        PreflightPolicy {
            backoffs: [
                Duration::from_millis(10),
                Duration::from_millis(20),
                Duration::from_millis(40),
            ],
            total_budget: Duration::from_secs(5),
            request_timeout: Duration::from_millis(200),
        }
    }

    /// Run the retry loop against a mock URL and collect the retry
    /// progress reports it sent. (The final Done is sent by the caller in
    /// production, so only Retrying updates appear here.)
    fn run(url: String, policy: &PreflightPolicy) -> (Result<(), String>, Vec<(u32, u32)>) {
        let (tx, rx) = mpsc::channel();
        let result = preflight_auth_with_retry(
            url,
            "tester".to_string(),
            "secret".to_string(),
            "unreachable".to_string(),
            policy,
            tx,
        );
        let mut retries = Vec::new();
        while let Ok(update) = rx.try_recv() {
            if let PreflightUpdate::Retrying { retry, total } = update {
                retries.push((retry, total));
            }
        }
        (result, retries)
    }

    #[test]
    fn busy_is_retried_three_times() {
        let (url, count) = mock_server(
            r#"{"success": false, "msg": "Server is busy. Please try again."}"#,
            Duration::from_secs(0),
        );
        let policy = fast_policy();
        let (result, retries) = run(url, &policy);
        assert_eq!(result, Err(SERVER_BUSY_MSG.to_string()));
        assert_eq!(count.load(Ordering::Relaxed), 4);
        assert_eq!(retries, vec![(1, 3), (2, 3), (3, 3)]);
    }

    #[test]
    fn wrong_password_is_not_retried() {
        let (url, count) = mock_server(
            r#"{"success": false, "msg": "Incorrect password."}"#,
            Duration::from_secs(0),
        );
        let policy = fast_policy();
        let (result, retries) = run(url, &policy);
        assert_eq!(result, Err("Incorrect password.".to_string()));
        assert_eq!(count.load(Ordering::Relaxed), 1);
        assert!(retries.is_empty());
    }

    #[test]
    fn success_on_first_try() {
        let (url, count) = mock_server(r#"{"success": true}"#, Duration::from_secs(0));
        let policy = fast_policy();
        let (result, retries) = run(url, &policy);
        assert_eq!(result, Ok(()));
        assert_eq!(count.load(Ordering::Relaxed), 1);
        assert!(retries.is_empty());
    }

    #[test]
    fn timeout_is_retried() {
        // The mock answers after 500ms; the policy times out at 200ms.
        let (url, count) = mock_server(r#"{"success": true}"#, Duration::from_millis(500));
        let policy = fast_policy();
        let (result, retries) = run(url, &policy);
        assert_eq!(result, Err("unreachable".to_string()));
        assert_eq!(count.load(Ordering::Relaxed), 4);
        assert_eq!(retries, vec![(1, 3), (2, 3), (3, 3)]);
    }
}

use crate::i18n::Locale;
use crate::servers::ServerEntry;
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum ServerMode {
    Official,
    #[default]
    Private,
}

impl ServerMode {
    pub fn label(self) -> &'static str {
        match self {
            ServerMode::Official => "Official server",
            ServerMode::Private => "Private server",
        }
    }
}

/// Where the big PLAY button connects to.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum PlayTarget {
    Offline,
    Official,
    Server(String),
}

impl Default for PlayTarget {
    fn default() -> Self {
        PlayTarget::Server("ofps-global".to_string())
    }
}

/// How the game process should be started on the current platform.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum LaunchMode {
    /// Windows: spawn launcher.exe / OverField.exe directly.
    Native,
    /// Linux: run the Proton binary directly (`proton run <game.exe>`).
    /// `Steam` is accepted for backwards compatibility with old config.toml files.
    #[serde(alias = "Steam")]
    Proton,
    /// Linux: `WINEPREFIX=... wine <game.exe>`.
    Wine,
}

impl Default for LaunchMode {
    fn default() -> Self {
        #[cfg(target_os = "windows")]
        {
            LaunchMode::Native
        }
        #[cfg(not(target_os = "windows"))]
        {
            LaunchMode::Proton
        }
    }
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Config {
    pub game_path: Option<String>,
    pub server_ip: String,
    pub server_port: u16,
    pub proxy_port: u16,
    pub mode: ServerMode,
    pub launch_mode: LaunchMode,
    /// Steam Proton prefix, e.g. ~/.local/share/Steam/steamapps/compatdata/3879660/pfx
    pub proton_prefix: Option<String>,
    /// Proton runner, e.g. ~/.local/share/Steam/steamapps/common/Proton - Experimental/proton
    #[serde(default)]
    pub proton_path: Option<String>,
    /// Steam install root used for STEAM_COMPAT_CLIENT_INSTALL_PATH.
    #[serde(default)]
    pub steam_path: Option<String>,

    #[serde(default)]
    pub locale: Locale,
    #[serde(default)]
    pub play_target: PlayTarget,
    /// Servers added by the user. Bundled servers are merged at runtime.
    #[serde(default)]
    pub manual_servers: Vec<ServerEntry>,
    /// Last successful remote server list, cached for offline use.
    #[serde(default)]
    pub remote_servers: Vec<ServerEntry>,
    #[serde(default)]
    pub remote_servers_url: Option<String>,
    #[serde(default)]
    pub repo_path: Option<String>,
    #[serde(default)]
    pub local_server_exe: Option<String>,
    #[serde(default = "default_local_server_port")]
    pub local_server_port: u16,
    #[serde(default)]
    pub custom_background: Option<String>,
    #[serde(default)]
    pub show_advanced: bool,
    /// Last username used for login, pre-filled in the login card.
    /// The password is never stored in this file.
    #[serde(default)]
    pub saved_username: Option<String>,
    /// Whether the login password is kept in the OS keyring.
    #[serde(default)]
    pub remember_login: bool,
    /// Whether PLAY verifies the credentials with the server first
    /// (pre-flight). Off skips the check and launches directly.
    /// v5 Settings toggle; default on (previous behaviour).
    #[serde(default = "default_true")]
    pub preflight: bool,
    /// Whether PLAY installs the KALEIDO hosts block so the game reaches
    /// the local proxy. Off leaves the hosts file alone (the game then
    /// talks to the official servers). v5 Settings toggle; default on
    /// (previous behaviour).
    #[serde(default = "default_true")]
    pub auto_hosts: bool,
}

fn default_local_server_port() -> u16 {
    21000
}

impl Default for Config {
    fn default() -> Self {
        Self {
            game_path: platform_default_game_path(),
            server_ip: "nyanpo.my.id".to_string(),
            server_port: 30035,
            proxy_port: 8080,
            mode: ServerMode::Private,
            launch_mode: LaunchMode::default(),
            proton_prefix: platform_default_prefix(),
            proton_path: platform_default_proton_path(),
            steam_path: platform_default_steam_path(),
            locale: Locale::default(),
            play_target: PlayTarget::default(),
            manual_servers: Vec::new(),
            remote_servers: Vec::new(),
            remote_servers_url: None,
            repo_path: None,
            local_server_exe: None,
            local_server_port: default_local_server_port(),
            custom_background: None,
            show_advanced: false,
            saved_username: None,
            remember_login: false,
            preflight: true,
            auto_hosts: true,
        }
    }
}

fn platform_default_game_path() -> Option<String> {
    #[cfg(target_os = "linux")]
    {
        crate::platform::detect_game_exe().map(|p| p.to_string_lossy().into_owned())
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

fn platform_default_prefix() -> Option<String> {
    #[cfg(target_os = "linux")]
    {
        crate::platform::detect_proton_prefix().map(|p| p.to_string_lossy().into_owned())
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

fn platform_default_proton_path() -> Option<String> {
    #[cfg(target_os = "linux")]
    {
        crate::platform::detect_proton_binary().map(|p| p.to_string_lossy().into_owned())
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

fn platform_default_steam_path() -> Option<String> {
    #[cfg(target_os = "linux")]
    {
        crate::platform::detect_steam_install_path().map(|p| p.to_string_lossy().into_owned())
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

impl Config {
    pub fn path() -> PathBuf {
        if let Some(p) = std::env::var_os("OFPS_CONFIG") {
            return PathBuf::from(p);
        }

        dirs::config_dir()
            .unwrap_or_else(|| PathBuf::from("."))
            .join("ofps-launcher")
            .join("config.toml")
    }

    pub fn data_dir() -> PathBuf {
        if let Some(p) = std::env::var_os("OFPS_DATA_DIR") {
            return PathBuf::from(p);
        }

        dirs::data_local_dir()
            .unwrap_or_else(|| PathBuf::from("."))
            .join("ofps-launcher")
    }

    pub fn load_or_create() -> Result<Self> {
        let path = Self::path();
        if !path.exists() {
            let cfg = Self::default();
            cfg.save()?;
            return Ok(cfg);
        }

        let raw = std::fs::read_to_string(&path)
            .with_context(|| format!("failed to read {}", path.display()))?;
        let cfg: Config =
            toml::from_str(&raw).with_context(|| format!("failed to parse {}", path.display()))?;
        Ok(cfg)
    }

    pub fn save(&self) -> Result<()> {
        let path = Self::path();
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("failed to create {}", parent.display()))?;
        }
        let raw = toml::to_string_pretty(self)?;
        std::fs::write(&path, raw)
            .with_context(|| format!("failed to write {}", path.display()))?;
        Ok(())
    }

    pub fn game_path(&self) -> Option<&Path> {
        self.game_path.as_deref().map(Path::new)
    }

    pub fn proton_prefix(&self) -> Option<&Path> {
        self.proton_prefix.as_deref().map(Path::new)
    }

    pub fn proton_path(&self) -> Option<&Path> {
        self.proton_path.as_deref().map(Path::new)
    }

    pub fn steam_path(&self) -> Option<&Path> {
        self.steam_path.as_deref().map(Path::new)
    }

    pub fn repo_path(&self) -> Option<&Path> {
        self.repo_path.as_deref().map(Path::new)
    }

    pub fn local_server_exe(&self) -> Option<&Path> {
        self.local_server_exe.as_deref().map(Path::new)
    }

    pub fn custom_background(&self) -> Option<&Path> {
        self.custom_background.as_deref().map(Path::new)
    }
}

use crate::config::LaunchMode;
use anyhow::Result;
use std::net::SocketAddr;
use std::path::Path;

type RestoreFn = Box<dyn FnOnce() -> Result<()> + Send>;

#[allow(dead_code)]
#[derive(Debug, Clone, Default)]
pub struct ProxySettings {
    pub enabled: Option<u32>,
    pub server: Option<String>,
    pub override_list: Option<String>,
}

/// Everything a platform needs in order to trust the local intercepting CA.
pub struct CertInstallContext<'a> {
    #[allow(dead_code)]
    pub ca_der: &'a [u8],
    #[allow(dead_code)]
    pub ca_cer_path: &'a Path,
    #[allow(dead_code)]
    pub proton_prefix: Option<&'a Path>,
    #[allow(dead_code)]
    pub proton_path: Option<&'a Path>,
    #[allow(dead_code)]
    pub steam_path: Option<&'a Path>,
    #[allow(dead_code)]
    pub launch_mode: LaunchMode,
}

/// Chromium/CEF WebView ignores proxy environment variables on some platforms.
/// Passing this switch to the game executable forces its WebView requests through
/// the launcher's local MITM proxy.
pub fn proxy_server_arg(port: u16) -> String {
    format!("--proxy-server=http://127.0.0.1:{port}")
}

/// Everything a platform needs to build the game process command.
pub struct GameLaunchContext<'a> {
    pub game_path: Option<&'a Path>,
    /// `None` means official mode: do not inject proxy environment variables.
    #[allow(dead_code)]
    pub proxy_port: Option<u16>,
    #[allow(dead_code)]
    pub proton_prefix: Option<&'a Path>,
    #[allow(dead_code)]
    pub proton_path: Option<&'a Path>,
    #[allow(dead_code)]
    pub steam_path: Option<&'a Path>,
    pub launch_mode: LaunchMode,
}

#[cfg(target_os = "windows")]
mod windows;
#[cfg(target_os = "windows")]
pub use windows::*;

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
pub use linux::*;

#[cfg(not(any(target_os = "windows", target_os = "linux")))]
mod fallback;
#[cfg(not(any(target_os = "windows", target_os = "linux")))]
pub use fallback::*;

/// RAII guard: capture previous proxy settings, restore them on drop / game exit.
pub struct ProxyGuard {
    previous: Option<ProxySettings>,
    /// Platform extras, e.g. Wine prefix `user.reg` proxy values on Linux.
    extra_restore: Option<RestoreFn>,
}

impl ProxyGuard {
    pub fn install(addr: SocketAddr, proton_prefix: Option<&Path>) -> Result<Self> {
        let previous = capture_proxy_settings()?;
        if let Err(err) = apply_proxy(addr) {
            let _ = restore_proxy(&previous);
            return Err(err);
        }
        let extra_restore = match install_session_extras(addr, proton_prefix) {
            Ok(restore) => restore,
            Err(err) => {
                let _ = restore_proxy(&previous);
                return Err(err);
            }
        };
        Ok(Self {
            previous: Some(previous),
            extra_restore,
        })
    }

    pub fn restore(&mut self) -> Result<()> {
        let mut first_error = None;

        if let Some(restore) = self.extra_restore.take() {
            if let Err(err) = restore() {
                log::error!("failed to restore platform proxy extras: {err:#}");
                first_error = Some(err);
            }
        }
        if let Some(prev) = self.previous.take() {
            if let Err(err) = restore_proxy(&prev) {
                log::error!("failed to restore system proxy: {err:#}");
                if first_error.is_none() {
                    first_error = Some(err);
                }
            }
        }

        match first_error {
            Some(err) => Err(err),
            None => Ok(()),
        }
    }
}

impl Drop for ProxyGuard {
    fn drop(&mut self) {
        if let Err(err) = self.restore() {
            log::error!("failed to restore system proxy: {err:#}");
        }
    }
}

use super::{CertInstallContext, GameLaunchContext, ProxySettings, RestoreFn};
use anyhow::{anyhow, Result};
use std::net::SocketAddr;
use std::path::Path;
use std::process::Command;

pub fn detect_proton_prefix() -> Option<std::path::PathBuf> {
    None
}

pub fn install_ca(_ctx: &CertInstallContext) -> Result<()> {
    Err(anyhow!("CA install is not implemented on this platform"))
}

pub fn open_cert_manager(_prefix: Option<&Path>, _proton_path: Option<&Path>) -> Result<()> {
    Err(anyhow!("Cert manager is not implemented on this platform"))
}

pub fn install_session_extras(
    _addr: SocketAddr,
    _proton_prefix: Option<&Path>,
) -> Result<Option<RestoreFn>> {
    Ok(None)
}

pub fn capture_proxy_settings() -> Result<ProxySettings> {
    Ok(ProxySettings::default())
}

pub fn apply_proxy(_addr: SocketAddr) -> Result<()> {
    Ok(())
}

pub fn restore_proxy(_previous: &ProxySettings) -> Result<()> {
    Ok(())
}

pub fn reset_proxy_to_official(_proton_prefix: Option<&Path>) -> Result<()> {
    Ok(())
}

pub fn build_game_command(_ctx: &GameLaunchContext) -> Result<Command> {
    Err(anyhow!("Game launch is not implemented on this platform"))
}

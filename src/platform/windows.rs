use super::{proxy_server_arg, CertInstallContext, GameLaunchContext, ProxySettings, RestoreFn};
use crate::config::LaunchMode;
use anyhow::{anyhow, bail, Context, Result};
use std::ffi::c_void;
use std::net::SocketAddr;
use std::path::Path;
use std::process::Command;
use windows::core::w;
use windows::Win32::Foundation::{LPARAM, WPARAM};
use windows::Win32::Networking::WinInet::{
    InternetSetOptionW, INTERNET_OPTION_REFRESH, INTERNET_OPTION_SETTINGS_CHANGED,
};
use windows::Win32::Security::Cryptography::{
    CertAddCertificateContextToStore, CertCloseStore, CertCreateCertificateContext,
    CertFreeCertificateContext, CertOpenStore, CERT_OPEN_STORE_FLAGS, CERT_QUERY_ENCODING_TYPE,
    CERT_STORE_ADD_REPLACE_EXISTING, CERT_STORE_PROV_SYSTEM_W, CERT_SYSTEM_STORE_CURRENT_USER,
    X509_ASN_ENCODING,
};
use windows::Win32::System::Registry::{
    RegCloseKey, RegOpenKeyExW, RegQueryValueExW, RegSetValueExW, HKEY, HKEY_CURRENT_USER,
    KEY_READ, KEY_WRITE, REG_DWORD, REG_SZ,
};
use windows::Win32::UI::WindowsAndMessaging::{
    SendMessageTimeoutW, HWND_BROADCAST, SMTO_ABORTIFHUNG, WM_SETTINGCHANGE,
};

const SETTINGS_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings";

#[allow(dead_code)]
pub fn detect_proton_prefix() -> Option<std::path::PathBuf> {
    None
}

/// Import the generated CA into HKCU\ROOT (Trusted Root Certification Authorities).
pub fn install_ca(ctx: &CertInstallContext) -> Result<()> {
    unsafe {
        let cert = CertCreateCertificateContext(X509_ASN_ENCODING, ctx.ca_der);
        if cert.is_null() {
            bail!("CertCreateCertificateContext failed");
        }

        let store = CertOpenStore(
            CERT_STORE_PROV_SYSTEM_W,
            CERT_QUERY_ENCODING_TYPE(0),
            None,
            CERT_OPEN_STORE_FLAGS(CERT_SYSTEM_STORE_CURRENT_USER),
            Some(w!("ROOT").as_ptr() as *const c_void),
        )
        .context("failed to open Windows ROOT certificate store")?;

        let result = CertAddCertificateContextToStore(
            store,
            cert as *const _,
            CERT_STORE_ADD_REPLACE_EXISTING,
            None,
        )
        .context("CertAddCertificateContextToStore failed");

        let _ = CertCloseStore(store, 0);
        let _ = CertFreeCertificateContext(Some(cert as *const _));
        result?;
    }
    Ok(())
}

/// Open certmgr.msc for manual inspection/import.
pub fn open_cert_manager(_prefix: Option<&Path>, _proton_path: Option<&Path>) -> Result<()> {
    Command::new("certmgr.msc")
        .spawn()
        .context("failed to open certmgr.msc")?;
    Ok(())
}

fn open_settings_key() -> Result<HKEY> {
    let mut key = HKEY::default();
    // `w!` only accepts literals, so build the path dynamically as UTF-16.
    let path: Vec<u16> = SETTINGS_KEY.encode_utf16().chain(Some(0)).collect();
    let path = windows::core::PCWSTR::from_raw(path.as_ptr());
    unsafe {
        RegOpenKeyExW(HKEY_CURRENT_USER, path, 0, KEY_READ | KEY_WRITE, &mut key)
            .ok()
            .context("failed to open WinINet Internet Settings registry key")?;
    }
    Ok(key)
}

fn query_dword(key: HKEY, name: windows::core::PCWSTR) -> Option<u32> {
    let mut value = 0u32;
    let mut len = std::mem::size_of::<u32>() as u32;
    let mut ty = REG_DWORD;
    let ok = unsafe {
        RegQueryValueExW(
            key,
            name,
            None,
            Some(&mut ty),
            Some(&mut value as *mut u32 as *mut u8),
            Some(&mut len),
        )
        .is_ok()
    };
    if ok && ty == REG_DWORD {
        Some(value)
    } else {
        None
    }
}

fn query_string(key: HKEY, name: windows::core::PCWSTR) -> Option<String> {
    let mut len = 0u32;
    let mut ty = REG_SZ;
    let size_ok =
        unsafe { RegQueryValueExW(key, name, None, Some(&mut ty), None, Some(&mut len)).is_ok() };
    if !size_ok || ty != REG_SZ || len == 0 {
        return None;
    }

    let units = len as usize / 2;
    let mut buf = vec![0u16; units + 1];
    let ok = unsafe {
        RegQueryValueExW(
            key,
            name,
            None,
            Some(&mut ty),
            Some(buf.as_mut_ptr() as *mut u8),
            Some(&mut len),
        )
        .is_ok()
    };
    if !ok {
        return None;
    }
    let used = (len as usize / 2).min(units);
    Some(String::from_utf16_lossy(&buf[..used]))
}

fn set_dword(key: HKEY, name: windows::core::PCWSTR, value: u32) -> Result<()> {
    let bytes = value.to_ne_bytes();
    unsafe {
        RegSetValueExW(key, name, 0, REG_DWORD, Some(&bytes))
            .ok()
            .context("RegSetValueExW(REG_DWORD) failed")?;
    }
    Ok(())
}

fn set_string(key: HKEY, name: windows::core::PCWSTR, value: &str) -> Result<()> {
    // REG_SZ must include the UTF-16 null terminator.
    let wide: Vec<u16> = value.encode_utf16().chain(Some(0)).collect();
    let bytes: Vec<u8> = wide.iter().flat_map(|unit| unit.to_ne_bytes()).collect();
    unsafe {
        RegSetValueExW(key, name, 0, REG_SZ, Some(&bytes))
            .ok()
            .context("RegSetValueExW(REG_SZ) failed")?;
    }
    Ok(())
}

fn refresh_internet_settings() {
    unsafe {
        let _ = SendMessageTimeoutW(
            HWND_BROADCAST,
            WM_SETTINGCHANGE,
            WPARAM(0),
            LPARAM(0),
            SMTO_ABORTIFHUNG,
            2000,
            None,
        );
        let _ = InternetSetOptionW(None, INTERNET_OPTION_SETTINGS_CHANGED, None, 0);
        let _ = InternetSetOptionW(None, INTERNET_OPTION_REFRESH, None, 0);
    }
}

#[allow(dead_code)]
pub fn install_session_extras(
    _addr: SocketAddr,
    _proton_prefix: Option<&Path>,
) -> Result<Option<RestoreFn>> {
    // Windows system proxy is handled entirely by apply_proxy/restore_proxy.
    Ok(None)
}

pub fn capture_proxy_settings() -> Result<ProxySettings> {
    let key = open_settings_key()?;
    let settings = ProxySettings {
        enabled: query_dword(key, w!("ProxyEnable")),
        server: query_string(key, w!("ProxyServer")),
        override_list: query_string(key, w!("ProxyOverride")),
    };
    unsafe {
        let _ = RegCloseKey(key);
    }
    Ok(settings)
}

pub fn apply_proxy(addr: SocketAddr) -> Result<()> {
    let server = format!("{}:{}", addr.ip(), addr.port());
    let key = open_settings_key()?;
    let result = (|| -> Result<()> {
        set_dword(key, w!("ProxyEnable"), 1)?;
        set_string(key, w!("ProxyServer"), &server)?;
        set_string(key, w!("ProxyOverride"), "<local>")?;
        Ok(())
    })();
    unsafe {
        let _ = RegCloseKey(key);
    }
    result?;
    refresh_internet_settings();
    log::info!("Windows system proxy enabled: {server}");
    Ok(())
}

pub fn restore_proxy(previous: &ProxySettings) -> Result<()> {
    let key = open_settings_key()?;
    let result = (|| -> Result<()> {
        // If there was no previous ProxyEnable value, disable it (requirement).
        set_dword(key, w!("ProxyEnable"), previous.enabled.unwrap_or(0))?;
        set_string(
            key,
            w!("ProxyServer"),
            previous.server.as_deref().unwrap_or(""),
        )?;
        set_string(
            key,
            w!("ProxyOverride"),
            previous.override_list.as_deref().unwrap_or(""),
        )?;
        Ok(())
    })();
    unsafe {
        let _ = RegCloseKey(key);
    }
    result?;
    refresh_internet_settings();
    log::info!("Windows system proxy restored");
    Ok(())
}

/// Reset a leftover launcher proxy to the official (unproxied) state.
/// Only acts when the current proxy is a loopback proxy (i.e. ours);
/// a foreign proxy (e.g. the user's own) is left alone.
pub fn reset_proxy_to_official(_proton_prefix: Option<&Path>) -> Result<()> {
    let current = capture_proxy_settings()?;
    let is_loopback = current.enabled.unwrap_or(0) != 0
        && current.server.as_deref().is_some_and(|server| {
            server.starts_with("127.0.0.1:") || server.starts_with("localhost:")
        });
    if !is_loopback {
        return Ok(());
    }
    restore_proxy(&ProxySettings::default())
}

pub fn build_game_command(ctx: &GameLaunchContext) -> Result<Command> {
    if ctx.launch_mode != LaunchMode::Native {
        return Err(anyhow!("Windows only supports Native launch mode"));
    }
    let game = ctx
        .game_path
        .ok_or_else(|| anyhow!("Select launcher.exe or OverField.exe first"))?;
    if !game.is_file() {
        bail!("Game executable not found: {}", game.display());
    }
    let mut cmd = Command::new(game);
    if let Some(port) = ctx.proxy_port {
        let arg = proxy_server_arg(port);
        log::info!("Injecting WebView proxy switch: {arg}");
        cmd.arg(arg);
    }
    Ok(cmd)
}

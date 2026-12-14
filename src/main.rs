#![cfg_attr(target_os = "windows", windows_subsystem = "windows")]

mod app;
mod cert;
mod config;
mod hosts;
mod i18n;
mod local_server;
mod login;
mod platform;
mod preflight;
mod proxy;
mod servers;
#[cfg(target_os = "linux")]
mod setcap;
mod style;

use app::LauncherApp;

fn main() -> eframe::Result<()> {
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info")).init();

    // Linux: binding 127.0.0.1:443/80 needs a file capability. Apply it
    // once via a polkit prompt instead of asking the user to type setcap;
    // the user should only ever need `chmod +x`.
    #[cfg(target_os = "linux")]
    setcap::ensure_privileged_bind();

    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([1280.0, 720.0])
            .with_min_inner_size([980.0, 640.0])
            .with_title("Kaleido Open Launcher"),
        ..Default::default()
    };

    eframe::run_native(
        "Kaleido Open Launcher",
        options,
        Box::new(|cc| Ok(Box::new(LauncherApp::new(cc)))),
    )
}

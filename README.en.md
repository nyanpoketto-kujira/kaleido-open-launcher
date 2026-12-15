# Kaleido Open Launcher (KOL)

[Bahasa Indonesia](README.md) · **English**

A Rust/eframe launcher that runs the game with a built-in local proxy — no Python,
mitmproxy, or Steam Launch Options needed.

**Download ready-to-use binaries (Windows/Linux):** https://kaleido.nyanpo.my.id ·
**Community Discord:** https://discord.gg/wHn74QRYVC

## Build

```bash
# Linux
cargo build --release
# -> target/release/ofps-launcher

# Windows (cross-compile from Linux with MinGW)
CC_x86_64_pc_windows_gnu=x86_64-w64-mingw32-gcc \
AR_x86_64_pc_windows_gnu=x86_64-w64-mingw32-ar \
CARGO_TARGET_X86_64_PC_WINDOWS_GNU_LINKER=x86_64-w64-mingw32-gcc \
cargo build --release --target x86_64-pc-windows-gnu
# -> target/x86_64-pc-windows-gnu/release/ofps-launcher.exe
```

NixOS: run `nix-shell` from the repo root or the `launcher/` folder.

## Linux: proxy automation without Steam Launch Options

The launcher does **not** call `steam steam://rungameid/...` (the Steam client
ignores `http_proxy` for games). Instead it:

1. Auto-detects the Proton runner (`steamapps/common/Proton*/proton`), the prefix
   (`steamapps/compatdata/3879660/pfx`), the Steam root, and `OverField.exe`.
2. Imports the CA into the **Wine prefix**, not the Linux trust store. Proton mode runs
   `<proton_bin> run certutil -addstore -f Root ca-cert.cer` with
   `STEAM_COMPAT_CLIENT_INSTALL_PATH` and `STEAM_COMPAT_DATA_PATH` (the `/pfx`
   path is stripped automatically). Standalone Wine uses
   `wine certutil -addstore Root ca-cert.cer` with `WINEPREFIX` pointing at the prefix.
3. Patches `<prefix>/user.reg` under
   `[Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings]`:
   `ProxyEnable=1`, `ProxyServer="127.0.0.1:<port>"`, `ProxyOverride="<local>"`.
4. Spawns Proton directly:

   ```text
   STEAM_COMPAT_CLIENT_INSTALL_PATH=<steam> \
   STEAM_COMPAT_DATA_PATH=<compatdata/3879660> \
   WINEPREFIX=<.../pfx> \
   http_proxy=http://127.0.0.1:<port> \
   https_proxy=http://127.0.0.1:<port> \
   <proton_bin> run <path>/OverField.exe
   ```

5. When the game exits / STOP is pressed / the launcher closes, the previous
   `user.reg` values are restored exactly (including the case where they did
   not exist before).

So there is nothing to add under Steam → Properties → Launch Options.

## Windows

- Writes `ProxyEnable=1`, `ProxyServer=127.0.0.1:<port>` to the WinINet registry
  and restores the previous values when done.
- The CA is imported into the user `ROOT` store.
- The native game is spawned directly from the selected executable.

## Proxy

`127.0.0.1:8080` (dynamic port fallback if busy). `*.inutan.com` except
`cdn-of.inutan.com` is MITM'd and forwarded to `server_ip:server_port`; other
hosts are tunneled as-is.

## Asset note

The binary files `assets/background.png` and `assets/keyart-overfield.jpg` are not
included in this repo. `src/style.rs` embeds `assets/keyart-overfield.jpg` at
compile time (`include_bytes!`), so place your own keyart file at
`assets/keyart-overfield.jpg` before building.

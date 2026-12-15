# Kaleido Open Launcher (KOL)

**Bahasa Indonesia** · [English](README.en.md)

Rust/eframe launcher yang menjalankan game dengan proxy lokal bawaan — tanpa Python,
mitmproxy, atau Steam Launch Options.

**Unduh binary siap pakai (Windows/Linux):** https://kaleido.nyanpo.my.id ·
**Discord komunitas:** https://discord.gg/wHn74QRYVC

## Build

```bash
# Linux
cargo build --release
# -> target/release/ofps-launcher

# Windows (cross-compile dari Linux dengan MinGW)
CC_x86_64_pc_windows_gnu=x86_64-w64-mingw32-gcc \
AR_x86_64_pc_windows_gnu=x86_64-w64-mingw32-ar \
CARGO_TARGET_X86_64_PC_WINDOWS_GNU_LINKER=x86_64-w64-mingw32-gcc \
cargo build --release --target x86_64-pc-windows-gnu
# -> target/x86_64-pc-windows-gnu/release/ofps-launcher.exe
```

NixOS: jalankan `nix-shell` dari root repo atau folder `launcher/`.

## Linux: otomatisasi proxy tanpa Steam Launch Options

Launcher **tidak** memanggil `steam steam://rungameid/...` (Steam client mengabaikan
`http_proxy` untuk game). Sebaliknya:

1. Deteksi otomatis Proton runner (`steamapps/common/Proton*/proton`), prefix
   (`steamapps/compatdata/3879660/pfx`), Steam root, dan `OverField.exe`.
2. Import CA ke **Wine prefix**, bukan ke trust store Linux. Mode Proton menjalankan
   `<proton_bin> run certutil -addstore -f Root ca-cert.cer` dengan
   `STEAM_COMPAT_CLIENT_INSTALL_PATH` dan `STEAM_COMPAT_DATA_PATH` (path `/pfx`
   otomatis di-strip). Wine standalone memakai `wine certutil -addstore Root ca-cert.cer`
   dengan `WINEPREFIX` ke folder prefix.
3. Patch `<prefix>/user.reg` pada
   `[Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings]`:
   `ProxyEnable=1`, `ProxyServer="127.0.0.1:<port>"`, `ProxyOverride="<local>"`.
4. Spawn Proton langsung:

   ```text
   STEAM_COMPAT_CLIENT_INSTALL_PATH=<steam> \
   STEAM_COMPAT_DATA_PATH=<compatdata/3879660> \
   WINEPREFIX=<.../pfx> \
   http_proxy=http://127.0.0.1:<port> \
   https_proxy=http://127.0.0.1:<port> \
   <proton_bin> run <path>/OverField.exe
   ```

5. Saat game keluar / STOP / launcher ditutup, nilai `user.reg` lama dikembalikan
   persis (termasuk kasus nilai sebelumnya tidak ada).

Jadi tidak perlu menambahkan apa pun di Steam → Properties → Launch Options.

## Windows

- Menulis `ProxyEnable=1`, `ProxyServer=127.0.0.1:<port>` ke WinINet registry dan
  mengembalikan nilai lama saat selesai.
- CA di-import ke user `ROOT` store.
- Game native di-spawn langsung dari executable yang dipilih.

## Proxy

`127.0.0.1:8080` (fallback port dinamis jika sibuk). `*.inutan.com` kecuali
`cdn-of.inutan.com` di-MITM dan diteruskan ke `server_ip:server_port`; host lain
ditunnelkan apa adanya.


## Catatan aset

File biner `assets/background.png` dan `assets/keyart-overfield.jpg` tidak
disertakan di repo ini. `src/style.rs` menyematkan
`assets/keyart-overfield.jpg` saat compile (`include_bytes!`), jadi letakkan
file keyart sendiri di `assets/keyart-overfield.jpg` sebelum build.

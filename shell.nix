{ pkgs ? import <nixpkgs> {} }:

let
  # Rust toolchain + build helpers.
  rustInputs = with pkgs; [
    cargo
    rustc
    pkg-config
  ];

  # Runtime libraries required by eframe/egui (winit, wgpu, X11/Wayland, fonts).
  uiLibs = with pkgs; [
    libGL
    libxkbcommon
    fontconfig
    wayland
    xorg.libX11
    xorg.libXcursor
    xorg.libXrandr
    xorg.libXi
    xorg.libxcb
  ];

  # Extra runtime libs that eframe/wgpu and the file dialog commonly need on NixOS.
  extraLibs = with pkgs; [
    vulkan-loader
    dbus
  ];

  libraryPath = pkgs.lib.makeLibraryPath (uiLibs ++ extraLibs);
in
pkgs.mkShell {
  name = "ofps-launcher";

  nativeBuildInputs = rustInputs;
  buildInputs = uiLibs ++ extraLibs;

  shellHook = ''
    # Make UI/graphics libraries visible to cargo build and cargo run.
    export LD_LIBRARY_PATH="${libraryPath}''${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"

    echo "OF-PS launcher Nix shell ready."
    echo "Build: cargo build --release"
    echo "Run:   cargo run --release"
  '';
}

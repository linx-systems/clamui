# ClamUI for Nix. The GUI is built with the store path of its own privileged
# helper and polkit policy, so it only ever runs the helper from this exact
# derivation (same version and protocol). NixOS provides pkexec as a setuid
# wrapper in /run/wrappers/bin.
{
  lib,
  stdenv,
  rustPlatform,
  fetchYarnDeps,
  yarnConfigHook,
  nodejs,
  pkg-config,
  wrapGAppsHook3,
  gettext,
  dbus,
  glib,
  glib-networking,
  gtk3,
  libsoup_3,
  webkitgtk_4_1,
  librsvg,
  sqlite,
  pkexecPath ? "/run/wrappers/bin/pkexec",
}:

let
  src = lib.fileset.toSource {
    root = ../.;
    fileset = lib.fileset.unions [
      ../AUTHORS
      ../Cargo.toml
      ../Cargo.lock
      ../signing-key.asc
      ../crates
      ../desktop
      ../data
      ../icons
      ../po
    ];
  };
  version = (lib.importTOML ../Cargo.toml).workspace.package.version;
in
rustPlatform.buildRustPackage (finalAttrs: {
  pname = "clamui";
  inherit version src;

  cargoLock.lockFile = ../Cargo.lock;

  # Frontend dependencies come from the Yarn lockfile that Bun exports for
  # the Flatpak build; it lists the native packages for x86_64 and aarch64.
  yarnOfflineCache = fetchYarnDeps {
    yarnLock = ../desktop/yarn.lock;
    hash = "sha256-72rYIkidjcbDojz5ExpnENYjaakvK1joN3YFsmtxohI=";
  };
  # The hook expects yarn.lock in the source root; it runs in desktop/ below.
  dontYarnInstallDeps = true;

  nativeBuildInputs = [
    gettext
    nodejs
    pkg-config
    wrapGAppsHook3
    yarnConfigHook
  ];

  buildInputs = [
    dbus
    glib
    glib-networking
    gtk3
    libsoup_3
    librsvg
    sqlite
    webkitgtk_4_1
  ];

  env = {
    CLAMUI_HELPER_PATH = "${placeholder "out"}/bin/clamui-apply-preferences";
    CLAMUI_POLICY_PATH = "${placeholder "out"}/share/polkit-1/actions/io.github.linx_systems.ClamUI.policy";
    CLAMUI_PKEXEC_PATH = pkexecPath;
  };

  postPatch = ''
    substituteInPlace data/io.github.linx_systems.ClamUI.policy \
      --replace-fail /usr/bin/clamui-apply-preferences "$out/bin/clamui-apply-preferences"
  '';

  postConfigure = ''
    pushd desktop
    yarnConfigHook
    popd
  '';

  preBuild = ''
    pushd desktop
    node_modules/.bin/tsc --noEmit
    node_modules/.bin/vite build
    popd
  '';

  cargoBuildFlags = [
    "--package"
    "clamui"
    "--package"
    "clamui-core"
    "--bin"
    "clamui"
    "--bin"
    "clamui-scheduled-scan"
    "--bin"
    "clamui-apply-preferences"
  ];

  # The test suite calls host tools by their FHS paths (/usr/bin/chown and
  # others), which the build sandbox does not have. CI runs it on Ubuntu.
  doCheck = false;

  postInstall = ''
    install -Dm644 data/io.github.linx_systems.ClamUI.desktop -t $out/share/applications
    install -Dm644 data/io.github.linx_systems.ClamUI.metainfo.xml -t $out/share/metainfo
    install -Dm644 data/io.github.linx_systems.ClamUI.policy -t $out/share/polkit-1/actions
    install -Dm644 icons/io.github.linx_systems.ClamUI.svg -t $out/share/icons/hicolor/scalable/apps
    install -Dm644 icons/io.github.linx_systems.ClamUI.png -t $out/share/icons/hicolor/128x128/apps
  '';

  # Only the GUI gets the GTK environment. The helper runs as root through
  # pkexec and must stay the ELF binary the policy names.
  dontWrapGApps = true;
  postFixup = ''
    wrapGApp $out/bin/clamui
  '';

  meta = {
    description = "Desktop interface for the ClamAV antivirus tools";
    homepage = "https://clamui.com";
    license = lib.licenses.mit;
    mainProgram = "clamui";
    platforms = [
      "x86_64-linux"
      "aarch64-linux"
    ];
  };
})

#!/usr/bin/env bash
# Compilation de ShellDeck pour Ubuntu (22.04 / 24.04, x86_64 ou arm64 selon la machine).
# Produit un paquet .deb et une AppImage portable dans release/.
#
# Usage, depuis la racine du projet :   bash packaging/build-ubuntu.sh
set -euo pipefail

cd "$(dirname "$0")/.."
ROOT="$PWD"
VERSION=$(grep -m1 '"version"' src-tauri/tauri.conf.json | sed -E 's/.*"([0-9.]+)".*/\1/')
ARCH=$(dpkg --print-architecture)

echo "==> ShellDeck $VERSION pour Ubuntu ($ARCH)"

PKGS="build-essential curl wget file pkg-config libssl-dev libwebkit2gtk-4.1-dev libgtk-3-dev
  libayatana-appindicator3-dev librsvg2-dev libxdo-dev libudev-dev"
MISSING=""
for p in $PKGS; do dpkg -s "$p" >/dev/null 2>&1 || MISSING="$MISSING $p"; done
if [ -n "$MISSING" ]; then
  echo "==> Dépendances système (sudo) :$MISSING"
  sudo apt-get update
  # shellcheck disable=SC2086
  sudo apt-get install -y $MISSING
fi

if ! command -v cargo >/dev/null 2>&1; then
  echo "==> Installation de Rust (rustup)"
  curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal
fi
# shellcheck disable=SC1091
source "$HOME/.cargo/env"

if ! command -v node >/dev/null 2>&1 || [ "$(node -p 'process.versions.node.split(".")[0]')" -lt 18 ]; then
  echo "==> Installation de Node.js 20"
  curl -fsSL https://deb.nodesource.com/setup_20.x | sudo -E bash -
  sudo apt-get install -y nodejs
fi

echo "==> Dépendances JavaScript"
npm ci

echo "==> Tests du cœur"
cargo test -p shelldeck-core --release

echo "==> Client RDP (processus séparé)"
TRIPLE=$(rustc -vV | sed -n 's/^host: //p')
cargo build --release --manifest-path rdp-helper/Cargo.toml
mkdir -p src-tauri/binaries
cp rdp-helper/target/release/shelldeck-rdp "src-tauri/binaries/shelldeck-rdp-$TRIPLE"

echo "==> Compilation (.deb + .rpm + AppImage)"
# Signature des mises à jour : clé dans ~/.shelldeck-signing/updater.key ou SHELLDECK_SIGNING_KEY.
KEY="${SHELLDECK_SIGNING_KEY:-$HOME/.shelldeck-signing/updater.key}"
if [ -f "$KEY" ]; then
  export TAURI_SIGNING_PRIVATE_KEY="$(cat "$KEY")" TAURI_SIGNING_PRIVATE_KEY_PASSWORD=""
  npx tauri build --bundles deb,appimage,rpm
else
  echo "   (pas de clé de signature : paquets non signés pour la mise à jour automatique)"
  npx tauri build --bundles deb,appimage,rpm --config '{"bundle":{"createUpdaterArtifacts":false}}'
fi
cargo build --release -p shelldeck-cli -p shelldeck-mcp

OUT="release/ShellDeck-$VERSION-ubuntu-$ARCH"
rm -rf "$OUT"
mkdir -p "$OUT"
cp target/release/bundle/deb/*_"$VERSION"_*.deb "$OUT/"
cp target/release/bundle/appimage/*_"$VERSION"_*.AppImage "$OUT/"
cp target/release/shelldeck-cli "$OUT/"
cp target/release/shelldeck-mcp "$OUT/"
for sig in target/release/bundle/appimage/*_"$VERSION"_*.AppImage.sig; do [ -f "$sig" ] && cp "$sig" "$OUT/"; done
chmod +x "$OUT"/*.AppImage "$OUT/shelldeck-cli" "$OUT/shelldeck-mcp"
[ -f packaging/CLI.md ] && cp packaging/CLI.md "$OUT/"
[ -f packaging/AGENT.md ] && cp packaging/AGENT.md "$OUT/"
[ -f packaging/LISEZMOI-UBUNTU.txt ] && cp packaging/LISEZMOI-UBUNTU.txt "$OUT/"
[ -f "packaging/NOUVEAUTES-$VERSION.txt" ] && cp "packaging/NOUVEAUTES-$VERSION.txt" "$OUT/"
(cd "$OUT" && sha256sum -- * > SHA256SUMS.txt)
tar -C release -czf "$OUT.tar.gz" "$(basename "$OUT")"

# Fedora / RHEL : même compilation, paquet .rpm (+ AppImage, CLI et relais MCP).
FOUT="release/ShellDeck-$VERSION-fedora-$(uname -m)"
rm -rf "$FOUT"
mkdir -p "$FOUT"
cp target/release/bundle/rpm/*-"$VERSION"-*.rpm "$FOUT/"
cp target/release/bundle/appimage/*_"$VERSION"_*.AppImage "$FOUT/"
for sig in target/release/bundle/appimage/*_"$VERSION"_*.AppImage.sig; do [ -f "$sig" ] && cp "$sig" "$FOUT/"; done
cp target/release/shelldeck-cli target/release/shelldeck-mcp "$FOUT/"
chmod +x "$FOUT"/*.AppImage "$FOUT/shelldeck-cli" "$FOUT/shelldeck-mcp"
[ -f packaging/CLI.md ] && cp packaging/CLI.md "$FOUT/"
[ -f packaging/AGENT.md ] && cp packaging/AGENT.md "$FOUT/"
(cd "$FOUT" && sha256sum -- * > SHA256SUMS.txt)
tar -C release -czf "$FOUT.tar.gz" "$(basename "$FOUT")"
echo "==> Terminé : $ROOT/$FOUT.tar.gz"

echo
echo "==> Terminé : $ROOT/$OUT.tar.gz"
ls -lh "$OUT"

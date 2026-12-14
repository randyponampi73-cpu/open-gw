#!/usr/bin/env bash
set -euo pipefail

# OPEN (`open-gw`) One-Command Installer & Launcher
# Installs `open-gw` to ~/.local/bin (no sudo required) and starts Local Mode.

REPO="randyponampi73-cpu/open-gw"
INSTALL_DIR="${OPEN_INSTALL_DIR:-$HOME/.local/bin}"
BIN_PATH="$INSTALL_DIR/open-gw"

mkdir -p "$INSTALL_DIR"

OS="$(uname -s | tr '[:upper:]' '[:lower:]')"
ARCH="$(uname -m)"
case "$ARCH" in
  x86_64|amd64) ARCH="x86_64" ;;
  arm64|aarch64) ARCH="aarch64" ;;
  *) echo "Unsupported architecture: $ARCH"; exit 1 ;;
esac

echo "Installing OPEN (open-gw) for ${OS}-${ARCH} into ${INSTALL_DIR}..."

RELEASE_URL="https://github.com/${REPO}/releases/latest/download/open-gw-${OS}-${ARCH}.tar.gz"
SHA_URL="${RELEASE_URL}.sha256"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

if curl -fsSL "$RELEASE_URL" -o "$TMP_DIR/open-gw.tar.gz" 2>/dev/null; then
  if curl -fsSL "$SHA_URL" -o "$TMP_DIR/open-gw.tar.gz.sha256" 2>/dev/null; then
    (cd "$TMP_DIR" && sha256sum -c open-gw.tar.gz.sha256 || shasum -a 256 -c open-gw.tar.gz.sha256)
  fi
  tar -xzf "$TMP_DIR/open-gw.tar.gz" -C "$TMP_DIR"
  install -m 0755 "$TMP_DIR/open-gw" "$BIN_PATH"
elif command -v cargo >/dev/null 2>&1; then
  echo "No prebuilt release artifact found yet — building open-gw from source with Cargo..."
  cargo install --git "https://github.com/${REPO}.git" --locked open-server --root "$HOME/.local"
else
  echo "Error: Prebuilt release not found and Rust/Cargo is not installed."
  echo "Install Rust (https://rustup.rs) and re-run this script."
  exit 1
fi

echo ""
echo "OPEN installed successfully at: $BIN_PATH"
echo "Start OPEN and open the One-Click Setup Wizard in your browser:"
echo ""
echo "  $BIN_PATH serve"
echo "  -> http://127.0.0.1:8080/setup"
echo ""

#!/bin/sh
# Builds and installs beskar (Amban). Doesn't assume anything but git/sudo
# is already on the box: bootstraps a C toolchain and a modern-enough Rust
# toolchain itself if either is missing or too old, then builds and installs.
set -e
cd "$(dirname "$0")"

# ratatui's proc-macro chain currently resolves to darling 0.24.x, which
# needs rustc >= 1.88. Debian/Kali/Parrot stable's apt-packaged rustc is
# routinely older than that, so don't trust whatever's already on PATH.
MIN_MINOR=88

have() { command -v "$1" >/dev/null 2>&1; }

rust_is_new_enough() {
  have cargo || return 1
  ver="$(cargo --version | awk '{print $2}')"
  minor="$(echo "$ver" | cut -d. -f2)"
  [ "${minor:-0}" -ge "$MIN_MINOR" ] 2>/dev/null
}

ensure_c_toolchain() {
  have cc && return 0
  echo "[*] no C compiler found (needed to build the bundled sqlite3) - installing one"
  if have apt-get; then sudo apt-get update -qq && sudo apt-get install -y build-essential
  elif have dnf; then sudo dnf install -y gcc make
  elif have pacman; then sudo pacman -Sy --noconfirm base-devel
  elif have apk; then sudo apk add --no-cache build-base
  elif have brew; then xcode-select --install 2>/dev/null || true
  else
    echo "error: no supported package manager found - install a C compiler (gcc/clang) and make, then re-run this script" >&2
    exit 1
  fi
}

RUSTUP_JUST_BOOTSTRAPPED=0

ensure_rust() {
  if rust_is_new_enough; then return 0; fi
  RUSTUP_JUST_BOOTSTRAPPED=1
  echo "[*] cargo is missing or older than 1.$MIN_MINOR (distro packages are often stale) - installing a current toolchain via rustup"
  if ! have rustup; then
    if have curl; then
      curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --default-toolchain stable --profile minimal
    elif have wget; then
      wget -qO- https://sh.rustup.rs | sh -s -- -y --default-toolchain stable --profile minimal
    else
      echo "error: need curl or wget to install rustup - install one of those first" >&2
      exit 1
    fi
  fi
  # shellcheck disable=SC1091
  . "$HOME/.cargo/env"
  rustup default stable
}

ensure_c_toolchain
ensure_rust

cargo build --release
sudo install -m 0755 target/release/beskar /usr/local/bin/beskar
echo "installed: $(command -v beskar)"

if [ "$RUSTUP_JUST_BOOTSTRAPPED" = "1" ]; then
  echo
  echo "*** this shell's PATH still points at the old cargo/rustc. ***"
  echo "*** 'beskar tools -y' shells out to plain 'cargo install', which would hit the same"
  echo "*** too-old-rustc error again in THIS shell. Run one of these before using it:"
  echo "***   . \"\$HOME/.cargo/env\""
  echo "*** or just open a new terminal."
fi

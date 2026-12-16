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

# --- pretty step output ---------------------------------------------------
# A real terminal gets a spinner and a clean checkmark per step, with the
# noisy command output (cargo's page of "Compiling ..." lines, apt's output,
# rustup's installer chatter) captured to a temp file and only ever shown if
# that step actually fails. Anything that isn't a tty (piped, logged, CI)
# falls back to plain "-> doing X" / "done: X" lines instead, same info, no
# control characters in the log.
if [ -t 1 ]; then
  if have tput && [ "$(tput colors 2>/dev/null || echo 0)" -ge 8 ]; then
    C_GREEN=$(tput setaf 2); C_RED=$(tput setaf 1); C_DIM=$(tput dim); C_RESET=$(tput sgr0)
  else
    C_GREEN=""; C_RED=""; C_DIM=""; C_RESET=""
  fi
  USE_SPINNER=1
  if ! sleep 0.1 2>/dev/null; then SPIN_DELAY=1; else SPIN_DELAY=0.08; fi
else
  C_GREEN=""; C_RED=""; C_DIM=""; C_RESET=""
  USE_SPINNER=0
fi

# POSIX sh has no arrays - stash the spinner frames as positional params and
# index into them with eval, so nothing ever slices a multibyte UTF-8 glyph
# by byte offset (plain 'cut -c'/substring tricks can mangle these).
spin_frame() {
  set -- '⠋' '⠙' '⠹' '⠸' '⠼' '⠴' '⠦' '⠧' '⠇' '⠏'
  n=$#
  eval "printf '%s' \"\${$(( (SPIN_I % n) + 1 ))}\""
}

# run_step LABEL cmd...  - runs cmd with its output captured; shows a spinner
# (or a plain line) while it runs; prints a check/cross when it's done; dumps
# the captured output and exits non-zero if the command failed.
run_step() {
  label="$1"; shift
  logf="$(mktemp)"
  if [ "$USE_SPINNER" = "1" ]; then
    "$@" >"$logf" 2>&1 &
    pid=$!
    SPIN_I=0
    while kill -0 "$pid" 2>/dev/null; do
      printf '\r  %s%s%s %s...  ' "$C_DIM" "$(spin_frame)" "$C_RESET" "$label"
      SPIN_I=$((SPIN_I + 1))
      sleep "$SPIN_DELAY"
    done
    # `if wait ...` (not a bare statement) so a failing step doesn't trip
    # this script's own `set -e` before the error-display branch below runs.
    if wait "$pid"; then status=0; else status=$?; fi
    printf '\r\033[K'
  else
    printf '  -> %s...\n' "$label"
    if "$@" >"$logf" 2>&1; then status=0; else status=$?; fi
  fi

  if [ "$status" -eq 0 ]; then
    printf '  %s✓%s %s\n' "$C_GREEN" "$C_RESET" "$label"
  else
    printf '  %s✗%s %s\n' "$C_RED" "$C_RESET" "$label"
    echo "${C_DIM}--- output ---${C_RESET}"
    cat "$logf"
    rm -f "$logf"
    exit "$status"
  fi
  rm -f "$logf"
}

# --- actual install steps --------------------------------------------------

rust_is_new_enough() {
  have cargo || return 1
  ver="$(cargo --version | awk '{print $2}')"
  minor="$(echo "$ver" | cut -d. -f2)"
  [ "${minor:-0}" -ge "$MIN_MINOR" ] 2>/dev/null
}

ensure_c_toolchain() {
  if have cc; then
    printf '  %s✓%s C toolchain already present\n' "$C_GREEN" "$C_RESET"
    return 0
  fi
  if have apt-get; then
    run_step "installing build-essential" sudo apt-get update -qq
    run_step "installing build-essential" sudo apt-get install -y build-essential
  elif have dnf; then
    run_step "installing gcc/make" sudo dnf install -y gcc make
  elif have pacman; then
    run_step "installing base-devel" sudo pacman -Sy --noconfirm base-devel
  elif have apk; then
    run_step "installing build-base" sudo apk add --no-cache build-base
  elif have brew; then
    xcode-select --install 2>/dev/null || true
  else
    echo "error: no supported package manager found - install a C compiler (gcc/clang) and make, then re-run this script" >&2
    exit 1
  fi
}

RUSTUP_JUST_BOOTSTRAPPED=0

ensure_rust() {
  if rust_is_new_enough; then
    printf '  %s✓%s Rust toolchain already current enough\n' "$C_GREEN" "$C_RESET"
    return 0
  fi
  RUSTUP_JUST_BOOTSTRAPPED=1
  if ! have rustup; then
    if have curl; then
      run_step "installing a current Rust toolchain via rustup" sh -c \
        'curl --proto "=https" --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --default-toolchain stable --profile minimal'
    elif have wget; then
      run_step "installing a current Rust toolchain via rustup" sh -c \
        'wget -qO- https://sh.rustup.rs | sh -s -- -y --default-toolchain stable --profile minimal'
    else
      echo "error: need curl or wget to install rustup - install one of those first" >&2
      exit 1
    fi
  fi
  # shellcheck disable=SC1091
  . "$HOME/.cargo/env"
  run_step "selecting the stable toolchain" rustup default stable
}

ensure_c_toolchain
ensure_rust
run_step "building beskar (release)" cargo build --release
run_step "installing to /usr/local/bin/beskar" sudo install -m 0755 target/release/beskar /usr/local/bin/beskar
echo "installed: $(command -v beskar)"

if [ "$RUSTUP_JUST_BOOTSTRAPPED" = "1" ]; then
  echo
  echo "*** this shell's PATH still points at the old cargo/rustc. ***"
  echo "*** 'beskar tools -y' shells out to plain 'cargo install', which would hit the same"
  echo "*** too-old-rustc error again in THIS shell. Run one of these before using it:"
  echo "***   . \"\$HOME/.cargo/env\""
  echo "*** or just open a new terminal."
fi

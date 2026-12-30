#!/usr/bin/env bash
# Fresh-machine bootstrap script for messenger-server, the Rust CLI, and the web client.
#
# Installs/verifies required toolchains (Git, C compiler, Rust >= 1.89, Node.js >= 22.18),
# provisions PostgreSQL (Docker Compose, rootless Podman, or native), supports immutable
# Linux / SteamOS via Podman + Distrobox, builds web/dist and Rust binaries, and optionally
# starts the server immediately.
#
# Usage:
#   ./scripts/bootstrap.sh [OPTIONS]
#
# Run `./scripts/bootstrap.sh --help` for full option documentation.

set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd -- "$SCRIPT_DIR/.." && pwd)"

MIN_RUST_MAJOR=1
MIN_RUST_MINOR=89
MIN_NODE_MAJOR=22
MIN_NODE_MINOR=18

# Pinned NodeSource signing key fingerprints (verified before trusting repo metadata).
NODESOURCE_APT_KEY_URL="https://deb.nodesource.com/gpgkey/nodesource-repo.gpg.key"
NODESOURCE_APT_KEY_FPR="6F71F525282841EEDAF851B42F59B5F99B1BE0B4"
NODESOURCE_RPM_KEY_URL="https://rpm.nodesource.com/gpgkey/ns-operations-public.key"
NODESOURCE_RPM_KEY_FPR="242B813831AF09562B6C46F76B88DA4E3AF28A14"

TARGET_MODE="auto"   # auto | linux | pi | steamos | macos
TARGET=""            # resolved target: linux | pi | steamos | macos
DETECTED_TARGET=""
TARGET_EXPLICIT=0
OS=""
PKG_MGR=""

PG_MODE="auto"       # auto | docker | podman | native | skip
PG_EXPLICIT=0
BUILD_WEB=1
RELEASE_MODE=0
RELEASE_EXPLICIT=0
START_SERVER=0
INSTALL_CLI=1
CHECK_ONLY=0
YES_MODE=0
BOOTSTRAP_IN_DISTROBOX="${BOOTSTRAP_IN_DISTROBOX:-0}"
CLI_INSTALL_DIR="${CLI_INSTALL_DIR:-${HOME}/.local/bin}"

# System probe paths (overridable for automated shell tests).
OS_RELEASE_FILE="${BOOTSTRAP_OS_RELEASE_FILE:-/etc/os-release}"
PROC_MOUNTS_FILE="${BOOTSTRAP_PROC_MOUNTS_FILE:-/proc/mounts}"
DT_MODEL_FILE="${BOOTSTRAP_DT_MODEL_FILE:-/proc/device-tree/model}"
SYS_DT_MODEL_FILE="${BOOTSTRAP_SYS_DT_MODEL_FILE:-/sys/firmware/devicetree/base/model}"
DOCKERENV_FILE="${BOOTSTRAP_DOCKERENV_FILE:-/.dockerenv}"
CONTAINERENV_FILE="${BOOTSTRAP_CONTAINERENV_FILE:-/run/.containerenv}"

# Default local dev database settings (matches docker-compose.yml).
PG_USER="${PG_USER:-messenger}"
PG_PASSWORD="${PG_PASSWORD:-messenger_dev_password}"
PG_DB="${PG_DB:-messenger}"
PG_HOST="${PG_HOST:-localhost}"
PG_PORT="${PG_PORT:-5432}"
PG_CONTAINER_NAME="${PG_CONTAINER_NAME:-messenger-postgres}"
PG_VOLUME_NAME="${PG_VOLUME_NAME:-messenger-pgdata}"
PG_IMAGE="${PG_IMAGE:-docker.io/library/postgres:16-alpine@sha256:e7642ac3e515e24afb33f63eb6a21f3326e4c0ae6110129f5ef206ee48502c93}"
DISTROBOX_NAME="${DISTROBOX_NAME:-messenger}"
DISTROBOX_IMAGE="${DISTROBOX_IMAGE:-docker.io/library/debian:13}"
DATABASE_URL="${DATABASE_URL:-postgres://${PG_USER}:${PG_PASSWORD}@${PG_HOST}:${PG_PORT}/${PG_DB}}"
MESSENGER_BIND_ADDR="${MESSENGER_BIND_ADDR:-127.0.0.1:8080}"
CUSTOM_DB_PATH="${CUSTOM_DB_PATH:-${REPO_ROOT}/messenger_custom.db}"

# Colors when writing to a terminal.
if [[ -t 1 ]]; then
  C_BLUE='\033[1;34m'
  C_GREEN='\033[1;32m'
  C_YELLOW='\033[1;33m'
  C_RED='\033[1;31m'
  C_RESET='\033[0m'
else
  C_BLUE='' C_GREEN='' C_YELLOW='' C_RED='' C_RESET=''
fi

info()  { printf "%b[info]%b  %s\n" "$C_BLUE" "$C_RESET" "$*"; }
ok()    { printf "%b[ok]%b    %s\n" "$C_GREEN" "$C_RESET" "$*"; }
warn()  { printf "%b[warn]%b  %s\n" "$C_YELLOW" "$C_RESET" "$*" >&2; }
err()   { printf "%b[error]%b %s\n" "$C_RED" "$C_RESET" "$*" >&2; }
die()   { err "$*"; exit 1; }

usage() {
  cat <<EOF
Bootstrap dependencies, PostgreSQL, web assets, and Rust binaries for messenger.

Usage:
  ./scripts/bootstrap.sh [OPTIONS]

Options:
  --target=<mode>   Target machine profile: auto (default), linux, pi, steamos, or macos
  --pg=<mode>       PostgreSQL setup mode: auto (default), docker, podman, native, or skip
  --no-web          Skip Node.js check and web/ frontend build
  --release         Build optimized release binaries (target/release/*)
  --install-cli     Install the \`messenger\` CLI into ~/.local/bin and PATH (enabled by default)
  --no-cli          Skip installing the \`messenger\` CLI wrapper into ~/.local/bin and PATH
  --start           Start messenger-server immediately after setup finishes
  --check           Check installed dependencies only (make no changes)
  -y, --yes         Non-interactive installs (skip target prompt; pass -y/--noconfirm)
  -h, --help        Show this help text

Target profiles:
  linux             Standard writable Linux (auto Postgres: Docker -> Podman -> native)
  pi                Raspberry Pi / Debian server (defaults: --pg=native --release)
  steamos           Steam Deck / immutable Linux (defaults: --pg=podman + Debian 13 Distrobox)
  macos             macOS Homebrew host (auto Postgres: Docker -> Podman -> Homebrew)

Environment overrides:
  DATABASE_URL           Full PostgreSQL URL (default: postgres://messenger:...@localhost:5432/messenger)
  PG_USER / PG_PASSWORD  Local PostgreSQL credentials (Docker, Podman, and native provisioning)
  PG_DB / PG_PORT        Local PostgreSQL database name and port (default: messenger / 5432)
  PG_CONTAINER_NAME      Podman Postgres container name (default: messenger-postgres)
  PG_VOLUME_NAME         Podman Postgres named volume (default: messenger-pgdata)
  PG_IMAGE               Podman Postgres image (default: digest-pinned postgres:16-alpine)
  DISTROBOX_NAME         Distrobox container name for --target=steamos (default: messenger)
  DISTROBOX_IMAGE        Distrobox container image (default: docker.io/library/debian:13)
  CLI_INSTALL_DIR        Directory for the \`messenger\` CLI wrapper (default: ~/.local/bin)
  MESSENGER_BIND_ADDR    Bind address when using --start (default: 127.0.0.1:8080)
  CUSTOM_DB_PATH         Path to mirrored db-engine file (default: ./messenger_custom.db)
  TLS_CERT_PATH          Optional TLS certificate path (enables https:// log output in --start)
  TLS_KEY_PATH           Optional TLS private key path
  ADMIN_TOKEN            Optional admin bearer token for /api/v1/storage/* endpoints
  ALLOWED_ORIGINS        Optional comma-separated CORS origin allowlist

Examples:
  ./scripts/bootstrap.sh                                # Interactive target picker on TTY, install & build
  ./scripts/bootstrap.sh --start                        # Build and launch server + web UI on :8080
  ./scripts/bootstrap.sh --target=pi --start            # Raspberry Pi (native Postgres + release build)
  ./scripts/bootstrap.sh --target=steamos --start       # Steam Deck / immutable Linux (Podman + Distrobox)
  ./scripts/bootstrap.sh --pg=podman --start            # Any Linux host using rootless Podman Postgres
  ./scripts/bootstrap.sh --check                        # Verify prerequisites without making changes
EOF
}

parse_args() {
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --target=*)
        TARGET_MODE="${1#--target=}"
        TARGET_EXPLICIT=1
        case "$TARGET_MODE" in
          auto|linux|pi|steamos|macos) ;;
          *) die "Invalid --target mode '$TARGET_MODE' (expected auto, linux, pi, steamos, or macos)" ;;
        esac
        ;;
      --target)
        [[ $# -ge 2 ]] || die "Missing value for --target"
        shift
        TARGET_MODE="$1"
        TARGET_EXPLICIT=1
        case "$TARGET_MODE" in
          auto|linux|pi|steamos|macos) ;;
          *) die "Invalid --target mode '$TARGET_MODE' (expected auto, linux, pi, steamos, or macos)" ;;
        esac
        ;;
      --pg=*)
        PG_MODE="${1#--pg=}"
        PG_EXPLICIT=1
        case "$PG_MODE" in
          auto|docker|podman|native|skip) ;;
          *) die "Invalid --pg mode '$PG_MODE' (expected auto, docker, podman, native, or skip)" ;;
        esac
        ;;
      --pg)
        [[ $# -ge 2 ]] || die "Missing value for --pg"
        shift
        PG_MODE="$1"
        PG_EXPLICIT=1
        case "$PG_MODE" in
          auto|docker|podman|native|skip) ;;
          *) die "Invalid --pg mode '$PG_MODE' (expected auto, docker, podman, native, or skip)" ;;
        esac
        ;;
      --no-web)      BUILD_WEB=0 ;;
      --release)     RELEASE_MODE=1; RELEASE_EXPLICIT=1 ;;
      --install-cli) INSTALL_CLI=1 ;;
      --no-cli)      INSTALL_CLI=0 ;;
      --start)       START_SERVER=1 ;;
      --check)       CHECK_ONLY=1 ;;
      -y|--yes)      YES_MODE=1 ;;
      -h|--help)     usage; exit 0 ;;
      *)             die "Unknown option '$1'. Run with --help for usage." ;;
    esac
    shift
  done
}

have() { command -v "$1" >/dev/null 2>&1; }

prepend_local_bin() {
  if [[ -d "${HOME}/.local/bin" && ":$PATH:" != *":${HOME}/.local/bin:"* ]]; then
    export PATH="${HOME}/.local/bin:${PATH}"
  fi
}

detect_os() {
  OS="$(uname -s)"
  case "$OS" in
    Linux)
      if have apt-get; then
        PKG_MGR="apt"
      elif have dnf; then
        PKG_MGR="dnf"
      elif have pacman; then
        PKG_MGR="pacman"
      else
        PKG_MGR="unknown"
      fi
      ;;
    Darwin)
      if have brew; then
        PKG_MGR="brew"
      else
        PKG_MGR="unknown"
      fi
      ;;
    *)
      PKG_MGR="unknown"
      ;;
  esac
}

to_lower() {
  printf '%s' "$1" | tr '[:upper:]' '[:lower:]'
}

in_container() {
  [[ -f "$DOCKERENV_FILE" || -f "$CONTAINERENV_FILE" || -n "${CONTAINER_ID:-}" || "$BOOTSTRAP_IN_DISTROBOX" == "1" ]]
}

is_raspberry_pi() {
  local model_file model="" model_lc=""
  for model_file in "$DT_MODEL_FILE" "$SYS_DT_MODEL_FILE"; do
    if [[ -r "$model_file" ]]; then
      model="$(tr -d '\0' < "$model_file" 2>/dev/null || true)"
      model_lc="$(to_lower "$model")"
      if [[ "$model_lc" == *"raspberry pi"* ]]; then
        return 0
      fi
    fi
  done
  return 1
}

is_immutable_os_release() {
  [[ -r "$OS_RELEASE_FILE" ]] || return 1
  local id="" variant_id=""
  id="$(awk -F= '$1 == "ID" { gsub(/"|\047|\r/, "", $2); gsub(/^[[:space:]]+|[[:space:]]+$/, "", $2); print tolower($2); exit }' "$OS_RELEASE_FILE" 2>/dev/null || true)"
  variant_id="$(awk -F= '$1 == "VARIANT_ID" { gsub(/"|\047|\r/, "", $2); gsub(/^[[:space:]]+|[[:space:]]+$/, "", $2); print tolower($2); exit }' "$OS_RELEASE_FILE" 2>/dev/null || true)"
  case "$id" in
    steamos|bazzite|silverblue|kinoite|fedora-atomic|microos|opensuse-microos)
      return 0
      ;;
  esac
  case "$variant_id" in
    steamos|bazzite|silverblue|kinoite|sericea|onyx|aurora|bluefin)
      return 0
      ;;
  esac
  return 1
}

is_root_readonly() {
  [[ -r "$PROC_MOUNTS_FILE" ]] || return 1
  awk '
    $2 == "/" { opts = $4; found = 1 }
    END {
      if (!found) exit 1
      n = split(opts, arr, ",")
      for (i = 1; i <= n; i++) {
        if (arr[i] == "ro") exit 0
      }
      exit 1
    }
  ' "$PROC_MOUNTS_FILE" 2>/dev/null
}

detect_target() {
  if [[ "$OS" == "Darwin" ]]; then
    DETECTED_TARGET="macos"
    return 0
  fi

  if [[ "$OS" == "Linux" ]]; then
    if ! in_container && (is_immutable_os_release || is_root_readonly); then
      DETECTED_TARGET="steamos"
      return 0
    fi
    if is_raspberry_pi; then
      DETECTED_TARGET="pi"
      return 0
    fi
  fi

  DETECTED_TARGET="linux"
}

target_display_name() {
  case "$1" in
    linux)   printf 'Standard Linux' ;;
    pi)      printf 'Raspberry Pi / Debian server' ;;
    steamos) printf 'Steam Deck / Immutable Linux' ;;
    macos)   printf 'macOS' ;;
    *)       printf '%s' "$1" ;;
  esac
}

target_default_number() {
  case "$1" in
    linux)   printf '1' ;;
    pi)      printf '2' ;;
    steamos) printf '3' ;;
    macos)   printf '4' ;;
    *)       printf '1' ;;
  esac
}

prompt_target_selection() {
  local default_num default_label choice="" choice_lc=""
  default_num="$(target_default_number "$DETECTED_TARGET")"
  default_label="$(target_display_name "$DETECTED_TARGET")"

  printf '\nSelect your target machine [detected: %s]:\n' "$default_label"
  printf '  1) Standard Linux (Ubuntu/Debian, Fedora, Arch)\n'
  printf '  2) Raspberry Pi / Debian server (native Postgres + release build)\n'
  printf '  3) Steam Deck / Immutable Linux (Podman Postgres + Distrobox container)\n'
  printf '  4) macOS (Homebrew)\n'

  while true; do
    printf 'Choice [%s]: ' "$default_num"
    if ! IFS= read -r choice; then
      printf '\n'
      TARGET="$DETECTED_TARGET"
      return 0
    fi
    # Trim surrounding whitespace.
    choice="${choice#"${choice%%[![:space:]]*}"}"
    choice="${choice%"${choice##*[![:space:]]}"}"
    choice_lc="$(to_lower "$choice")"
    case "$choice_lc" in
      "")
        TARGET="$DETECTED_TARGET"
        return 0
        ;;
      1|linux)
        TARGET="linux"
        return 0
        ;;
      2|pi)
        TARGET="pi"
        return 0
        ;;
      3|steamos)
        TARGET="steamos"
        return 0
        ;;
      4|macos)
        TARGET="macos"
        return 0
        ;;
      *)
        warn "Invalid choice '${choice}'. Enter 1, 2, 3, or 4 (or press Enter for ${default_num})."
        ;;
    esac
  done
}

select_target() {
  if [[ "$TARGET_EXPLICIT" -eq 1 ]]; then
    if [[ "$TARGET_MODE" == "auto" ]]; then
      TARGET="$DETECTED_TARGET"
    else
      TARGET="$TARGET_MODE"
    fi
  elif [[ "$YES_MODE" -eq 0 && "$CHECK_ONLY" -eq 0 && "$BOOTSTRAP_IN_DISTROBOX" != "1" && -t 0 && -t 1 ]]; then
    prompt_target_selection
  else
    TARGET="$DETECTED_TARGET"
  fi
}

apply_target_defaults() {
  case "$TARGET" in
    pi)
      if [[ "$PG_EXPLICIT" -eq 0 ]]; then
        PG_MODE="native"
      fi
      if [[ "$RELEASE_EXPLICIT" -eq 0 ]]; then
        RELEASE_MODE=1
      fi
      ;;
    steamos)
      if [[ "$PG_EXPLICIT" -eq 0 ]]; then
        PG_MODE="podman"
      fi
      ;;
    linux|macos)
      ;;
  esac
}

run_sudo() {
  if [[ "$(id -u)" -eq 0 ]]; then
    "$@"
  elif have sudo; then
    sudo "$@"
  else
    die "Root privileges required to run: $*"
  fi
}

run_as_postgres() {
  if [[ "$(id -u)" -eq 0 ]]; then
    if have runuser; then
      runuser -u postgres -- "$@"
    else
      local cmd="" arg
      for arg in "$@"; do
        cmd+=" $(printf '%q' "$arg")"
      done
      su -s /bin/sh postgres -c "${cmd# }"
    fi
  elif have sudo; then
    sudo -u postgres "$@"
  else
    die "Root privileges required to run as postgres: $*"
  fi
}

prepend_brew_keg_bin() {
  local formula="$1"
  [[ "$OS" == "Darwin" ]] && have brew || return 0
  local prefix bin_dir
  prefix="$(brew --prefix "$formula" 2>/dev/null || true)"
  bin_dir="${prefix}/bin"
  if [[ -n "$prefix" && -d "$bin_dir" && ":$PATH:" != *":${bin_dir}:"* ]]; then
    export PATH="${bin_dir}:${PATH}"
  fi
}

APT_UPDATED=0
install_sys_packages() {
  [[ $# -gt 0 ]] || return 0
  local pkgs=("$@")
  case "$PKG_MGR" in
    apt)
      if [[ "$APT_UPDATED" -eq 0 ]]; then
        run_sudo apt-get update -qq
        APT_UPDATED=1
      fi
      if [[ "$YES_MODE" -eq 1 ]]; then
        run_sudo env DEBIAN_FRONTEND=noninteractive apt-get install -y "${pkgs[@]}"
      else
        run_sudo apt-get install "${pkgs[@]}"
      fi
      ;;
    dnf)
      if [[ "$YES_MODE" -eq 1 ]]; then
        run_sudo dnf install -y "${pkgs[@]}"
      else
        run_sudo dnf install "${pkgs[@]}"
      fi
      ;;
    pacman)
      if [[ "$YES_MODE" -eq 1 ]]; then
        run_sudo pacman -S --noconfirm --needed "${pkgs[@]}"
      else
        run_sudo pacman -S --needed "${pkgs[@]}"
      fi
      ;;
    brew)
      brew install "${pkgs[@]}"
      ;;
    *)
      die "Unsupported package manager ($OS). Please install manually: ${pkgs[*]}"
      ;;
  esac
}

version_ge() {
  # Compare two major.minor pairs: returns 0 if $1.$2 >= $3.$4.
  local a_maj="$1" a_min="$2" b_maj="$3" b_min="$4"
  (( a_maj > b_maj || (a_maj == b_maj && a_min >= b_min) ))
}

rust_version_ok() {
  have rustc && have cargo || return 1
  local raw ver maj min
  raw="$(rustc --version)"
  ver="$(printf '%s' "$raw" | awk '{print $2}')"
  maj="${ver%%.*}"
  min="${ver#*.}"
  min="${min%%.*}"
  version_ge "$maj" "$min" "$MIN_RUST_MAJOR" "$MIN_RUST_MINOR"
}

node_version_ok() {
  have node && have npm || return 1
  local raw maj min
  raw="$(node -v)"
  raw="${raw#v}"
  maj="${raw%%.*}"
  min="${raw#*.}"
  min="${min%%.*}"
  version_ge "$maj" "$min" "$MIN_NODE_MAJOR" "$MIN_NODE_MINOR"
}

docker_compose_cmd() {
  if have docker && docker compose version >/dev/null 2>&1; then
    printf 'docker compose'
  elif have docker-compose; then
    printf 'docker-compose'
  else
    return 1
  fi
}

docker_ready() {
  have docker && docker info >/dev/null 2>&1 && docker_compose_cmd >/dev/null 2>&1
}

ensure_base_tools() {
  local missing=()
  have git  || missing+=("git")
  have curl || missing+=("curl")
  if [[ "$OS" == "Linux" ]]; then
    have cc || have gcc || missing+=("build-essential")
  elif [[ "$OS" == "Darwin" ]]; then
    if ! xcode-select -p >/dev/null 2>&1; then
      if [[ "$CHECK_ONLY" -eq 1 ]]; then
        warn "Xcode Command Line Tools: missing (run: xcode-select --install)"
        return 1
      else
        die "Xcode Command Line Tools are required. Run 'xcode-select --install' and re-run this script."
      fi
    fi
  fi

  if [[ ${#missing[@]} -eq 0 ]]; then
    ok "Base build tools (git, curl, C compiler) available"
    return 0
  fi

  if [[ "$CHECK_ONLY" -eq 1 ]]; then
    warn "Missing base tools: ${missing[*]}"
    return 1
  fi

  info "Installing base build tools: ${missing[*]}"
  case "$PKG_MGR" in
    apt)
      install_sys_packages "${missing[@]}" ca-certificates pkg-config
      ;;
    dnf)
      local dnf_pkgs=()
      for p in "${missing[@]}"; do
        if [[ "$p" == "build-essential" ]]; then
          dnf_pkgs+=("gcc" "gcc-c++" "make")
        else
          dnf_pkgs+=("$p")
        fi
      done
      install_sys_packages "${dnf_pkgs[@]}"
      ;;
    pacman)
      local pac_pkgs=()
      for p in "${missing[@]}"; do
        if [[ "$p" == "build-essential" ]]; then
          pac_pkgs+=("base-devel")
        else
          pac_pkgs+=("$p")
        fi
      done
      install_sys_packages "${pac_pkgs[@]}"
      ;;
    brew)
      install_sys_packages "${missing[@]}"
      ;;
    *)
      die "Please install missing base tools manually: ${missing[*]}"
      ;;
  esac
  ok "Base build tools installed"
}

sha256_file() {
  local path="$1"
  if have sha256sum; then
    sha256sum "$path" | awk '{print $1}'
  elif have shasum; then
    shasum -a 256 "$path" | awk '{print $1}'
  else
    die "Neither sha256sum nor shasum is available to verify downloaded binaries."
  fi
}

is_musl_linux() {
  have ldd || return 1
  local ldd_out=""
  ldd_out="$(ldd --version 2>&1 || true)"
  [[ "$ldd_out" == *[Mm][Uu][Ss][Ll]* ]]
}

detect_rustup_target() {
  local arch
  arch="$(uname -m)"
  case "${OS}:${arch}" in
    Linux:x86_64)
      if is_musl_linux; then
        printf 'x86_64-unknown-linux-musl'
      else
        printf 'x86_64-unknown-linux-gnu'
      fi
      ;;
    Linux:aarch64|Linux:arm64)
      if is_musl_linux; then
        printf 'aarch64-unknown-linux-musl'
      else
        printf 'aarch64-unknown-linux-gnu'
      fi
      ;;
    Linux:armv7l)
      printf 'armv7-unknown-linux-gnueabihf'
      ;;
    Darwin:x86_64)
      printf 'x86_64-apple-darwin'
      ;;
    Darwin:arm64|Darwin:aarch64)
      printf 'aarch64-apple-darwin'
      ;;
    *)
      return 1
      ;;
  esac
}

install_rustup_verified() {
  local target
  target="$(detect_rustup_target)" || die "Unsupported platform (${OS}/$(uname -m)) for automated rustup-init download. Install Rust >= ${MIN_RUST_MAJOR}.${MIN_RUST_MINOR} manually from https://rustup.rs and re-run."

  local tmpdir
  tmpdir="$(mktemp -d)"
  (
    trap 'rm -rf "$tmpdir"' EXIT
    local base_url="https://static.rust-lang.org/rustup/dist/${target}"
    local bin_path="${tmpdir}/rustup-init"
    local sha_path="${tmpdir}/rustup-init.sha256"
    local expected actual

    info "Downloading rustup-init (${target}) and verifying SHA-256 checksum..."
    curl --proto '=https' --tlsv1.2 -fsS "${base_url}/rustup-init" -o "$bin_path"
    curl --proto '=https' --tlsv1.2 -fsS "${base_url}/rustup-init.sha256" -o "$sha_path"

    expected="$(awk '{print $1; exit}' "$sha_path" | tr '[:upper:]' '[:lower:]')"
    [[ "$expected" =~ ^[0-9a-f]{64}$ ]] || die "Invalid SHA-256 checksum format in ${base_url}/rustup-init.sha256"
    actual="$(sha256_file "$bin_path" | tr '[:upper:]' '[:lower:]')"
    if [[ "$actual" != "$expected" ]]; then
      die "SHA-256 mismatch for rustup-init (expected ${expected}, got ${actual})"
    fi
    ok "Verified rustup-init SHA-256 (${actual})"

    chmod 700 "$bin_path"
    "$bin_path" -y --profile minimal --default-toolchain stable
  )
}

ensure_rust() {
  # Include default cargo bin path in case rustup was installed in a prior shell.
  if [[ -d "${HOME}/.cargo/bin" && ":$PATH:" != *":${HOME}/.cargo/bin:"* ]]; then
    export PATH="${HOME}/.cargo/bin:${PATH}"
  fi

  if rust_version_ok; then
    ok "Rust toolchain ready: $(rustc --version)"
    return 0
  fi

  if [[ "$CHECK_ONLY" -eq 1 ]]; then
    if have rustc; then
      warn "Rust too old: $(rustc --version) (need >= ${MIN_RUST_MAJOR}.${MIN_RUST_MINOR})"
    else
      warn "Rust missing (need >= ${MIN_RUST_MAJOR}.${MIN_RUST_MINOR})"
    fi
    return 1
  fi

  if have rustup; then
    info "Updating Rust toolchain via rustup to stable (>= ${MIN_RUST_MAJOR}.${MIN_RUST_MINOR})..."
    rustup toolchain install stable --profile minimal
    rustup default stable
  else
    install_rustup_verified
    if [[ ":$PATH:" != *":${HOME}/.cargo/bin:"* ]]; then
      export PATH="${HOME}/.cargo/bin:${PATH}"
    fi
  fi

  rust_version_ok || die "Rust >= ${MIN_RUST_MAJOR}.${MIN_RUST_MINOR} is still unavailable after installation (found: $(rustc --version 2>/dev/null || echo none))"
  ok "Rust toolchain ready: $(rustc --version)"
}

verify_gpg_key_fingerprint() {
  local key_file="$1"
  local expected_fpr="$2"
  local gpg_home gpg_out found_fprs
  gpg_home="$(mktemp -d)"
  chmod 700 "$gpg_home"
  if ! gpg_out="$(gpg --batch --no-options --homedir "$gpg_home" --show-keys --with-fingerprint --with-colons "$key_file" 2>&1)"; then
    rm -rf "$gpg_home"
    die "Failed to parse downloaded GPG key (${key_file}): ${gpg_out}"
  fi
  rm -rf "$gpg_home"
  found_fprs="$(printf '%s\n' "$gpg_out" \
    | awk -F: '$1 == "pub" { want=1; next } want && $1 == "fpr" { print toupper($10); want=0 }')"
  if [[ "$found_fprs" != "$expected_fpr" ]]; then
    die "GPG key fingerprint mismatch (expected only ${expected_fpr}, got: ${found_fprs:-none})"
  fi
}

configure_nodesource_apt() {
  local arch
  arch="$(dpkg --print-architecture)"
  case "$arch" in
    amd64|arm64) ;;
    *) die "Unsupported Debian/Ubuntu architecture '${arch}' for NodeSource Node.js >= ${MIN_NODE_MAJOR}.${MIN_NODE_MINOR}. Install Node.js >= ${MIN_NODE_MAJOR}.${MIN_NODE_MINOR} manually or use --no-web." ;;
  esac

  install_sys_packages ca-certificates curl gnupg

  local tmpdir
  tmpdir="$(mktemp -d)"
  (
    trap 'rm -rf "$tmpdir"' EXIT
    local key_asc="${tmpdir}/nodesource.asc"
    local key_gpg="${tmpdir}/nodesource.gpg"
    local gpg_home="${tmpdir}/gnupg"
    install -d -m 0700 "$gpg_home"

    info "Downloading and verifying NodeSource APT signing key..."
    curl --proto '=https' --tlsv1.2 -fsSL "$NODESOURCE_APT_KEY_URL" -o "$key_asc"
    verify_gpg_key_fingerprint "$key_asc" "$NODESOURCE_APT_KEY_FPR"
    ok "Verified NodeSource APT GPG key (${NODESOURCE_APT_KEY_FPR})"

    gpg --batch --no-options --homedir "$gpg_home" --dearmor -o "$key_gpg" "$key_asc"
    run_sudo install -d -m 0755 /usr/share/keyrings
    run_sudo install -m 0644 "$key_gpg" /usr/share/keyrings/nodesource.gpg
  )

  # Remove any legacy/conflicting NodeSource sources file before writing nodesource.list.
  run_sudo rm -f /etc/apt/sources.list.d/nodesource.sources
  printf 'deb [arch=%s signed-by=/usr/share/keyrings/nodesource.gpg] https://deb.nodesource.com/node_22.x nodistro main\n' "$arch" \
    | run_sudo tee /etc/apt/sources.list.d/nodesource.list >/dev/null
  run_sudo chmod 0644 /etc/apt/sources.list.d/nodesource.list

  printf 'Package: nodejs\nPin: origin deb.nodesource.com\nPin-Priority: 600\n' \
    | run_sudo tee /etc/apt/preferences.d/nodejs >/dev/null
  run_sudo chmod 0644 /etc/apt/preferences.d/nodejs

  # Force apt-get update on the next install_sys_packages call so NodeSource packages are indexed.
  APT_UPDATED=0
}

configure_nodesource_dnf() {
  install_sys_packages ca-certificates curl gnupg2

  local arch
  arch="$(uname -m)"
  case "$arch" in
    x86_64|aarch64) ;;
    *) die "Unsupported RPM architecture '${arch}' for NodeSource Node.js 22. Install Node.js >= ${MIN_NODE_MAJOR}.${MIN_NODE_MINOR} manually or use --no-web." ;;
  esac

  local tmpdir
  tmpdir="$(mktemp -d)"
  (
    trap 'rm -rf "$tmpdir"' EXIT
    local key_asc="${tmpdir}/nodesource-rpm.key"

    info "Downloading and verifying NodeSource RPM signing key..."
    curl --proto '=https' --tlsv1.2 -fsSL "$NODESOURCE_RPM_KEY_URL" -o "$key_asc"
    verify_gpg_key_fingerprint "$key_asc" "$NODESOURCE_RPM_KEY_FPR"
    ok "Verified NodeSource RPM GPG key (${NODESOURCE_RPM_KEY_FPR})"

    run_sudo install -d -m 0755 /etc/pki/rpm-gpg
    run_sudo install -m 0644 "$key_asc" /etc/pki/rpm-gpg/RPM-GPG-KEY-nodesource
  )

  run_sudo tee /etc/yum.repos.d/nodesource-nodejs.repo >/dev/null <<EOF
[nodesource-nodejs]
name=Node.js Packages for Linux RPM based distros - ${arch}
baseurl=https://rpm.nodesource.com/pub_22.x/nodistro/nodejs/${arch}
priority=9
enabled=1
gpgcheck=1
gpgkey=file:///etc/pki/rpm-gpg/RPM-GPG-KEY-nodesource
module_hotfixes=1
EOF
  run_sudo chmod 0644 /etc/yum.repos.d/nodesource-nodejs.repo
  run_sudo dnf makecache --disablerepo='*' --enablerepo='nodesource-nodejs'
}

ensure_node() {
  if [[ "$BUILD_WEB" -eq 0 ]]; then
    info "Skipping Node.js check (--no-web)"
    return 0
  fi

  prepend_brew_keg_bin "node@22"

  if node_version_ok; then
    ok "Node.js ready: $(node -v) (npm $(npm -v))"
    return 0
  fi

  if [[ "$CHECK_ONLY" -eq 1 ]]; then
    if have node; then
      warn "Node.js too old: $(node -v) (need >= v${MIN_NODE_MAJOR}.${MIN_NODE_MINOR})"
    else
      warn "Node.js missing (need >= v${MIN_NODE_MAJOR}.${MIN_NODE_MINOR}; or re-run with --no-web)"
    fi
    return 1
  fi

  info "Installing Node.js >= ${MIN_NODE_MAJOR}.${MIN_NODE_MINOR}..."
  case "$PKG_MGR" in
    apt)
      configure_nodesource_apt
      install_sys_packages nodejs
      ;;
    dnf)
      configure_nodesource_dnf
      install_sys_packages nodejs
      ;;
    pacman)
      install_sys_packages nodejs npm
      ;;
    brew)
      install_sys_packages node@22
      prepend_brew_keg_bin "node@22"
      ;;
    *)
      die "Please install Node.js >= ${MIN_NODE_MAJOR}.${MIN_NODE_MINOR} manually (https://nodejs.org) or re-run with --no-web."
      ;;
  esac

  node_version_ok || die "Node.js >= ${MIN_NODE_MAJOR}.${MIN_NODE_MINOR} is still unavailable after installation."
  ok "Node.js ready: $(node -v) (npm $(npm -v))"
}

wait_for_docker_postgres() {
  local compose="$1"
  local tries=30
  info "Waiting for Docker PostgreSQL at ${PG_HOST}:${PG_PORT}..."
  for _ in $(seq 1 "$tries"); do
    if (cd "$REPO_ROOT" && $compose exec -T postgres pg_isready -U "$PG_USER" -d "$PG_DB" >/dev/null 2>&1); then
      ok "PostgreSQL accepting connections at ${PG_HOST}:${PG_PORT}/${PG_DB}"
      return 0
    fi
    sleep 1
  done
  die "Docker PostgreSQL did not become ready within ${tries}s"
}

provision_postgres_docker() {
  docker_ready || die "Docker daemon / docker compose is not available. Start Docker or use --pg=native."
  local compose
  compose="$(docker_compose_cmd)"
  info "Starting PostgreSQL 16 via '${compose} up -d postgres'..."
  if ! (cd "$REPO_ROOT" && $compose up -d --wait postgres 2>/dev/null); then
    (cd "$REPO_ROOT" && $compose up -d postgres)
  fi
  wait_for_docker_postgres "$compose"
}

configure_fedora_pg_hba() {
  local hba="/var/lib/pgsql/data/pg_hba.conf"
  run_sudo test -f "$hba" || return 1
  if run_sudo grep -Eq '^(host[[:space:]]+all[[:space:]]+all[[:space:]]+(127\.0\.0\.1/32|::1/128)[[:space:]]+)ident([[:space:]]|$)' "$hba"; then
    info "Updating Fedora pg_hba.conf localhost auth from ident to scram-sha-256..."
    run_sudo sed -i -E \
      's/^(host[[:space:]]+all[[:space:]]+all[[:space:]]+(127\.0\.0\.1\/32|::1\/128)[[:space:]]+)ident([[:space:]]|$)/\1scram-sha-256\3/' \
      "$hba"
    return 0
  fi
  return 1
}

provision_postgres_native() {
  prepend_brew_keg_bin "postgresql@16"

  if ! have psql || ! have pg_isready; then
    info "Installing native PostgreSQL server & client..."
    case "$PKG_MGR" in
      apt)    install_sys_packages postgresql postgresql-client ;;
      dnf)    install_sys_packages postgresql-server postgresql ;;
      pacman) install_sys_packages postgresql ;;
      brew)
        install_sys_packages postgresql@16
        prepend_brew_keg_bin "postgresql@16"
        ;;
      *)      die "Cannot auto-install native PostgreSQL on this OS; install it manually or use --pg=docker." ;;
    esac
  fi

  # Initialize data directory and ensure service is running.
  local hba_changed=0
  if [[ "$OS" == "Linux" ]]; then
    if [[ "$PKG_MGR" == "dnf" ]]; then
      if [[ ! -f /var/lib/pgsql/data/PG_VERSION ]]; then
        run_sudo postgresql-setup --initdb
      fi
      if configure_fedora_pg_hba; then
        hba_changed=1
      fi
    elif [[ "$PKG_MGR" == "pacman" ]] && [[ ! -f /var/lib/postgres/data/PG_VERSION ]]; then
      info "Initializing PostgreSQL data directory for Arch Linux..."
      run_sudo mkdir -p /var/lib/postgres/data
      run_sudo chown postgres:postgres /var/lib/postgres/data
      run_as_postgres initdb -D /var/lib/postgres/data --locale=C.UTF-8 --encoding=UTF8 \
        || run_as_postgres initdb -D /var/lib/postgres/data --locale=C --encoding=UTF8
    fi

    if have systemctl && systemctl list-unit-files postgresql.service >/dev/null 2>&1; then
      run_sudo systemctl enable --now postgresql >/dev/null 2>&1 || run_sudo service postgresql start
      if [[ "$hba_changed" -eq 1 ]]; then
        run_sudo systemctl reload postgresql >/dev/null 2>&1 || true
      fi
    elif have service; then
      run_sudo service postgresql start
      if [[ "$hba_changed" -eq 1 ]]; then
        run_sudo service postgresql reload >/dev/null 2>&1 || true
      fi
    fi
  elif [[ "$OS" == "Darwin" ]] && have brew; then
    brew services start postgresql@16 >/dev/null 2>&1 || true
  fi

  # Wait until postgres accepts local superuser connections.
  local ready=0
  for _ in $(seq 1 20); do
    if pg_isready -h "$PG_HOST" -p "$PG_PORT" >/dev/null 2>&1; then
      ready=1
      break
    fi
    sleep 1
  done
  [[ "$ready" -eq 1 ]] || die "Native PostgreSQL failed to start on ${PG_HOST}:${PG_PORT}"

  # Idempotently create role (with CREATEDB so integration tests work) and database.
  # Validate identifier characters before interpolating into SQL, base64-encode PG_PASSWORD
  # so it can never break out of SQL quotes/dollar-quoting, and pipe SQL over stdin so
  # PG_PASSWORD never appears in process listings (argv).
  [[ "$PG_USER" =~ ^[a-zA-Z_][a-zA-Z0-9_]*$ ]] || die "Unsafe PG_USER identifier: $PG_USER"
  [[ "$PG_DB" =~ ^[a-zA-Z_][a-zA-Z0-9_]*$ ]]   || die "Unsafe PG_DB identifier: $PG_DB"
  have base64 || die "base64 command is required for safe PostgreSQL password provisioning."
  local pass_b64
  pass_b64="$(printf '%s' "$PG_PASSWORD" | base64 | tr -d '\r\n')"
  [[ "$pass_b64" =~ ^[A-Za-z0-9+/=]+$ ]] || die "Failed to base64-encode PG_PASSWORD"

  info "Ensuring PostgreSQL role '${PG_USER}' and database '${PG_DB}' exist..."
  local psql_admin=()
  if [[ "$OS" == "Linux" ]] && id postgres >/dev/null 2>&1; then
    psql_admin=(run_as_postgres psql -v ON_ERROR_STOP=1)
  else
    psql_admin=(psql -h "$PG_HOST" -p "$PG_PORT" -d postgres -v ON_ERROR_STOP=1)
  fi

  "${psql_admin[@]}" <<SQL >/dev/null
DO \$\$
DECLARE
  target_pass text := convert_from(decode('${pass_b64}', 'base64'), 'UTF8');
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '${PG_USER}') THEN
    EXECUTE format('CREATE ROLE %I WITH LOGIN CREATEDB PASSWORD %L', '${PG_USER}', target_pass);
  ELSE
    EXECUTE format('ALTER ROLE %I WITH LOGIN CREATEDB', '${PG_USER}');
  END IF;
END
\$\$;
SQL

  "${psql_admin[@]}" <<SQL >/dev/null
SELECT format('CREATE DATABASE %I OWNER %I', '${PG_DB}', '${PG_USER}')
WHERE NOT EXISTS (SELECT 1 FROM pg_database WHERE datname = '${PG_DB}')
\gexec
SQL

  if ! PGPASSWORD="$PG_PASSWORD" psql -h "$PG_HOST" -p "$PG_PORT" -U "$PG_USER" -d "$PG_DB" -c "SELECT 1;" >/dev/null 2>&1; then
    die "Failed to authenticate as PostgreSQL role '${PG_USER}' on ${PG_HOST}:${PG_PORT}/${PG_DB} (if the role already existed with a different password, it was not overwritten; export PG_PASSWORD or DATABASE_URL, or check pg_hba.conf)."
  fi
  ok "Native PostgreSQL ready at ${PG_HOST}:${PG_PORT}/${PG_DB}"
}

podman_ready() {
  have podman && podman info >/dev/null 2>&1
}

validate_container_name() {
  local label="$1" value="$2"
  [[ "$value" =~ ^[a-zA-Z0-9][a-zA-Z0-9_.-]*$ ]] || die "Unsafe ${label} value: '${value}'"
}

validate_port() {
  local port="$1"
  [[ "$port" =~ ^[1-9][0-9]{0,4}$ ]] && (( 10#$port >= 1 && 10#$port <= 65535 )) || die "Invalid PG_PORT value: '${port}' (expected 1-65535)"
}

validate_pg_host() {
  local host="$1"
  [[ "$host" =~ ^[a-zA-Z0-9][a-zA-Z0-9_.:-]*$ ]] || die "Unsafe PG_HOST value: '${host}'"
}

validate_pg_identifiers() {
  [[ "$PG_USER" =~ ^[a-zA-Z_][a-zA-Z0-9_]*$ ]] || die "Unsafe PG_USER identifier: $PG_USER"
  [[ "$PG_DB" =~ ^[a-zA-Z_][a-zA-Z0-9_]*$ ]]   || die "Unsafe PG_DB identifier: $PG_DB"
}

validate_image_ref() {
  local label="$1" value="$2"
  [[ "$value" =~ ^[a-zA-Z0-9][a-zA-Z0-9_.:/@-]*$ ]] || die "Unsafe ${label} value: '${value}'"
}

wait_for_podman_postgres() {
  local tries=30 psql_err="" last_err=""
  info "Waiting for Podman PostgreSQL container '${PG_CONTAINER_NAME}' at 127.0.0.1:${PG_PORT}..."
  for _ in $(seq 1 "$tries"); do
    # Probe TCP (-h 127.0.0.1) so we don't race against postgres:16-alpine's temporary Unix-socket-only initdb instance.
    if podman exec "$PG_CONTAINER_NAME" pg_isready -h 127.0.0.1 -U "$PG_USER" -d "$PG_DB" >/dev/null 2>&1; then
      if psql_err="$(PGPASSWORD="$PG_PASSWORD" podman exec -e PGPASSWORD "$PG_CONTAINER_NAME" \
        psql -h 127.0.0.1 -U "$PG_USER" -d "$PG_DB" -c "SELECT 1;" 2>&1 >/dev/null)"; then
        ok "Podman PostgreSQL ready at 127.0.0.1:${PG_PORT}/${PG_DB}"
        return 0
      fi
      last_err="$psql_err"
      # Fail fast on definitive credential/role/database mismatches; retry transient startup errors.
      if [[ "$psql_err" == *"password authentication failed"* \
         || "$psql_err" == *"authentication failed"* \
         || "$psql_err" == *"role \""*"\" does not exist"* \
         || "$psql_err" == *"database \""*"\" does not exist"* ]]; then
        die "Podman PostgreSQL '${PG_CONTAINER_NAME}' is running, but authentication failed for user '${PG_USER}' / db '${PG_DB}'. If volume '${PG_VOLUME_NAME}' already existed with different credentials, export matching PG_USER/PG_PASSWORD/PG_DB or DATABASE_URL."
      fi
    fi
    sleep 1
  done
  if [[ -n "$last_err" ]]; then
    die "Podman PostgreSQL container '${PG_CONTAINER_NAME}' did not become ready within ${tries}s (last error: ${last_err})"
  fi
  die "Podman PostgreSQL container '${PG_CONTAINER_NAME}' did not become ready within ${tries}s"
}

provision_postgres_podman() {
  prepend_local_bin
  podman_ready || die "Podman is not available or not ready. Ensure rootless podman is installed and working (or choose --pg=docker / --pg=native / --pg=skip)."

  validate_container_name "PG_CONTAINER_NAME" "$PG_CONTAINER_NAME"
  validate_container_name "PG_VOLUME_NAME" "$PG_VOLUME_NAME"
  validate_image_ref "PG_IMAGE" "$PG_IMAGE"
  validate_port "$PG_PORT"
  validate_pg_identifiers

  if podman container exists "$PG_CONTAINER_NAME" >/dev/null 2>&1; then
    local running="" published_ports=""
    running="$(podman inspect --format '{{.State.Running}}' "$PG_CONTAINER_NAME" 2>/dev/null || true)"
    if [[ "$running" == "true" ]]; then
      ok "Reusing running Podman PostgreSQL container '${PG_CONTAINER_NAME}'"
    else
      info "Starting existing Podman PostgreSQL container '${PG_CONTAINER_NAME}'..."
      podman start "$PG_CONTAINER_NAME" >/dev/null
    fi
    published_ports="$(podman port "$PG_CONTAINER_NAME" 5432/tcp 2>/dev/null || true)"
    if ! printf '%s\n' "$published_ports" | grep -qxF "127.0.0.1:${PG_PORT}"; then
      die "Existing Podman container '${PG_CONTAINER_NAME}' is bound to '${published_ports:-<none>}', not '127.0.0.1:${PG_PORT}'. Match PG_PORT, remove the existing container, or choose a different PG_CONTAINER_NAME."
    fi
  else
    info "Creating rootless Podman PostgreSQL container '${PG_CONTAINER_NAME}' (volume: ${PG_VOLUME_NAME}, bound to 127.0.0.1:${PG_PORT})..."
    # Pass credentials via environment variable names only so PG_PASSWORD never appears in `ps` argv.
    POSTGRES_USER="$PG_USER" \
    POSTGRES_PASSWORD="$PG_PASSWORD" \
    POSTGRES_DB="$PG_DB" \
    podman run -d \
      --name "$PG_CONTAINER_NAME" \
      --security-opt=no-new-privileges \
      -p "127.0.0.1:${PG_PORT}:5432" \
      -v "${PG_VOLUME_NAME}:/var/lib/postgresql/data" \
      -e POSTGRES_USER \
      -e POSTGRES_PASSWORD \
      -e POSTGRES_DB \
      "$PG_IMAGE" >/dev/null
  fi

  wait_for_podman_postgres
}

ensure_postgres() {
  if [[ "$PG_MODE" == "skip" ]]; then
    info "Skipping PostgreSQL provisioning (--pg=skip)"
    return 0
  fi

  prepend_local_bin
  prepend_brew_keg_bin "postgresql@16"

  if [[ "$CHECK_ONLY" -eq 1 ]]; then
    if have pg_isready && pg_isready -h "$PG_HOST" -p "$PG_PORT" -U "$PG_USER" -d "$PG_DB" >/dev/null 2>&1; then
      ok "PostgreSQL already reachable at ${PG_HOST}:${PG_PORT}/${PG_DB}"
      return 0
    fi
    case "$PG_MODE" in
      docker)
        if docker_ready; then
          ok "Docker Compose available for PostgreSQL provisioning"
          return 0
        fi
        warn "Docker Compose is not available or daemon is not running (--pg=docker)"
        return 1
        ;;
      podman)
        if podman_ready; then
          ok "Podman available for rootless PostgreSQL provisioning"
          return 0
        fi
        warn "Podman is not available or not ready (--pg=podman)"
        return 1
        ;;
      native)
        if have psql; then
          warn "PostgreSQL client installed, but native server is not accepting connections at ${PG_HOST}:${PG_PORT}"
        else
          warn "Native PostgreSQL is not installed or not accepting connections at ${PG_HOST}:${PG_PORT}"
        fi
        return 1
        ;;
      auto)
        if docker_ready; then
          ok "Docker Compose available for PostgreSQL provisioning"
          return 0
        elif podman_ready; then
          ok "Podman available for rootless PostgreSQL provisioning"
          return 0
        elif have psql; then
          warn "PostgreSQL client installed, but server is not accepting connections at ${PG_HOST}:${PG_PORT}"
          return 1
        else
          warn "Neither Docker Compose, Podman, nor PostgreSQL detected"
          return 1
        fi
        ;;
    esac
  fi

  # If PostgreSQL is already accepting connections with our target credentials, reuse it!
  if have psql && PGPASSWORD="$PG_PASSWORD" psql -h "$PG_HOST" -p "$PG_PORT" -U "$PG_USER" -d "$PG_DB" -c "SELECT 1;" >/dev/null 2>&1; then
    ok "Reusing existing PostgreSQL at ${PG_HOST}:${PG_PORT}/${PG_DB}"
    return 0
  fi

  case "$PG_MODE" in
    docker) provision_postgres_docker ;;
    podman) provision_postgres_podman ;;
    native) provision_postgres_native ;;
    auto)
      if docker_ready; then
        provision_postgres_docker
      elif podman_ready; then
        info "Docker daemon unavailable; using rootless Podman for PostgreSQL provisioning."
        provision_postgres_podman
      else
        info "Docker and Podman unavailable; falling back to native PostgreSQL provisioning."
        provision_postgres_native
      fi
      ;;
  esac
}

distrobox_container_exists() {
  local target_name="$1"
  local list_out=""
  list_out="$(distrobox list --no-color 2>/dev/null || true)"
  awk -F'|' -v target="$target_name" '
    NR == 1 { next }
    {
      name = $2
      gsub(/^[[:space:]]+|[[:space:]]+$/, "", name)
      if (name == target) {
        found = 1
        exit 0
      }
    }
    END { exit(found ? 0 : 1) }
  ' <<< "$list_out"
}

steamos_check_host() {
  local check_failed=0
  prepend_local_bin

  if podman_ready; then
    ok "Podman ready: $(podman --version 2>/dev/null || echo podman)"
  else
    warn "Podman is missing or not ready (required on SteamOS / immutable Linux; never modifies /)."
    check_failed=1
  fi

  if have distrobox; then
    ok "Distrobox available: $(distrobox version 2>/dev/null | head -n 1 || echo distrobox)"
    if distrobox_container_exists "$DISTROBOX_NAME"; then
      ok "Distrobox container '${DISTROBOX_NAME}' already exists"
    else
      info "Distrobox container '${DISTROBOX_NAME}' not created yet (will be created on bootstrap)"
    fi
  else
    warn "Distrobox is missing (install user-locally into ~/.local without touching /)."
    check_failed=1
  fi

  case "$PG_MODE" in
    skip)
      info "Skipping PostgreSQL check (--pg=skip)"
      ;;
    docker)
      if have pg_isready && pg_isready -h "$PG_HOST" -p "$PG_PORT" -U "$PG_USER" -d "$PG_DB" >/dev/null 2>&1; then
        ok "PostgreSQL already reachable at ${PG_HOST}:${PG_PORT}/${PG_DB}"
      elif docker_ready; then
        ok "Docker Compose available for PostgreSQL provisioning (--pg=docker)"
      else
        warn "Docker Compose is not available or daemon is not running (--pg=docker)"
        check_failed=1
      fi
      ;;
    podman|auto)
      if podman_ready && podman container exists "$PG_CONTAINER_NAME" >/dev/null 2>&1; then
        if podman exec "$PG_CONTAINER_NAME" pg_isready -h 127.0.0.1 -U "$PG_USER" -d "$PG_DB" >/dev/null 2>&1; then
          ok "Podman PostgreSQL container '${PG_CONTAINER_NAME}' is running and ready"
        else
          info "Podman PostgreSQL container '${PG_CONTAINER_NAME}' exists (stopped; will start on bootstrap)"
        fi
      elif have pg_isready && pg_isready -h "$PG_HOST" -p "$PG_PORT" -U "$PG_USER" -d "$PG_DB" >/dev/null 2>&1; then
        ok "PostgreSQL already reachable at ${PG_HOST}:${PG_PORT}/${PG_DB}"
      elif podman_ready; then
        ok "Podman available to provision PostgreSQL container '${PG_CONTAINER_NAME}'"
      else
        warn "PostgreSQL is not reachable and Podman is unavailable"
        check_failed=1
      fi
      ;;
  esac

  if [[ "$check_failed" -ne 0 ]]; then
    warn "One or more host prerequisites are missing for SteamOS / immutable Linux."
    exit 1
  fi
  ok "All host prerequisites satisfied for SteamOS / immutable Linux."
  exit 0
}

export_runtime_env_vars() {
  export DATABASE_URL
  export PG_USER
  export PG_PASSWORD
  export PG_DB
  export PG_HOST
  export PG_PORT
  export PG_CONTAINER_NAME
  export PG_VOLUME_NAME
  export DISTROBOX_NAME
  export CLI_INSTALL_DIR
  export MESSENGER_BIND_ADDR
  export CUSTOM_DB_PATH

  local var
  for var in \
    STATIC_DIR \
    TLS_CERT_PATH \
    TLS_KEY_PATH \
    DATA_ENCRYPTION_KEY \
    ALLOWED_ORIGINS \
    ALLOW_REGISTRATION \
    REGISTRATION_INVITE_CODE \
    ADMIN_TOKEN \
    SESSION_IDLE_TTL_DAYS \
    SECURE_COOKIES
  do
    if [[ -n "${!var:-}" ]]; then
      export "${var?}"
    fi
  done
}

run_steamos_host_flow() {
  prepend_local_bin

  if [[ "$OS" != "Linux" ]]; then
    die "--target=steamos is only supported on Linux hosts (detected OS: ${OS})."
  fi

  validate_container_name "DISTROBOX_NAME" "$DISTROBOX_NAME"
  validate_image_ref "DISTROBOX_IMAGE" "$DISTROBOX_IMAGE"
  validate_container_name "PG_CONTAINER_NAME" "$PG_CONTAINER_NAME"

  if [[ "$PG_MODE" == "native" ]]; then
    die "--pg=native is not supported with --target=steamos (immutable root filesystem). Use --pg=podman (default) or --pg=skip."
  fi

  if [[ "$PG_MODE" != "skip" ]]; then
    validate_pg_host "$PG_HOST"
    validate_port "$PG_PORT"
    validate_pg_identifiers
  fi

  if [[ "$CHECK_ONLY" -eq 1 ]]; then
    steamos_check_host
  fi

  if ! podman_ready; then
    die "Podman is required for --target=steamos (ships preinstalled on SteamOS 3.5+). Verify 'podman info' succeeds without sudo; this script will never run pacman or 'steamos-readonly disable'."
  fi
  ok "Podman ready on host (zero writes to /)"

  if ! have distrobox; then
    cat >&2 <<'EOF'
[error] Distrobox is required for --target=steamos, but was not found on PATH (including ~/.local/bin).
        Install Distrobox user-locally under ~/.local (zero writes to /) using the official release tarball:
          https://distrobox.it/#installation
        Then ensure ~/.local/bin is in PATH and re-run ./scripts/bootstrap.sh --target=steamos
EOF
    exit 1
  fi
  ok "Distrobox available on host"

  case "$PG_MODE" in
    skip)
      info "Skipping host PostgreSQL provisioning (--pg=skip)"
      ;;
    podman|auto)
      provision_postgres_podman
      ;;
    docker)
      provision_postgres_docker
      ;;
  esac

  if distrobox_container_exists "$DISTROBOX_NAME"; then
    ok "Reusing existing Distrobox container '${DISTROBOX_NAME}'"
  else
    info "Creating Distrobox container '${DISTROBOX_NAME}' (${DISTROBOX_IMAGE})..."
    distrobox create --name "$DISTROBOX_NAME" --image "$DISTROBOX_IMAGE" --yes
    ok "Created Distrobox container '${DISTROBOX_NAME}'"
  fi

  local inner_args=("--target=linux" "--pg=skip")
  [[ "$RELEASE_MODE" -eq 1 ]] && inner_args+=("--release")
  [[ "$BUILD_WEB" -eq 0 ]]    && inner_args+=("--no-web")
  [[ "$INSTALL_CLI" -eq 0 ]]  && inner_args+=("--no-cli")
  [[ "$START_SERVER" -eq 1 ]] && inner_args+=("--start")
  [[ "$YES_MODE" -eq 1 ]]     && inner_args+=("--yes")

  # Inherit runtime/security env vars via process environment so secrets never appear in argv.
  export_runtime_env_vars
  export BOOTSTRAP_IN_DISTROBOX=1

  info "Handing off build & setup into Distrobox container '${DISTROBOX_NAME}'..."
  distrobox enter "$DISTROBOX_NAME" -- \
    env BOOTSTRAP_IN_DISTROBOX=1 "DISTROBOX_NAME=${DISTROBOX_NAME}" "PG_CONTAINER_NAME=${PG_CONTAINER_NAME}" \
    "${REPO_ROOT}/scripts/bootstrap.sh" "${inner_args[@]}"
}

build_web_frontend() {
  if [[ "$BUILD_WEB" -eq 0 ]]; then
    info "Skipping web frontend build (--no-web)"
    return 0
  fi
  info "Installing web dependencies (npm ci --ignore-scripts) and building web/dist..."
  (
    cd "${REPO_ROOT}/web"
    npm ci --ignore-scripts
    npm run build
  )
  ok "Web frontend built at web/dist"
}

shell_single_quote() {
  local s="$1" q="'"
  printf "'%s'" "${s//$q/$q\\$q$q}"
}

validate_cli_install_dir() {
  local dir="$1"
  [[ -n "$dir" ]] || die "CLI_INSTALL_DIR cannot be empty."
  case "$dir" in
    *$'\n'*|*$'\r'*|*:*)
      die "Unsafe CLI_INSTALL_DIR (cannot contain newlines or colons): '${dir}'"
      ;;
  esac
  local trimmed="${dir%/}"
  [[ -z "$trimmed" ]] && trimmed="/"
  case "$trimmed" in
    /|/bin|/sbin|/usr|/usr/bin|/usr/sbin|/etc|/lib|/lib64)
      die "Refusing to use system directory as CLI_INSTALL_DIR: '${dir}'"
      ;;
  esac
}

file_has_managed_cli_marker() {
  local path="$1" marker="$2"
  [[ -f "$path" && ! -L "$path" ]] || return 1
  awk -v marker="$marker" '
    NR <= 5 && $0 == marker { found = 1; exit 0 }
    NR > 5 { exit 1 }
    END { exit(found ? 0 : 1) }
  ' "$path" 2>/dev/null
}

ensure_cli_dir_in_shell_rc() {
  local cli_dir="$1"
  local path_start="# >>> messenger cli path >>>"
  local path_end="# <<< messenger cli path <<<"
  local sq_dir sq_colon_dir desired_export
  sq_dir="$(shell_single_quote "$cli_dir")"
  sq_colon_dir="$(shell_single_quote ":${cli_dir}:")"
  desired_export="  *) export PATH=${sq_dir}\":\$PATH\" ;;"

  if [[ ":$PATH:" != *":${cli_dir}:"* ]]; then
    export PATH="${cli_dir}:${PATH}"
  fi

  local rc_targets=()
  local candidate
  for candidate in "${HOME}/.bashrc" "${HOME}/.bash_profile" "${HOME}/.zshrc" "${HOME}/.profile"; do
    if [[ -f "$candidate" || -L "$candidate" ]]; then
      rc_targets+=("$candidate")
    fi
  done

  if [[ "${#rc_targets[@]}" -eq 0 ]]; then
    case "${SHELL:-}" in
      *zsh)  rc_targets=("${HOME}/.zshrc") ;;
      *bash) rc_targets=("${HOME}/.bashrc") ;;
      *)     rc_targets=("${HOME}/.profile") ;;
    esac
  fi

  local rc_file updated=0
  for rc_file in "${rc_targets[@]}"; do
    if [[ -L "$rc_file" ]]; then
      warn "Skipping symlinked shell rc ${rc_file} (add ${cli_dir} to PATH manually)."
      continue
    fi
    if [[ -f "$rc_file" ]] && grep -qF -- "$path_start" "$rc_file" 2>/dev/null; then
      if grep -qF -- "$desired_export" "$rc_file" 2>/dev/null; then
        continue
      fi
      # Managed block exists for an older CLI_INSTALL_DIR; replace it safely if balanced.
      local mode="" tmp_rc=""
      mode="$(stat -c '%a' "$rc_file" 2>/dev/null || stat -f '%Lp' "$rc_file" 2>/dev/null || true)"
      tmp_rc="$(mktemp "${rc_file}.messenger-bootstrap.XXXXXX")"
      if ! awk -v start="$path_start" -v end="$path_end" '
        $0 == start { skipping = 1; next }
        skipping && $0 == end { skipping = 0; next }
        !skipping { print }
        END { if (skipping) exit 2 }
      ' "$rc_file" > "$tmp_rc"; then
        rm -f -- "$tmp_rc"
        warn "Skipping ${rc_file}: unclosed managed PATH block (missing '${path_end}'); left untouched."
        continue
      fi
      {
        printf '\n%s\n' "$path_start"
        printf 'case ":$PATH:" in\n'
        printf '  *%s*) ;;\n' "$sq_colon_dir"
        printf '%s\n' "$desired_export"
        printf 'esac\n'
        printf '%s\n' "$path_end"
      } >> "$tmp_rc"
      if [[ -n "$mode" ]]; then
        chmod "$mode" "$tmp_rc" 2>/dev/null || true
      fi
      if ! mv -f -- "$tmp_rc" "$rc_file"; then
        rm -f -- "$tmp_rc"
        die "Failed to update ${rc_file}"
      fi
      updated=1
      ok "Updated ${cli_dir} PATH entry in ${rc_file}"
      continue
    fi
    {
      printf '\n%s\n' "$path_start"
      printf 'case ":$PATH:" in\n'
      printf '  *%s*) ;;\n' "$sq_colon_dir"
      printf '%s\n' "$desired_export"
      printf 'esac\n'
      printf '%s\n' "$path_end"
    } >> "$rc_file"
    updated=1
    ok "Added ${cli_dir} to PATH in ${rc_file}"
  done

  if [[ "$updated" -eq 0 ]]; then
    ok "${cli_dir} PATH entry already configured in shell profile"
  fi
}

install_cli_to_path() {
  local target_sub="$1"
  local cli_bin="${REPO_ROOT}/target/${target_sub}/messenger"
  [[ -x "$cli_bin" ]] || die "CLI binary not found at ${cli_bin}"

  validate_cli_install_dir "$CLI_INSTALL_DIR"
  mkdir -p -- "$CLI_INSTALL_DIR"
  local abs_cli_dir
  abs_cli_dir="$(cd -- "$CLI_INSTALL_DIR" && pwd)"
  validate_cli_install_dir "$abs_cli_dir"
  CLI_INSTALL_DIR="$abs_cli_dir"

  local wrapper_path="${CLI_INSTALL_DIR}/messenger"
  local managed_marker="# messenger-bootstrap-managed"

  if [[ -e "$wrapper_path" || -L "$wrapper_path" ]]; then
    local is_managed=0
    if [[ -L "$wrapper_path" ]]; then
      local link_target=""
      link_target="$(readlink "$wrapper_path" 2>/dev/null || true)"
      if [[ "$link_target" == "${REPO_ROOT}/"* ]]; then
        is_managed=1
      fi
    elif file_has_managed_cli_marker "$wrapper_path" "$managed_marker"; then
      is_managed=1
    fi
    if [[ "$is_managed" -eq 0 ]]; then
      warn "Skipping CLI PATH install: ${wrapper_path} already exists and is not managed by messenger bootstrap."
      return 0
    fi
  fi

  local quoted_bin quoted_box tmp_wrapper
  quoted_bin="$(printf '%q' "$cli_bin")"
  if [[ "$BOOTSTRAP_IN_DISTROBOX" == "1" ]]; then
    validate_container_name "DISTROBOX_NAME" "$DISTROBOX_NAME"
    quoted_box="$(printf '%q' "$DISTROBOX_NAME")"
  fi

  tmp_wrapper="$(mktemp "${CLI_INSTALL_DIR}/.messenger.tmp.XXXXXX")"

  if [[ "$BOOTSTRAP_IN_DISTROBOX" == "1" ]]; then
    {
      printf '#!/usr/bin/env bash\n'
      printf '%s\n' "$managed_marker"
      printf 'set -euo pipefail\n'
      printf 'if [[ -n "${CONTAINER_ID:-}" || -f "${BOOTSTRAP_CONTAINERENV_FILE:-/run/.containerenv}" || -f "${BOOTSTRAP_DOCKERENV_FILE:-/.dockerenv}" ]]; then\n'
      printf '  exec -- %s "$@"\n' "$quoted_bin"
      printf 'fi\n'
      printf 'if ! command -v distrobox >/dev/null 2>&1 && [[ -x "${HOME}/.local/bin/distrobox" ]]; then\n'
      printf '  export PATH="${HOME}/.local/bin:${PATH}"\n'
      printf 'fi\n'
      printf 'exec distrobox enter %s -- %s "$@"\n' "$quoted_box" "$quoted_bin"
    } > "$tmp_wrapper"
  else
    {
      printf '#!/usr/bin/env bash\n'
      printf '%s\n' "$managed_marker"
      printf 'set -euo pipefail\n'
      printf 'exec -- %s "$@"\n' "$quoted_bin"
    } > "$tmp_wrapper"
  fi

  chmod 0755 "$tmp_wrapper"
  mv -f -- "$tmp_wrapper" "$wrapper_path"
  ok "Installed 'messenger' CLI wrapper to ${wrapper_path}"

  ensure_cli_dir_in_shell_rc "$CLI_INSTALL_DIR"
}

build_rust_binaries() {
  local profile_flag=()
  local target_sub="debug"
  if [[ "$RELEASE_MODE" -eq 1 ]]; then
    profile_flag=(--release)
    target_sub="release"
  fi

  info "Building Rust binaries (messenger-server, messenger) [${target_sub}]..."
  (
    cd "$REPO_ROOT"
    cargo build --locked --bins ${profile_flag[@]+"${profile_flag[@]}"}
  )
  ok "Built ${REPO_ROOT}/target/${target_sub}/messenger-server and messenger"

  if [[ "$INSTALL_CLI" -eq 1 ]]; then
    install_cli_to_path "$target_sub"
  else
    info "Skipping CLI PATH install (--no-cli)"
  fi
}

start_server() {
  local target_sub="debug"
  [[ "$RELEASE_MODE" -eq 1 ]] && target_sub="release"
  local bin="${REPO_ROOT}/target/${target_sub}/messenger-server"
  [[ -x "$bin" ]] || die "Server binary not found at $bin"

  export_runtime_env_vars
  if [[ "$BUILD_WEB" -eq 1 && -f "${REPO_ROOT}/web/dist/index.html" ]]; then
    export STATIC_DIR="${STATIC_DIR:-${REPO_ROOT}/web/dist}"
  fi

  local tls_cert="${TLS_CERT_PATH:-}" tls_key="${TLS_KEY_PATH:-}"
  tls_cert="${tls_cert#"${tls_cert%%[![:space:]]*}"}"
  tls_cert="${tls_cert%"${tls_cert##*[![:space:]]}"}"
  tls_key="${tls_key#"${tls_key%%[![:space:]]*}"}"
  tls_key="${tls_key%"${tls_key##*[![:space:]]}"}"

  local scheme="http"
  if [[ -n "$tls_cert" && -n "$tls_key" ]]; then
    scheme="https"
  elif [[ -n "$tls_cert" || -n "$tls_key" ]]; then
    warn "Only one of TLS_CERT_PATH / TLS_KEY_PATH is set; messenger-server requires both for native TLS."
  fi

  info "Starting messenger-server on ${scheme}://${MESSENGER_BIND_ADDR}"
  [[ -n "${STATIC_DIR:-}" ]] && info "Serving web UI from ${STATIC_DIR}"
  exec "$bin"
}

print_completion_summary() {
  local target_sub="debug" release_hint="" static_line_box="" static_line_std="" cli_hint=""
  if [[ "$RELEASE_MODE" -eq 1 ]]; then
    target_sub="release"
    release_hint=" --release"
  fi
  if [[ "$BUILD_WEB" -eq 1 ]]; then
    static_line_box="    STATIC_DIR=\"${REPO_ROOT}/web/dist\" \\"$'\n'
    static_line_std="  STATIC_DIR=\"${REPO_ROOT}/web/dist\" \\"$'\n'
  fi

  local display_db_url="postgres://${PG_USER}:***@${PG_HOST}:${PG_PORT}/${PG_DB}"
  if [[ "$PG_PASSWORD" == "messenger_dev_password" && "$DATABASE_URL" == "postgres://${PG_USER}:${PG_PASSWORD}@${PG_HOST}:${PG_PORT}/${PG_DB}" ]]; then
    display_db_url="$DATABASE_URL"
  fi

  local distrobox_wrapper_note=""
  if [[ "$INSTALL_CLI" -eq 1 ]]; then
    cli_hint="  messenger --help   (installed at ${CLI_INSTALL_DIR}/messenger; open a new shell if PATH was just updated)"
    distrobox_wrapper_note=" (the 'messenger' CLI wrapper in ${CLI_INSTALL_DIR} handles this automatically)"
  elif [[ "$BOOTSTRAP_IN_DISTROBOX" == "1" ]]; then
    cli_hint="  distrobox enter ${DISTROBOX_NAME} -- \"${REPO_ROOT}/target/${target_sub}/messenger\" --help"
  else
    cli_hint="  \"${REPO_ROOT}/target/${target_sub}/messenger\" --help"
  fi

  if [[ "$BOOTSTRAP_IN_DISTROBOX" == "1" ]]; then
    cat <<EOF

Bootstrap complete (Distrobox container '${DISTROBOX_NAME}')!

Note: Binaries compiled inside Distrobox link against the container's glibc, so server/cargo
commands run via 'distrobox enter ${DISTROBOX_NAME} -- ...'${distrobox_wrapper_note}. Host PostgreSQL is managed via:
  podman start ${PG_CONTAINER_NAME}
  podman stop ${PG_CONTAINER_NAME}

Start the server:
  distrobox enter ${DISTROBOX_NAME} -- env \\
    DATABASE_URL="${display_db_url}" \\
    CUSTOM_DB_PATH="${CUSTOM_DB_PATH}" \\
${static_line_box}    "${REPO_ROOT}/target/${target_sub}/messenger-server"

Or re-run with --start:
  ./scripts/bootstrap.sh --target=steamos${release_hint} --start

CLI:
${cli_hint}

Run the full test suite:
  distrobox enter ${DISTROBOX_NAME} -- env TEST_DATABASE_URL="${display_db_url}" cargo test --locked

To uninstall later:
  ./scripts/uninstall.sh --dry-run
EOF
    return 0
  fi

  cat <<EOF

Bootstrap complete!

Start the server:
  DATABASE_URL="${display_db_url}" \\
  CUSTOM_DB_PATH="${CUSTOM_DB_PATH}" \\
${static_line_std}  "${REPO_ROOT}/target/${target_sub}/messenger-server"

Or re-run with --start:
  ./scripts/bootstrap.sh${release_hint} --start

CLI:
${cli_hint}

Run the full test suite:
  TEST_DATABASE_URL="${display_db_url}" cargo test --locked

To uninstall later:
  ./scripts/uninstall.sh --dry-run
EOF
}

main() {
  parse_args "$@"
  prepend_local_bin
  detect_os
  detect_target
  select_target
  if [[ "$BOOTSTRAP_IN_DISTROBOX" == "1" && "$TARGET" == "steamos" ]]; then
    info "Already inside Distrobox container '${DISTROBOX_NAME}'; continuing with target 'linux'."
    TARGET="linux"
  fi
  apply_target_defaults

  info "Detected platform: ${OS} (package manager: ${PKG_MGR}, target: ${TARGET}, pg: ${PG_MODE})"

  if [[ "$TARGET" == "steamos" && "$BOOTSTRAP_IN_DISTROBOX" != "1" ]]; then
    run_steamos_host_flow
    return 0
  fi

  if [[ "$CHECK_ONLY" -eq 1 ]]; then
    local check_failed=0
    ensure_base_tools || check_failed=1
    ensure_rust       || check_failed=1
    ensure_node       || check_failed=1
    ensure_postgres   || check_failed=1
    if [[ "$check_failed" -ne 0 ]]; then
      warn "One or more prerequisites are missing. Run './scripts/bootstrap.sh' to install them."
      exit 1
    fi
    ok "All prerequisites satisfied."
    exit 0
  fi

  # Call directly (never on the left-hand side of `||`) so `set -e` stays active inside each step.
  ensure_base_tools
  ensure_rust
  ensure_node
  ensure_postgres

  build_web_frontend
  build_rust_binaries

  if [[ "$START_SERVER" -eq 1 ]]; then
    start_server
  fi

  print_completion_summary
}

if [[ "${BOOTSTRAP_SOURCE_ONLY:-0}" != "1" ]]; then
  main "$@"
fi

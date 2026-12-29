#!/usr/bin/env bash
# Fresh-machine bootstrap script for messenger-server, the Rust CLI, and the web client.
#
# Installs/verifies required toolchains (Git, C compiler, Rust >= 1.89, Node.js >= 22.18),
# provisions PostgreSQL (Docker Compose or native), builds web/dist and Rust binaries,
# and optionally starts the server immediately.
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

PG_MODE="auto"       # auto | docker | native | skip
BUILD_WEB=1
RELEASE_MODE=0
START_SERVER=0
INSTALL_CLI=0
CHECK_ONLY=0
YES_MODE=0

# Default local dev database settings (matches docker-compose.yml).
PG_USER="${PG_USER:-messenger}"
PG_PASSWORD="${PG_PASSWORD:-messenger_dev_password}"
PG_DB="${PG_DB:-messenger}"
PG_HOST="${PG_HOST:-localhost}"
PG_PORT="${PG_PORT:-5432}"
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
  --pg=<mode>       PostgreSQL setup mode: auto (default), docker, native, or skip
  --no-web          Skip Node.js check and web/ frontend build
  --release         Build optimized release binaries (target/release/*)
  --install-cli     Also install the \`messenger\` CLI into ~/.cargo/bin
  --start           Start messenger-server immediately after setup finishes
  --check           Check installed dependencies only (make no changes)
  -y, --yes         Non-interactive package installs (pass -y/--noconfirm to apt/dnf/pacman)
  -h, --help        Show this help text

Environment overrides:
  DATABASE_URL           Full PostgreSQL URL (default: postgres://messenger:...@localhost:5432/messenger)
  PG_USER / PG_PASSWORD  Local PostgreSQL credentials (used for Docker Compose & native Postgres provisioning)
  PG_DB / PG_PORT        Local PostgreSQL database name and port
  MESSENGER_BIND_ADDR    Bind address when using --start (default: 127.0.0.1:8080)
  CUSTOM_DB_PATH         Path to mirrored db-engine file (default: ./messenger_custom.db)
  ADMIN_TOKEN            Optional admin bearer token for /api/v1/storage/* endpoints
  ALLOWED_ORIGINS        Optional comma-separated CORS origin allowlist

Examples:
  ./scripts/bootstrap.sh                      # Install deps, start Postgres, build everything
  ./scripts/bootstrap.sh --start              # Same, then launch server + web UI on :8080
  ./scripts/bootstrap.sh --pg=native --release --start   # Bare-metal / Raspberry Pi setup
  ./scripts/bootstrap.sh --check              # Verify toolchain status without installing
EOF
}

parse_args() {
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --pg=*)
        PG_MODE="${1#--pg=}"
        case "$PG_MODE" in
          auto|docker|native|skip) ;;
          *) die "Invalid --pg mode '$PG_MODE' (expected auto, docker, native, or skip)" ;;
        esac
        ;;
      --pg)
        [[ $# -ge 2 ]] || die "Missing value for --pg"
        shift
        PG_MODE="$1"
        case "$PG_MODE" in
          auto|docker|native|skip) ;;
          *) die "Invalid --pg mode '$PG_MODE' (expected auto, docker, native, or skip)" ;;
        esac
        ;;
      --no-web)      BUILD_WEB=0 ;;
      --release)     RELEASE_MODE=1 ;;
      --install-cli) INSTALL_CLI=1 ;;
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

ensure_postgres() {
  if [[ "$PG_MODE" == "skip" ]]; then
    info "Skipping PostgreSQL provisioning (--pg=skip)"
    return 0
  fi

  prepend_brew_keg_bin "postgresql@16"

  if [[ "$CHECK_ONLY" -eq 1 ]]; then
    if have pg_isready && pg_isready -h "$PG_HOST" -p "$PG_PORT" -U "$PG_USER" -d "$PG_DB" >/dev/null 2>&1; then
      ok "PostgreSQL already reachable at ${PG_HOST}:${PG_PORT}/${PG_DB}"
      return 0
    elif docker_ready; then
      ok "Docker Compose available for PostgreSQL provisioning"
      return 0
    elif have psql; then
      warn "PostgreSQL client installed, but server is not accepting connections at ${PG_HOST}:${PG_PORT}"
      return 1
    else
      warn "Neither Docker Compose nor PostgreSQL detected"
      return 1
    fi
  fi

  # If PostgreSQL is already accepting connections with our target credentials, reuse it!
  if have psql && PGPASSWORD="$PG_PASSWORD" psql -h "$PG_HOST" -p "$PG_PORT" -U "$PG_USER" -d "$PG_DB" -c "SELECT 1;" >/dev/null 2>&1; then
    ok "Reusing existing PostgreSQL at ${PG_HOST}:${PG_PORT}/${PG_DB}"
    return 0
  fi

  case "$PG_MODE" in
    docker) provision_postgres_docker ;;
    native) provision_postgres_native ;;
    auto)
      if docker_ready; then
        provision_postgres_docker
      else
        info "Docker daemon unavailable; falling back to native PostgreSQL provisioning."
        provision_postgres_native
      fi
      ;;
  esac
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
    info "Installing 'messenger' CLI into ~/.cargo/bin..."
    (
      cd "$REPO_ROOT"
      cargo install --path . --bin messenger --locked
    )
    ok "Installed 'messenger' CLI into ~/.cargo/bin"
  fi
}

start_server() {
  local target_sub="debug"
  [[ "$RELEASE_MODE" -eq 1 ]] && target_sub="release"
  local bin="${REPO_ROOT}/target/${target_sub}/messenger-server"
  [[ -x "$bin" ]] || die "Server binary not found at $bin"

  export DATABASE_URL
  export MESSENGER_BIND_ADDR
  export CUSTOM_DB_PATH
  if [[ "$BUILD_WEB" -eq 1 && -f "${REPO_ROOT}/web/dist/index.html" ]]; then
    export STATIC_DIR="${STATIC_DIR:-${REPO_ROOT}/web/dist}"
  fi

  info "Starting messenger-server on http://${MESSENGER_BIND_ADDR}"
  [[ -n "${STATIC_DIR:-}" ]] && info "Serving web UI from ${STATIC_DIR}"
  exec "$bin"
}

main() {
  parse_args "$@"
  detect_os
  info "Detected platform: ${OS} (package manager: ${PKG_MGR})"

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

  local target_sub="debug"
  [[ "$RELEASE_MODE" -eq 1 ]] && target_sub="release"

  local display_db_url="postgres://${PG_USER}:***@${PG_HOST}:${PG_PORT}/${PG_DB}"
  if [[ "$PG_PASSWORD" == "messenger_dev_password" && "$DATABASE_URL" == "postgres://${PG_USER}:${PG_PASSWORD}@${PG_HOST}:${PG_PORT}/${PG_DB}" ]]; then
    display_db_url="$DATABASE_URL"
  fi

  cat <<EOF

Bootstrap complete!

Start the server (single-origin API + Web UI):
  DATABASE_URL="${display_db_url}" \\
  CUSTOM_DB_PATH="${CUSTOM_DB_PATH}" \\
  STATIC_DIR="${REPO_ROOT}/web/dist" \\
  ${REPO_ROOT}/target/${target_sub}/messenger-server

Or re-run with --start:
  ./scripts/bootstrap.sh --start

CLI binary:
  ${REPO_ROOT}/target/${target_sub}/messenger --help

Run the full test suite:
  TEST_DATABASE_URL="${display_db_url}" cargo test --locked
EOF
}

main "$@"

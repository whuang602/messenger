#!/usr/bin/env bash
# Shared constants, logging, container helpers, and CLI/RC safety utilities
# sourced by scripts/bootstrap.sh and scripts/uninstall.sh.
# shellcheck shell=bash

PATH_BLOCK_START="# >>> messenger cli path >>>"
PATH_BLOCK_END="# <<< messenger cli path <<<"
CLI_MANAGED_MARKER="# messenger-bootstrap-managed"

DOCKERENV_FILE="${BOOTSTRAP_DOCKERENV_FILE:-/.dockerenv}"
CONTAINERENV_FILE="${BOOTSTRAP_CONTAINERENV_FILE:-/run/.containerenv}"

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

have() { command -v "$1" >/dev/null 2>&1; }

prepend_local_bin() {
  if [[ -d "${HOME}/.local/bin" && ":$PATH:" != *":${HOME}/.local/bin:"* ]]; then
    export PATH="${HOME}/.local/bin:${PATH}"
  fi
}

in_container() {
  [[ -f "${DOCKERENV_FILE:-/.dockerenv}" || -f "${CONTAINERENV_FILE:-/run/.containerenv}" || -n "${CONTAINER_ID:-}" || "${BOOTSTRAP_IN_DISTROBOX:-0}" == "1" ]]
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

run_docker_compose() {
  local compose="$1"
  shift
  if [[ "$compose" == "docker compose" ]]; then
    docker compose "$@"
  else
    docker-compose "$@"
  fi
}

docker_ready() {
  have docker && docker info >/dev/null 2>&1 && docker_compose_cmd >/dev/null 2>&1
}

podman_ready() {
  have podman && podman info >/dev/null 2>&1
}

validate_container_name() {
  local label="$1" value="$2"
  [[ "$value" =~ ^[a-zA-Z0-9][a-zA-Z0-9_.-]*$ ]] || die "Unsafe ${label} value: '${value}'"
}

validate_port() {
  local port="$1" label="${2:-PG_PORT}"
  [[ "$port" =~ ^[1-9][0-9]{0,4}$ ]] && (( 10#$port >= 1 && 10#$port <= 65535 )) || die "Invalid ${label} value: '${port}' (expected 1-65535)"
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

file_has_managed_cli_marker() {
  local path="$1"
  [[ -f "$path" && ! -L "$path" ]] || return 1
  awk -v marker="$CLI_MANAGED_MARKER" '
    NR <= 5 && $0 == marker { found = 1; exit 0 }
    NR > 5 { exit 1 }
    END { exit(found ? 0 : 1) }
  ' "$path" 2>/dev/null
}

is_managed_cli_path() {
  local cli_path="$1"
  if [[ -L "$cli_path" ]]; then
    local link_target="" repo_root="${REPO_ROOT:-}"
    repo_root="${repo_root%/}"
    link_target="$(readlink "$cli_path" 2>/dev/null || true)"
    [[ -n "$repo_root" && "$link_target" == "${repo_root}/"* && "/${link_target}/" != *"/../"* ]]
    return $?
  fi
  file_has_managed_cli_marker "$cli_path"
}

strip_managed_path_block_to_file() {
  local src_file="$1" dst_file="$2"
  awk -v start="$PATH_BLOCK_START" -v end="$PATH_BLOCK_END" '
    $0 == start { skipping = 1; next }
    skipping && $0 == end { skipping = 0; next }
    !skipping { print }
    END { if (skipping) exit 2 }
  ' "$src_file" > "$dst_file"
}

file_mode_octal() {
  local path="$1"
  stat -c '%a' "$path" 2>/dev/null || stat -f '%Lp' "$path" 2>/dev/null || true
}

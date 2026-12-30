#!/usr/bin/env bash
# Safe, repeatable uninstall script for messenger bootstrap artifacts.
#
# Removes the managed `messenger` CLI wrapper from PATH (~/.local/bin/messenger),
# strips the managed PATH block from shell rc files, stops/removes Podman/Docker
# PostgreSQL containers and the SteamOS Distrobox container, and cleans local
# build artifacts. Preserves database volumes and user data unless `--purge-data`
# is explicitly passed. Never modifies `/` or runs sudo/pacman/steamos-readonly.
#
# Usage:
#   ./scripts/uninstall.sh [OPTIONS]
#
# Run `./scripts/uninstall.sh --help` for full option documentation.

set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd -- "$SCRIPT_DIR/.." && pwd)"

DRY_RUN=0
PURGE_DATA=0
KEEP_DISTROBOX=0
KEEP_POSTGRES=0
KEEP_BUILDS=0
YES_MODE=0

CLI_INSTALL_DIR="${CLI_INSTALL_DIR:-${HOME}/.local/bin}"
PG_CONTAINER_NAME="${PG_CONTAINER_NAME:-messenger-postgres}"
PG_VOLUME_NAME="${PG_VOLUME_NAME:-messenger-pgdata}"
DISTROBOX_NAME="${DISTROBOX_NAME:-messenger}"
CUSTOM_DB_PATH="${CUSTOM_DB_PATH:-${REPO_ROOT}/messenger_custom.db}"

DOCKERENV_FILE="${BOOTSTRAP_DOCKERENV_FILE:-/.dockerenv}"
CONTAINERENV_FILE="${BOOTSTRAP_CONTAINERENV_FILE:-/run/.containerenv}"

PATH_BLOCK_START="# >>> messenger cli path >>>"
PATH_BLOCK_END="# <<< messenger cli path <<<"
CLI_MANAGED_MARKER="# messenger-bootstrap-managed"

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
Uninstall messenger bootstrap artifacts cleanly (zero host root / writes).

Usage:
  ./scripts/uninstall.sh [OPTIONS]

Options:
  --dry-run         Preview actions without removing or modifying anything
  --purge-data      Also remove PostgreSQL data volumes (Podman/Docker) and CUSTOM_DB_PATH
  --keep-postgres   Leave Podman and Docker Compose PostgreSQL containers untouched
  --keep-distrobox  Leave the Distrobox container untouched
  --keep-builds     Leave local build artifacts (target/, web/dist, web/node_modules)
  -y, --yes         Skip interactive confirmation prompt (required for non-TTY runs)
  -h, --help        Show this help text

Environment overrides:
  CLI_INSTALL_DIR        Directory where \`messenger\` CLI was installed (default: ~/.local/bin)
  PG_CONTAINER_NAME      Podman Postgres container name (default: messenger-postgres)
  PG_VOLUME_NAME         Podman Postgres named volume (default: messenger-pgdata)
  DISTROBOX_NAME         Distrobox container name (default: messenger)
  CUSTOM_DB_PATH         Mirrored db-engine file path (default: ./messenger_custom.db)

Safety guarantees:
  - Never removes the git repository, system toolchains (Rust, Node, Podman, Distrobox),
    or native system PostgreSQL packages, and never runs sudo/pacman/steamos-readonly.
  - Preserves PostgreSQL data volumes and CUSTOM_DB_PATH unless --purge-data is passed.
  - Only removes CLI files marked as managed by messenger bootstrap (or symlinks into this repo).
EOF
}

parse_args() {
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --dry-run)        DRY_RUN=1 ;;
      --purge-data)     PURGE_DATA=1 ;;
      --keep-postgres)  KEEP_POSTGRES=1 ;;
      --keep-distrobox) KEEP_DISTROBOX=1 ;;
      --keep-builds)    KEEP_BUILDS=1 ;;
      -y|--yes)         YES_MODE=1 ;;
      -h|--help)        usage; exit 0 ;;
      *)                die "Unknown option '$1'. Run with --help for usage." ;;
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

in_container() {
  [[ -f "$DOCKERENV_FILE" || -f "$CONTAINERENV_FILE" || -n "${CONTAINER_ID:-}" ]]
}

validate_container_name() {
  local label="$1" value="$2"
  [[ "$value" =~ ^[a-zA-Z0-9][a-zA-Z0-9_.-]*$ ]] || die "Unsafe ${label} value: '${value}'"
}

podman_ready() {
  have podman && podman info >/dev/null 2>&1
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
  have docker && docker_compose_cmd >/dev/null 2>&1 && docker info >/dev/null 2>&1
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

confirm_uninstall() {
  if [[ "$DRY_RUN" -eq 1 || "$YES_MODE" -eq 1 ]]; then
    return 0
  fi

  if [[ ! -t 0 || ! -t 1 ]]; then
    die "Refusing to uninstall non-interactively without --yes (or use --dry-run to preview)."
  fi

  printf '\nThis will uninstall messenger bootstrap artifacts:\n'
  printf '  - Managed CLI wrapper: %s/messenger (and ~/.cargo/bin/messenger if installed from this repo)\n' "$CLI_INSTALL_DIR"
  printf '  - Managed PATH block in shell rc files (~/.bashrc, ~/.bash_profile, ~/.zshrc, ~/.profile)\n'
  if [[ "$KEEP_POSTGRES" -eq 0 ]]; then
    printf '  - Podman container '\''%s'\'' and/or Docker Compose Postgres container\n' "$PG_CONTAINER_NAME"
  fi
  if [[ "$KEEP_DISTROBOX" -eq 0 ]]; then
    printf '  - Distrobox container '\''%s'\'' (if present)\n' "$DISTROBOX_NAME"
  fi
  if [[ "$KEEP_BUILDS" -eq 0 ]]; then
    printf '  - Local build outputs (%s/target, web/dist, web/node_modules)\n' "$REPO_ROOT"
  fi
  if [[ "$PURGE_DATA" -eq 1 ]]; then
    printf '  - DATA PURGE ENABLED: Podman volume '\''%s'\'', Docker volumes, and %s\n' "$PG_VOLUME_NAME" "$CUSTOM_DB_PATH"
  else
    printf '  - Database volumes and %s will be PRESERVED (pass --purge-data to delete)\n' "$CUSTOM_DB_PATH"
  fi

  local answer=""
  printf '\nProceed with uninstall? [y/N]: '
  if ! IFS= read -r answer; then
    printf '\n'
    info "Uninstall cancelled."
    exit 0
  fi
  case "$answer" in
    y|Y|yes|YES|Yes) ;;
    *)
      info "Uninstall cancelled."
      exit 0
      ;;
  esac
}

file_has_managed_marker() {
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
    local link_target=""
    link_target="$(readlink "$cli_path" 2>/dev/null || true)"
    [[ "$link_target" == "${REPO_ROOT}/"* ]]
    return $?
  fi
  file_has_managed_marker "$cli_path"
}

is_repo_cargo_cli() {
  local meta
  for meta in "${HOME}/.cargo/.crates2.json" "${HOME}/.cargo/.crates.toml"; do
    if [[ -f "$meta" ]] && grep -qF -- "$REPO_ROOT" "$meta" 2>/dev/null; then
      return 0
    fi
  done
  return 1
}

remove_cli_wrapper() {
  local cli_path="${CLI_INSTALL_DIR}/messenger"
  if [[ -e "$cli_path" || -L "$cli_path" ]]; then
    if is_managed_cli_path "$cli_path"; then
      if [[ "$DRY_RUN" -eq 1 ]]; then
        info "[dry-run] Would remove managed CLI wrapper: ${cli_path}"
      else
        rm -f -- "$cli_path"
        ok "Removed CLI wrapper: ${cli_path}"
      fi
    else
      warn "Skipping ${cli_path}: not managed by messenger bootstrap (left untouched)."
    fi
  else
    info "No CLI wrapper found at ${cli_path}"
  fi

  local cargo_cli="${HOME}/.cargo/bin/messenger"
  if [[ -e "$cargo_cli" || -L "$cargo_cli" ]]; then
    if [[ -f "$cargo_cli" && ! -L "$cargo_cli" ]] && is_repo_cargo_cli; then
      if [[ "$DRY_RUN" -eq 1 ]]; then
        info "[dry-run] Would remove cargo-installed CLI binary: ${cargo_cli}"
      else
        rm -f -- "$cargo_cli"
        ok "Removed cargo-installed CLI binary: ${cargo_cli}"
      fi
    else
      warn "Skipping ${cargo_cli}: not verified as installed from ${REPO_ROOT} (left untouched)."
    fi
  fi
}

strip_managed_path_block_from_file() {
  local rc_file="$1"
  if [[ -L "$rc_file" ]]; then
    warn "Skipping symlinked shell rc ${rc_file} (remove managed PATH block manually if present)."
    return 0
  fi
  [[ -f "$rc_file" ]] || return 0
  grep -qF -- "$PATH_BLOCK_START" "$rc_file" 2>/dev/null || return 0

  if [[ "$DRY_RUN" -eq 1 ]]; then
    info "[dry-run] Would remove managed PATH block from ${rc_file}"
    return 0
  fi

  local mode=""
  mode="$(stat -c '%a' "$rc_file" 2>/dev/null || stat -f '%Lp' "$rc_file" 2>/dev/null || true)"

  local tmp_file
  tmp_file="$(mktemp "${rc_file}.messenger-uninstall.XXXXXX")"
  if ! awk -v start="$PATH_BLOCK_START" -v end="$PATH_BLOCK_END" '
    $0 == start { skipping = 1; next }
    skipping && $0 == end { skipping = 0; next }
    !skipping { print }
    END { if (skipping) exit 2 }
  ' "$rc_file" > "$tmp_file"; then
    rm -f -- "$tmp_file"
    warn "Skipping ${rc_file}: unclosed managed PATH block (missing '${PATH_BLOCK_END}'); left untouched."
    return 0
  fi

  if [[ -n "$mode" ]]; then
    chmod "$mode" "$tmp_file" 2>/dev/null || true
  fi
  if ! mv -f -- "$tmp_file" "$rc_file"; then
    rm -f -- "$tmp_file"
    die "Failed to update ${rc_file}"
  fi
  ok "Removed managed PATH block from ${rc_file}"
}

remove_shell_rc_path_blocks() {
  local rc_file
  for rc_file in "${HOME}/.bashrc" "${HOME}/.bash_profile" "${HOME}/.zshrc" "${HOME}/.profile"; do
    strip_managed_path_block_from_file "$rc_file"
  done
}

remove_postgres_containers() {
  if [[ "$KEEP_POSTGRES" -eq 1 ]]; then
    info "Keeping PostgreSQL containers (--keep-postgres)"
    return 0
  fi

  if podman_ready; then
    if podman container exists "$PG_CONTAINER_NAME" >/dev/null 2>&1; then
      if [[ "$DRY_RUN" -eq 1 ]]; then
        info "[dry-run] Would stop and remove Podman container '${PG_CONTAINER_NAME}'"
      else
        podman rm -f "$PG_CONTAINER_NAME" >/dev/null
        ok "Removed Podman container '${PG_CONTAINER_NAME}'"
      fi
    fi

    if [[ "$PURGE_DATA" -eq 1 ]]; then
      if podman volume exists "$PG_VOLUME_NAME" >/dev/null 2>&1; then
        if [[ "$DRY_RUN" -eq 1 ]]; then
          info "[dry-run] Would remove Podman volume '${PG_VOLUME_NAME}'"
        else
          podman volume rm "$PG_VOLUME_NAME" >/dev/null
          ok "Removed Podman volume '${PG_VOLUME_NAME}'"
        fi
      fi
    elif podman volume exists "$PG_VOLUME_NAME" >/dev/null 2>&1; then
      info "Preserved Podman volume '${PG_VOLUME_NAME}' (re-run with --purge-data to delete)"
    fi
  fi

  if [[ -f "${REPO_ROOT}/docker-compose.yml" ]] && docker_ready; then
    local compose_str running_ids=""
    compose_str="$(docker_compose_cmd)"
    local -a compose_arr=()
    if [[ "$compose_str" == "docker compose" ]]; then
      compose_arr=(docker compose)
    else
      compose_arr=(docker-compose)
    fi

    running_ids="$(cd "$REPO_ROOT" && "${compose_arr[@]}" ps -a -q 2>/dev/null || true)"
    if [[ "$PURGE_DATA" -eq 1 ]]; then
      if [[ "$DRY_RUN" -eq 1 ]]; then
        info "[dry-run] Would run '${compose_str} down -v' in ${REPO_ROOT}"
      else
        (cd "$REPO_ROOT" && "${compose_arr[@]}" down -v >/dev/null)
        ok "Stopped and removed Docker Compose stack and volumes"
      fi
    elif [[ -n "$running_ids" ]]; then
      if [[ "$DRY_RUN" -eq 1 ]]; then
        info "[dry-run] Would run '${compose_str} down' in ${REPO_ROOT} (preserving volumes)"
      else
        (cd "$REPO_ROOT" && "${compose_arr[@]}" down >/dev/null)
        ok "Stopped and removed Docker Compose containers (volumes preserved)"
      fi
    fi
  fi
}

remove_distrobox_container() {
  if [[ "$KEEP_DISTROBOX" -eq 1 ]]; then
    info "Keeping Distrobox container (--keep-distrobox)"
    return 0
  fi

  if in_container; then
    warn "Running inside a container; skipping host Distrobox removal (run from host to remove '${DISTROBOX_NAME}')."
    return 0
  fi

  if have distrobox && distrobox_container_exists "$DISTROBOX_NAME"; then
    if [[ "$DRY_RUN" -eq 1 ]]; then
      info "[dry-run] Would remove Distrobox container '${DISTROBOX_NAME}'"
    else
      distrobox rm --force "$DISTROBOX_NAME"
      ok "Removed Distrobox container '${DISTROBOX_NAME}'"
    fi
  fi
}

remove_build_and_data_artifacts() {
  if [[ "$KEEP_BUILDS" -eq 0 ]]; then
    if [[ -z "$REPO_ROOT" || "$REPO_ROOT" == "/" || ! -f "${REPO_ROOT}/Cargo.toml" ]]; then
      warn "Skipping local build cleanup: ${REPO_ROOT} does not look like a messenger repository (missing Cargo.toml)."
    else
      local artifact
      for artifact in "${REPO_ROOT}/target" "${REPO_ROOT}/web/dist" "${REPO_ROOT}/web/node_modules"; do
        if [[ -e "$artifact" ]]; then
          if [[ "$DRY_RUN" -eq 1 ]]; then
            info "[dry-run] Would remove ${artifact}"
          else
            rm -rf -- "$artifact"
            ok "Removed ${artifact}"
          fi
        fi
      done
    fi
  else
    info "Keeping local build artifacts (--keep-builds)"
  fi

  if [[ -e "$CUSTOM_DB_PATH" || -L "$CUSTOM_DB_PATH" ]]; then
    if [[ -z "$CUSTOM_DB_PATH" || "$CUSTOM_DB_PATH" == "/" || "$CUSTOM_DB_PATH" == "." || "$CUSTOM_DB_PATH" == ".." || ! -f "$CUSTOM_DB_PATH" || -L "$CUSTOM_DB_PATH" ]]; then
      warn "Skipping CUSTOM_DB_PATH '${CUSTOM_DB_PATH}': not a regular non-symlink file."
    elif [[ "$PURGE_DATA" -eq 1 ]]; then
      if [[ "$DRY_RUN" -eq 1 ]]; then
        info "[dry-run] Would remove custom database file: ${CUSTOM_DB_PATH}"
      else
        rm -f -- "$CUSTOM_DB_PATH"
        ok "Removed custom database file: ${CUSTOM_DB_PATH}"
      fi
    else
      info "Preserved custom database file: ${CUSTOM_DB_PATH} (pass --purge-data to delete)"
    fi
  fi
}

main() {
  parse_args "$@"
  prepend_local_bin

  validate_cli_install_dir "$CLI_INSTALL_DIR"
  validate_container_name "PG_CONTAINER_NAME" "$PG_CONTAINER_NAME"
  validate_container_name "PG_VOLUME_NAME" "$PG_VOLUME_NAME"
  validate_container_name "DISTROBOX_NAME" "$DISTROBOX_NAME"

  confirm_uninstall

  remove_cli_wrapper
  remove_shell_rc_path_blocks
  remove_postgres_containers
  remove_distrobox_container
  remove_build_and_data_artifacts

  if [[ "$DRY_RUN" -eq 1 ]]; then
    ok "Dry run complete (no files or containers were modified)."
  else
    ok "Uninstall complete. Open a new shell to refresh PATH if needed."
  fi
}

if [[ "${UNINSTALL_SOURCE_ONLY:-0}" != "1" ]]; then
  main "$@"
fi

#!/usr/bin/env bash
# Automated shell test suite for scripts/bootstrap.sh and scripts/uninstall.sh.
#
# Verifies:
# - Machine/target auto-detection (linux, pi, steamos via os-release & ro /, container escape, macos)
# - CLI flag validation (--target, --pg) and profile defaults without clobbering explicit overrides
# - Interactive TTY machine picker vs. non-interactive skipping (-y, --check, --target, piped stdin, Distrobox)
# - Rootless Podman PostgreSQL lifecycle (create, restart, reuse, loopback bind, no secret in argv, auth fail, auto fallback)
# - SteamOS / immutable Linux Distrobox workflow (zero pacman/sudo/steamos-readonly calls, ~/.local/bin discovery,
#   exact container matching, secret env inheritance without argv leakage, recursion guard, wrapped summary)
# - start_server() http:// vs https:// TLS log output and backwards compatibility

set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
BOOTSTRAP="${SCRIPT_DIR}/bootstrap.sh"

TESTS_PASSED=0
TESTS_FAILED=0

TMP_ROOT="$(mktemp -d)"
cleanup() {
  rm -rf "$TMP_ROOT"
}
trap cleanup EXIT

pass() {
  TESTS_PASSED=$((TESTS_PASSED + 1))
  printf '[PASS] %s\n' "$1"
}

fail() {
  TESTS_FAILED=$((TESTS_FAILED + 1))
  printf '[FAIL] %s\n' "$1" >&2
}

assert_eq() {
  local expected="$1" actual="$2" msg="$3"
  if [[ "$expected" != "$actual" ]]; then
    fail "${msg} (expected '${expected}', got '${actual}')"
    return 1
  fi
}

assert_contains() {
  local haystack="$1" needle="$2" msg="$3"
  if [[ "$haystack" != *"$needle"* ]]; then
    fail "${msg} (expected output to contain '${needle}')"
    return 1
  fi
}

assert_not_contains() {
  local haystack="$1" needle="$2" msg="$3"
  if [[ "$haystack" == *"$needle"* ]]; then
    fail "${msg} (expected output NOT to contain '${needle}')"
    return 1
  fi
}

make_case_dir() {
  local name="$1"
  local dir="${TMP_ROOT}/${name}"
  mkdir -p "${dir}/bin" "${dir}/home/.local/bin" "${dir}/state" "${dir}/fs"
  printf '%s' "$dir"
}

write_stub() {
  local path="$1"
  cat > "$path"
  chmod +x "$path"
}

# Create trap stubs that immediately fail if an immutable host ever tries to invoke them.
install_host_mutation_traps() {
  local bin_dir="$1"
  local log_file="$2"
  local cmd
  for cmd in pacman apt-get dnf sudo steamos-readonly; do
    write_stub "${bin_dir}/${cmd}" <<EOF
#!/usr/bin/env bash
printf 'FORBIDDEN_HOST_CMD:%s %s\n' "${cmd}" "\$*" >> "${log_file}"
exit 99
EOF
  done
}

# Install a stateful podman stub recording argv and env cleanly.
install_podman_stub() {
  local bin_dir="$1"
  local state_dir="$2"
  write_stub "${bin_dir}/podman" <<EOF
#!/usr/bin/env bash
set -euo pipefail
STATE="${state_dir}"
printf '%s\n' "\$*" >> "\${STATE}/podman_argv.log"
sub="\${1:-}"
shift || true
case "\$sub" in
  --version)
    echo "podman version 5.2.0"
    ;;
  info)
    [[ ! -f "\${STATE}/podman_fail_info" ]]
    ;;
  container)
    action="\${1:-}"
    name="\${2:-}"
    if [[ "\$action" == "exists" ]]; then
      [[ -f "\${STATE}/container_\${name}_exists" ]]
    else
      exit 1
    fi
    ;;
  inspect)
    name="\${!#}"
    if [[ -f "\${STATE}/container_\${name}_running" ]]; then
      echo "true"
    else
      echo "false"
    fi
    ;;
  port)
    name="\${1:-}"
    if [[ -f "\${STATE}/container_\${name}_port" ]]; then
      cat "\${STATE}/container_\${name}_port"
    fi
    ;;
  start)
    name="\${1:-}"
    touch "\${STATE}/container_\${name}_exists" "\${STATE}/container_\${name}_running"
    echo "\$name"
    ;;
  run)
    # Record received secret env vars separately from argv so tests verify env-only passing.
    printf 'POSTGRES_USER=%s\nPOSTGRES_PASSWORD=%s\nPOSTGRES_DB=%s\n' \
      "\${POSTGRES_USER:-}" "\${POSTGRES_PASSWORD:-}" "\${POSTGRES_DB:-}" > "\${STATE}/podman_run_env.log"
    cname=""
    pmap=""
    vmap=""
    while [[ \$# -gt 0 ]]; do
      if [[ "\$1" == "--name" ]]; then
        cname="\${2:-}"
        shift 2
      elif [[ "\$1" == "-p" ]]; then
        pmap="\${2:-}"
        shift 2
      elif [[ "\$1" == "-v" ]]; then
        vmap="\${2:-}"
        shift 2
      else
        shift
      fi
    done
    touch "\${STATE}/container_\${cname}_exists" "\${STATE}/container_\${cname}_running"
    if [[ -n "\$pmap" ]]; then
      printf '%s\n' "\${pmap%:*}" > "\${STATE}/container_\${cname}_port"
    fi
    if [[ -n "\$vmap" ]]; then
      touch "\${STATE}/volume_\${vmap%%:*}_exists"
    fi
    echo "cid-123456"
    ;;
  rm)
    cname="\${!#}"
    rm -f "\${STATE}/container_\${cname}_exists" "\${STATE}/container_\${cname}_running" "\${STATE}/container_\${cname}_port"
    ;;
  volume)
    action="\${1:-}"
    vname="\${2:-}"
    if [[ "\$action" == "exists" ]]; then
      [[ -f "\${STATE}/volume_\${vname}_exists" ]]
    elif [[ "\$action" == "rm" ]]; then
      rm -f "\${STATE}/volume_\${vname}_exists"
    else
      exit 1
    fi
    ;;
  exec)
    if [[ "\${1:-}" == "-e" ]]; then
      shift 2
    fi
    cname="\${1:-}"
    shift || true
    cmd="\${1:-}"
    if [[ "\$cmd" == "pg_isready" ]]; then
      [[ -f "\${STATE}/container_\${cname}_running" ]]
    elif [[ "\$cmd" == "psql" ]]; then
      printf 'PGPASSWORD=%s\n' "\${PGPASSWORD:-}" > "\${STATE}/podman_exec_env.log"
      if [[ -f "\${STATE}/podman_transient_fail_once" ]]; then
        rm -f "\${STATE}/podman_transient_fail_once"
        echo "psql: error: connection to server at \"127.0.0.1\", port 5432 failed: Connection refused" >&2
        exit 2
      fi
      if [[ -f "\${STATE}/podman_fail_auth" ]]; then
        echo "psql: error: connection to server at \"127.0.0.1\", port 5432 failed: FATAL:  password authentication failed for user \"messenger\"" >&2
        exit 2
      fi
      exit 0
    else
      exit 1
    fi
    ;;
  *)
    exit 1
    ;;
esac
EOF
}

# Install a stateful distrobox stub recording argv and selected env vars.
install_distrobox_stub() {
  local bin_dir="$1"
  local state_dir="$2"
  write_stub "${bin_dir}/distrobox" <<EOF
#!/usr/bin/env bash
set -euo pipefail
STATE="${state_dir}"
printf '%s\n' "\$*" >> "\${STATE}/distrobox_argv.log"
sub="\${1:-}"
shift || true
case "\$sub" in
  version)
    echo "distrobox: 1.8.0"
    ;;
  list)
    if [[ -f "\${STATE}/distrobox_list.txt" ]]; then
      cat "\${STATE}/distrobox_list.txt"
    else
      printf 'ID           | NAME                 | STATUS             | IMAGE\n'
    fi
    ;;
  create)
    cname=""
    while [[ \$# -gt 0 ]]; do
      if [[ "\$1" == "--name" ]]; then
        cname="\${2:-}"
        shift 2
      else
        shift
      fi
    done
    printf 'abc123456789 | %s | Created | docker.io/library/debian:13\n' "\$cname" >> "\${STATE}/distrobox_list.txt"
    ;;
  rm)
    cname="\${!#}"
    if [[ -f "\${STATE}/distrobox_list.txt" ]]; then
      awk -F'|' -v target="\$cname" '
        NR == 1 { print; next }
        {
          n = \$2; gsub(/^[[:space:]]+|[[:space:]]+\$/, "", n)
          if (n != target) print
        }
      ' "\${STATE}/distrobox_list.txt" > "\${STATE}/distrobox_list.tmp"
      mv "\${STATE}/distrobox_list.tmp" "\${STATE}/distrobox_list.txt"
    fi
    ;;
  enter)
    printf 'BOOTSTRAP_IN_DISTROBOX=%s\nPG_PASSWORD=%s\nDATA_ENCRYPTION_KEYS=%s\nDATA_ENCRYPTION_KEY=%s\nADMIN_TOKEN=%s\nREGISTRATION_INVITE_CODE=%s\nDATABASE_URL=%s\n' \
      "\${BOOTSTRAP_IN_DISTROBOX:-}" "\${PG_PASSWORD:-}" "\${DATA_ENCRYPTION_KEYS:-}" "\${DATA_ENCRYPTION_KEY:-}" \
      "\${ADMIN_TOKEN:-}" "\${REGISTRATION_INVITE_CODE:-}" "\${DATABASE_URL:-}" \
      > "\${STATE}/distrobox_enter_env.log"
    ;;
  *)
    exit 1
    ;;
esac
EOF
}

# ---------- 1. Target Auto-Detection Tests ----------
test_target_autodetection() {
  local dir
  dir="$(make_case_dir detect)"

  local os_rel="${dir}/fs/os-release"
  local mounts="${dir}/fs/mounts"
  local dt_model="${dir}/fs/dt-model"
  local sys_dt_model="${dir}/fs/sys-dt-model"
  local dockerenv="${dir}/fs/dockerenv"
  local containerenv="${dir}/fs/containerenv"

  run_detect() {
    local sim_os="$1" in_box="${2:-0}" cid="${3:-}"
    (
      export BOOTSTRAP_SOURCE_ONLY=1
      export BOOTSTRAP_OS_RELEASE_FILE="$os_rel"
      export BOOTSTRAP_PROC_MOUNTS_FILE="$mounts"
      export BOOTSTRAP_DT_MODEL_FILE="$dt_model"
      export BOOTSTRAP_SYS_DT_MODEL_FILE="$sys_dt_model"
      export BOOTSTRAP_DOCKERENV_FILE="$dockerenv"
      export BOOTSTRAP_CONTAINERENV_FILE="$containerenv"
      export BOOTSTRAP_IN_DISTROBOX="$in_box"
      export CONTAINER_ID="$cid"
      # shellcheck source=/dev/null
      source "$BOOTSTRAP"
      # shellcheck disable=SC2034
      OS="$sim_os"
      detect_target
      printf '%s' "$DETECTED_TARGET"
    )
  }

  # 1a. Standard writable Ubuntu Linux (with errors=remount-ro to verify no false positive)
  printf 'ID=ubuntu\nVERSION_ID="24.04"\n' > "$os_rel"
  printf 'rootfs / rootfs ro 0 0\n/dev/sda1 / ext4 rw,relatime,errors=remount-ro 0 0\n' > "$mounts"
  rm -f "$dt_model" "$sys_dt_model" "$dockerenv" "$containerenv"
  assert_eq "linux" "$(run_detect Linux)" "standard writable Ubuntu with errors=remount-ro -> linux"

  # 1b. Raspberry Pi via /proc/device-tree/model (including trailing NUL byte)
  printf 'ID=debian\n' > "$os_rel"
  printf 'Raspberry Pi 5 Model B Rev 1.0\0' > "$dt_model"
  assert_eq "pi" "$(run_detect Linux)" "Raspberry Pi via /proc/device-tree/model -> pi"

  # 1c. Raspberry Pi via fallback /sys/firmware/devicetree/base/model
  rm -f "$dt_model"
  printf 'Raspberry Pi 4 Model B\0' > "$sys_dt_model"
  assert_eq "pi" "$(run_detect Linux)" "Raspberry Pi via /sys/firmware/devicetree/base/model -> pi"
  rm -f "$sys_dt_model"

  # 1d. SteamOS via /etc/os-release ID (unquoted and single-quoted)
  printf 'NAME="SteamOS"\nID=steamos\n' > "$os_rel"
  assert_eq "steamos" "$(run_detect Linux)" "SteamOS ID=steamos -> steamos"
  printf "ID='steamos'\n" > "$os_rel"
  assert_eq "steamos" "$(run_detect Linux)" "SteamOS single-quoted ID='steamos' -> steamos"

  # 1e. Bazzite via /etc/os-release ID
  printf 'ID="bazzite"\n' > "$os_rel"
  assert_eq "steamos" "$(run_detect Linux)" "Bazzite ID=bazzite -> steamos"

  # 1f. Fedora Silverblue & Kinoite via VARIANT_ID
  printf 'ID=fedora\nVARIANT_ID=silverblue\n' > "$os_rel"
  assert_eq "steamos" "$(run_detect Linux)" "Fedora Silverblue VARIANT_ID=silverblue -> steamos"
  printf 'ID=fedora\nVARIANT_ID=kinoite\n' > "$os_rel"
  assert_eq "steamos" "$(run_detect Linux)" "Fedora Kinoite VARIANT_ID=kinoite -> steamos"

  # 1g. Generic Linux with read-only / mount
  printf 'ID=arch\n' > "$os_rel"
  printf '/dev/nvme0n1p4 / btrfs ro,relatime,ssd 0 0\n' > "$mounts"
  assert_eq "steamos" "$(run_detect Linux)" "generic Linux with ro / mount -> steamos"

  # 1h. Immutable host markers ignored when already inside container (dockerenv, containerenv, CONTAINER_ID, BOOTSTRAP_IN_DISTROBOX)
  touch "$dockerenv"
  assert_eq "linux" "$(run_detect Linux)" "ro / inside /.dockerenv -> linux"
  rm -f "$dockerenv"
  touch "$containerenv"
  assert_eq "linux" "$(run_detect Linux)" "ro / inside /run/.containerenv -> linux"
  rm -f "$containerenv"
  assert_eq "linux" "$(run_detect Linux 0 messenger)" "ro / with CONTAINER_ID set -> linux"
  assert_eq "linux" "$(run_detect Linux 1 '')" "ro / with BOOTSTRAP_IN_DISTROBOX=1 -> linux"

  # 1i. macOS (Darwin)
  assert_eq "macos" "$(run_detect Darwin)" "Darwin -> macos"

  pass "Target auto-detection (linux, pi, steamos/immutable, ro /, container guard, macos)"
}

# ---------- 2. Flag Validation & Profile Defaults ----------
test_flags_and_profile_defaults() {
  local out rc

  # Invalid --target and --pg rejected
  rc=0; out="$(bash "$BOOTSTRAP" --target=windows 2>&1)" || rc=$?
  assert_eq "1" "$rc" "invalid --target=windows exits 1"
  assert_contains "$out" "Invalid --target mode" "invalid --target error text"

  rc=0; out="$(bash "$BOOTSTRAP" --target 2>&1)" || rc=$?
  assert_eq "1" "$rc" "missing --target value exits 1"

  rc=0; out="$(bash "$BOOTSTRAP" --pg=sqlite 2>&1)" || rc=$?
  assert_eq "1" "$rc" "invalid --pg=sqlite exits 1"
  assert_contains "$out" "Invalid --pg mode" "invalid --pg error text"

  rc=0; out="$(bash "$BOOTSTRAP" --pg 2>&1)" || rc=$?
  assert_eq "1" "$rc" "missing --pg value exits 1"

  # Help text lists --target and --pg=podman
  out="$(bash "$BOOTSTRAP" --help)"
  assert_contains "$out" "--target=<mode>" "--help documents --target"
  assert_contains "$out" "podman" "--help documents podman"

  # Profile defaults + explicit override preservation
  local state
  state="$(
    export BOOTSTRAP_SOURCE_ONLY=1
    # shellcheck source=/dev/null
    source "$BOOTSTRAP"
    parse_args --target=pi
    DETECTED_TARGET="linux"
    select_target
    apply_target_defaults
    printf '%s|%s|%s' "$TARGET" "$PG_MODE" "$RELEASE_MODE"
  )"
  assert_eq "pi|native|1" "$state" "--target=pi defaults to pg=native and release=1"

  state="$(
    export BOOTSTRAP_SOURCE_ONLY=1
    # shellcheck source=/dev/null
    source "$BOOTSTRAP"
    parse_args --target=pi --pg=docker
    DETECTED_TARGET="linux"
    select_target
    apply_target_defaults
    printf '%s|%s|%s' "$TARGET" "$PG_MODE" "$RELEASE_MODE"
  )"
  assert_eq "pi|docker|1" "$state" "--target=pi --pg=docker preserves explicit pg=docker"

  state="$(
    export BOOTSTRAP_SOURCE_ONLY=1
    # shellcheck source=/dev/null
    source "$BOOTSTRAP"
    parse_args --target=steamos
    DETECTED_TARGET="linux"
    select_target
    apply_target_defaults
    printf '%s|%s|%s' "$TARGET" "$PG_MODE" "$RELEASE_MODE"
  )"
  assert_eq "steamos|podman|0" "$state" "--target=steamos defaults to pg=podman and debug build"

  state="$(
    export BOOTSTRAP_SOURCE_ONLY=1
    # shellcheck source=/dev/null
    source "$BOOTSTRAP"
    parse_args --target=steamos --pg=skip --release
    DETECTED_TARGET="linux"
    select_target
    apply_target_defaults
    printf '%s|%s|%s' "$TARGET" "$PG_MODE" "$RELEASE_MODE"
  )"
  assert_eq "steamos|skip|1" "$state" "--target=steamos --pg=skip --release preserves explicit overrides"

  pass "Flag validation, --help output, and target profile defaults"
}

# ---------- 3. Interactive TTY Prompt vs. Non-Interactive Skipping ----------
test_interactive_and_noninteractive_prompts() {
  local dir
  dir="$(make_case_dir prompt)"

  # 3a. Piped stdin never blocks or prints prompt
  local out
  out="$(
    export BOOTSTRAP_SOURCE_ONLY=1
    # shellcheck source=/dev/null
    source "$BOOTSTRAP"
    DETECTED_TARGET="steamos"
    select_target </dev/null
    printf 'TARGET=%s' "$TARGET"
  )"
  assert_not_contains "$out" "Select your target machine" "piped stdin skips interactive prompt"
  assert_contains "$out" "TARGET=steamos" "piped stdin uses detected target"

  # 3b. Real PTY tests via python3 pty module
  if command -v python3 >/dev/null 2>&1; then
    python3 - "$BOOTSTRAP" <<'PY'
import os, pty, select, subprocess, sys, time

bootstrap = sys.argv[1]

def run_pty_snippet(snippet, inputs=(), send_eof=False):
    master, slave = pty.openpty()
    env = os.environ.copy()
    env["BOOTSTRAP_SOURCE_ONLY"] = "1"
    proc = subprocess.Popen(
        ["bash", "-c", snippet, "test", bootstrap],
        stdin=slave, stdout=slave, stderr=slave, env=env, close_fds=True
    )
    os.close(slave)
    out = bytearray()
    for delay, data in inputs:
        time.sleep(delay)
        os.write(master, data)
    if send_eof:
        time.sleep(0.15)
        os.write(master, b"\x04")
    deadline = time.time() + 5.0
    while time.time() < deadline:
        r, _, _ = select.select([master], [], [], 0.1)
        if r:
            try:
                chunk = os.read(master, 4096)
                if not chunk:
                    break
                out.extend(chunk)
            except OSError:
                break
        if proc.poll() is not None:
            # Drain any remaining bytes
            while True:
                r, _, _ = select.select([master], [], [], 0.05)
                if not r:
                    break
                try:
                    chunk = os.read(master, 4096)
                    if not chunk:
                        break
                    out.extend(chunk)
                except OSError:
                    break
            break
    os.close(master)
    rc = proc.wait(timeout=2)
    assert rc == 0, f"PTY snippet failed (rc={rc}): {out.decode(errors='replace')}"
    return out.decode(errors="replace")

# Interactive default Enter accepts SteamOS (option 3)
txt = run_pty_snippet(
    'source "$1"; DETECTED_TARGET="steamos"; select_target; printf "RES=%s\\n" "$TARGET"',
    inputs=[(0.15, b"\n")]
)
assert "Select your target machine [detected: Steam Deck / Immutable Linux]:" in txt, txt
assert "Choice [3]:" in txt, txt
assert "RES=steamos" in txt, txt

# Interactive invalid input re-prompts, then valid input '2' selects pi
txt = run_pty_snippet(
    'source "$1"; DETECTED_TARGET="linux"; select_target; printf "RES=%s\\n" "$TARGET"',
    inputs=[(0.15, b"9\n"), (0.15, b"2\n")]
)
assert "Invalid choice '9'" in txt, txt
assert "RES=pi" in txt, txt

# Interactive EOF does not hang and falls back to detected target
txt = run_pty_snippet(
    'source "$1"; DETECTED_TARGET="pi"; select_target; printf "RES=%s\\n" "$TARGET"',
    send_eof=True
)
assert "Choice [2]:" in txt, txt
assert "RES=pi" in txt, txt

# Non-interactive flags on a real TTY skip prompt completely: -y, --check, --target=auto, BOOTSTRAP_IN_DISTROBOX=1
for extra in [
    'parse_args -y',
    'parse_args --check',
    'parse_args --target=auto',
    'parse_args --target=linux',
    'BOOTSTRAP_IN_DISTROBOX=1',
]:
    txt = run_pty_snippet(
        f'source "$1"; {extra}; DETECTED_TARGET="steamos"; select_target; printf "RES=%s\\n" "$TARGET"'
    )
    assert "Select your target machine" not in txt, f"Prompt unexpectedly shown for {extra}: {txt}"
PY
    pass "Interactive TTY picker (default Enter, invalid re-prompt, EOF) & non-interactive skipping"
  else
    pass "Non-interactive prompt skipping (python3 unavailable for PTY sub-check)"
  fi
}

# ---------- 4. Rootless Podman PostgreSQL Tests ----------
test_podman_postgres_lifecycle() {
  local dir
  dir="$(make_case_dir podman)"
  install_podman_stub "${dir}/bin" "${dir}/state"
  install_host_mutation_traps "${dir}/bin" "${dir}/state/traps.log"

  local secret_pw="Sup3r!Secret#PodmanPass\$99"

  # 4a. Fresh container creation + transient initdb startup failure retry (loopback bind, named volume, no secret in argv)
  touch "${dir}/state/podman_transient_fail_once"
  (
    export PATH="${dir}/bin:/usr/bin:/bin"
    export HOME="${dir}/home"
    export PG_PASSWORD="$secret_pw"
    export PG_PORT="5439"
    export BOOTSTRAP_SOURCE_ONLY=1
    # shellcheck source=/dev/null
    source "$BOOTSTRAP"
    provision_postgres_podman
  ) >/dev/null

  local argv_log run_env exec_env
  argv_log="$(cat "${dir}/state/podman_argv.log")"
  run_env="$(cat "${dir}/state/podman_run_env.log")"
  exec_env="$(cat "${dir}/state/podman_exec_env.log")"

  assert_contains "$argv_log" "run -d --name messenger-postgres --security-opt=no-new-privileges -p 127.0.0.1:5439:5432 -v messenger-pgdata:/var/lib/postgresql/data -e POSTGRES_USER -e POSTGRES_PASSWORD -e POSTGRES_DB" \
    "podman run uses loopback bind, named volume, no-new-privileges, and env-var-name-only credentials"
  assert_not_contains "$argv_log" "$secret_pw" "PG_PASSWORD must NEVER appear in podman argv"
  assert_contains "$run_env" "POSTGRES_PASSWORD=${secret_pw}" "POSTGRES_PASSWORD passed via environment to podman run"
  assert_contains "$exec_env" "PGPASSWORD=${secret_pw}" "PGPASSWORD passed via environment to podman exec psql"
  assert_contains "$argv_log" "exec messenger-postgres pg_isready -h 127.0.0.1 -U messenger -d messenger" "podman exec pg_isready probes TCP (-h 127.0.0.1)"
  assert_contains "$argv_log" "exec -e PGPASSWORD messenger-postgres psql -h 127.0.0.1 -U messenger -d messenger -c SELECT 1;" "podman exec psql auth verification runs"
  [[ ! -f "${dir}/state/podman_transient_fail_once" ]] || fail "transient startup error was not retried"
  [[ ! -f "${dir}/state/traps.log" ]] || fail "host mutation trap triggered during podman run"

  # 4b. Running container reuse on matching PG_PORT (idempotent: no podman run, no podman start)
  : > "${dir}/state/podman_argv.log"
  (
    export PATH="${dir}/bin:/usr/bin:/bin"
    export HOME="${dir}/home"
    export PG_PASSWORD="$secret_pw"
    export PG_PORT="5439"
    export BOOTSTRAP_SOURCE_ONLY=1
    # shellcheck source=/dev/null
    source "$BOOTSTRAP"
    provision_postgres_podman
  ) >/dev/null
  argv_log="$(cat "${dir}/state/podman_argv.log")"
  assert_not_contains "$argv_log" "run -d" "running container reused without podman run"
  assert_not_contains "$argv_log" "start messenger-postgres" "running container reused without podman start"

  # 4b2. Running container reuse with mismatched PG_PORT fails cleanly with diagnostic
  local port_err="" rc=0
  port_err="$(
    export PATH="${dir}/bin:/usr/bin:/bin"
    export HOME="${dir}/home"
    export PG_PASSWORD="$secret_pw"
    export PG_PORT="5432"
    export BOOTSTRAP_SOURCE_ONLY=1
    # shellcheck source=/dev/null
    source "$BOOTSTRAP"
    provision_postgres_podman 2>&1
  )" || rc=$?
  assert_eq "1" "$rc" "reused Podman container with mismatched PG_PORT exits 1"
  assert_contains "$port_err" "127.0.0.1:5439" "port mismatch diagnostic reports existing published port"

  # 4c. Stopped container restart (calls podman start, no podman run)
  rm -f "${dir}/state/container_messenger-postgres_running"
  : > "${dir}/state/podman_argv.log"
  (
    export PATH="${dir}/bin:/usr/bin:/bin"
    export HOME="${dir}/home"
    export PG_PASSWORD="$secret_pw"
    export PG_PORT="5439"
    export BOOTSTRAP_SOURCE_ONLY=1
    # shellcheck source=/dev/null
    source "$BOOTSTRAP"
    provision_postgres_podman
  ) >/dev/null
  argv_log="$(cat "${dir}/state/podman_argv.log")"
  assert_contains "$argv_log" "start messenger-postgres" "stopped container restarted via podman start"
  assert_not_contains "$argv_log" "run -d" "stopped container does not recreate via podman run"

  # 4d. Auth failure against existing volume fails fast with clear diagnostic
  touch "${dir}/state/podman_fail_auth"
  local err_out=""
  rc=0
  err_out="$(
    export PATH="${dir}/bin:/usr/bin:/bin"
    export HOME="${dir}/home"
    export PG_PASSWORD="wrong_password"
    export PG_PORT="5439"
    export BOOTSTRAP_SOURCE_ONLY=1
    # shellcheck source=/dev/null
    source "$BOOTSTRAP"
    provision_postgres_podman 2>&1
  )" || rc=$?
  rm -f "${dir}/state/podman_fail_auth"
  assert_eq "1" "$rc" "podman auth mismatch exits non-zero"
  assert_contains "$err_out" "authentication failed" "podman auth mismatch prints diagnostic"

  # 4e. Unsafe names / octal & overflow ports / image metacharacters rejected before invoking podman
  local bad_port
  for bad_port in "70000" "0" "08" "05432" "18446744073709551617"; do
    rc=0
    (
      export PATH="${dir}/bin:/usr/bin:/bin"
      export PG_PORT="$bad_port"
      export BOOTSTRAP_SOURCE_ONLY=1
      # shellcheck source=/dev/null
      source "$BOOTSTRAP"
      provision_postgres_podman 2>/dev/null
    ) || rc=$?
    assert_eq "1" "$rc" "invalid PG_PORT '${bad_port}' rejected"
  done

  rc=0
  (
    export PATH="${dir}/bin:/usr/bin:/bin"
    export PG_CONTAINER_NAME="-evil"
    export BOOTSTRAP_SOURCE_ONLY=1
    # shellcheck source=/dev/null
    source "$BOOTSTRAP"
    provision_postgres_podman 2>/dev/null
  ) || rc=$?
  assert_eq "1" "$rc" "unsafe PG_CONTAINER_NAME rejected"

  rc=0
  (
    export PATH="${dir}/bin:/usr/bin:/bin"
    export PG_IMAGE="postgres:16-alpine;id"
    export BOOTSTRAP_SOURCE_ONLY=1
    # shellcheck source=/dev/null
    source "$BOOTSTRAP"
    provision_postgres_podman 2>/dev/null
  ) || rc=$?
  assert_eq "1" "$rc" "shell metacharacters in PG_IMAGE rejected"

  # 4f. --pg=auto falls back to Podman when Docker is unavailable
  : > "${dir}/state/podman_argv.log"
  (
    # Put stubbed podman first and shadow docker/psql with failing stubs
    write_stub "${dir}/bin/docker" <<'EOF'
#!/usr/bin/env bash
exit 1
EOF
    write_stub "${dir}/bin/psql" <<'EOF'
#!/usr/bin/env bash
exit 1
EOF
    export PATH="${dir}/bin:/usr/bin:/bin"
    export HOME="${dir}/home"
    export PG_PASSWORD="$secret_pw"
    export PG_PORT="5439"
    export BOOTSTRAP_SOURCE_ONLY=1
    # shellcheck source=/dev/null
    source "$BOOTSTRAP"
    PG_MODE="auto"
    ensure_postgres
  ) >/dev/null
  argv_log="$(cat "${dir}/state/podman_argv.log")"
  assert_contains "$argv_log" "exec messenger-postgres pg_isready -h 127.0.0.1" "--pg=auto falls back to podman when docker is unavailable"

  # 4g. --check mode enforces explicit --pg=podman (does not pass when only docker is ready)
  rc=0
  (
    write_stub "${dir}/bin/docker" <<'EOF'
#!/usr/bin/env bash
exit 0
EOF
    write_stub "${dir}/bin/pg_isready" <<'EOF'
#!/usr/bin/env bash
exit 1
EOF
    touch "${dir}/state/podman_fail_info"
    export PATH="${dir}/bin:/usr/bin:/bin"
    export HOME="${dir}/home"
    export BOOTSTRAP_SOURCE_ONLY=1
    # shellcheck source=/dev/null
    source "$BOOTSTRAP"
    # shellcheck disable=SC2034
    CHECK_ONLY=1
    PG_MODE="podman"
    ensure_postgres >/dev/null 2>&1
  ) || rc=$?
  rm -f "${dir}/state/podman_fail_info"
  assert_eq "1" "$rc" "--pg=podman --check fails when podman is unavailable even if docker is ready"

  pass "Rootless Podman PostgreSQL lifecycle, secret hygiene, validation, and --pg=auto fallback"
}

# ---------- 5. SteamOS / Immutable Linux Distrobox Flow & Guards ----------
test_steamos_distrobox_flow() {
  local dir
  dir="$(make_case_dir steamos)"
  # Stub uname so SteamOS host-flow tests remain portable on macOS hosts.
  write_stub "${dir}/bin/uname" <<'EOF'
#!/usr/bin/env bash
echo "Linux"
EOF
  install_host_mutation_traps "${dir}/bin" "${dir}/state/traps.log"
  install_podman_stub "${dir}/bin" "${dir}/state"
  # Place distrobox ONLY in ~/.local/bin to verify ~/.local/bin discovery!
  install_distrobox_stub "${dir}/home/.local/bin" "${dir}/state"

  local os_rel="${dir}/fs/os-release"
  local mounts="${dir}/fs/mounts"
  printf 'ID=steamos\n' > "$os_rel"
  printf '/dev/nvme0n1p4 / btrfs ro,relatime 0 0\n' > "$mounts"

  # Seed distrobox list with a similarly-named container to verify exact name matching!
  cat > "${dir}/state/distrobox_list.txt" <<'EOF'
ID           | NAME                 | STATUS             | IMAGE
111111111111 | messenger-old        | Exited             | docker.io/library/debian:12
222222222222 | my-messenger         | Up 2 hours         | docker.io/library/debian:13
EOF

  local secret_pw="DeckPgPass!77"
  local secret_key="0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
  local secret_keys="k2:fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210,v1:${secret_key}"
  local secret_admin="AdminTok!88"
  local secret_invite="InviteCode!99"

  # 5a. Full host run: auto-detected steamos (-y skips prompt), creates Podman PG + Distrobox 'messenger', hands off
  local out
  out="$(
    export PATH="${dir}/bin:/usr/bin:/bin"
    export HOME="${dir}/home"
    export BOOTSTRAP_OS_RELEASE_FILE="$os_rel"
    export BOOTSTRAP_PROC_MOUNTS_FILE="$mounts"
    export BOOTSTRAP_DOCKERENV_FILE="${dir}/fs/none1"
    export BOOTSTRAP_CONTAINERENV_FILE="${dir}/fs/none2"
    export CONTAINER_ID=""
    export BOOTSTRAP_IN_DISTROBOX=0
    export PG_PASSWORD="$secret_pw"
    export DATA_ENCRYPTION_KEYS="$secret_keys"
    export DATA_ENCRYPTION_KEY="$secret_key"
    export ADMIN_TOKEN="$secret_admin"
    export REGISTRATION_INVITE_CODE="$secret_invite"
    bash "$BOOTSTRAP" --release --no-web --no-cli --yes 2>&1
  )"

  [[ ! -f "${dir}/state/traps.log" ]] || fail "SteamOS flow invoked forbidden host command: $(cat "${dir}/state/traps.log")"

  local dbx_argv dbx_env
  dbx_argv="$(cat "${dir}/state/distrobox_argv.log")"
  dbx_env="$(cat "${dir}/state/distrobox_enter_env.log")"

  assert_contains "$dbx_argv" "create --name messenger --image docker.io/library/debian:13 --yes" \
    "creates Debian 13 Distrobox 'messenger' despite 'messenger-old' and 'my-messenger' existing"
  assert_contains "$dbx_argv" "enter messenger -- env BOOTSTRAP_IN_DISTROBOX=1 DISTROBOX_NAME=messenger PG_CONTAINER_NAME=messenger-postgres" \
    "re-execs bootstrap.sh inside Distrobox with BOOTSTRAP_IN_DISTROBOX=1"
  assert_contains "$dbx_argv" "--target=linux --pg=skip --release --no-web --no-cli --yes" \
    "forwards flags cleanly into Distrobox"

  # Verify ZERO secrets leaked into distrobox argv, and ALL secrets inherited via environment!
  assert_not_contains "$dbx_argv" "$secret_pw" "PG_PASSWORD must not appear in distrobox argv"
  assert_not_contains "$dbx_argv" "$secret_keys" "DATA_ENCRYPTION_KEYS must not appear in distrobox argv"
  assert_not_contains "$dbx_argv" "$secret_key" "DATA_ENCRYPTION_KEY must not appear in distrobox argv"
  assert_not_contains "$dbx_argv" "$secret_admin" "ADMIN_TOKEN must not appear in distrobox argv"
  assert_not_contains "$dbx_argv" "$secret_invite" "REGISTRATION_INVITE_CODE must not appear in distrobox argv"

  assert_contains "$dbx_env" "BOOTSTRAP_IN_DISTROBOX=1" "BOOTSTRAP_IN_DISTROBOX=1 inherited"
  assert_contains "$dbx_env" "PG_PASSWORD=${secret_pw}" "PG_PASSWORD inherited via env"
  assert_contains "$dbx_env" "DATA_ENCRYPTION_KEYS=${secret_keys}" "DATA_ENCRYPTION_KEYS inherited via env"
  assert_not_contains "$dbx_env" "DATA_ENCRYPTION_KEY=${secret_key}" "DATA_ENCRYPTION_KEY suppressed when DATA_ENCRYPTION_KEYS is set"
  assert_contains "$dbx_env" "ADMIN_TOKEN=${secret_admin}" "ADMIN_TOKEN inherited via env"
  assert_contains "$dbx_env" "REGISTRATION_INVITE_CODE=${secret_invite}" "REGISTRATION_INVITE_CODE inherited via env"

  # 5b. Re-run reuses existing Distrobox container 'messenger' (no second distrobox create)
  : > "${dir}/state/distrobox_argv.log"
  (
    export PATH="${dir}/bin:/usr/bin:/bin"
    export HOME="${dir}/home"
    export BOOTSTRAP_OS_RELEASE_FILE="$os_rel"
    export BOOTSTRAP_PROC_MOUNTS_FILE="$mounts"
    export BOOTSTRAP_DOCKERENV_FILE="${dir}/fs/none1"
    export BOOTSTRAP_CONTAINERENV_FILE="${dir}/fs/none2"
    export CONTAINER_ID=""
    export BOOTSTRAP_IN_DISTROBOX=0
    bash "$BOOTSTRAP" --target=steamos --pg=skip >/dev/null 2>&1
  )
  dbx_argv="$(cat "${dir}/state/distrobox_argv.log")"
  assert_not_contains "$dbx_argv" "create --name messenger" "re-run reuses existing Distrobox container"
  assert_contains "$dbx_argv" "enter messenger --" "re-run still enters existing Distrobox container"

  # 5c. --target=steamos --check succeeds read-only when podman + distrobox are present
  out="$(
    export PATH="${dir}/bin:/usr/bin:/bin"
    export HOME="${dir}/home"
    export BOOTSTRAP_OS_RELEASE_FILE="$os_rel"
    export BOOTSTRAP_PROC_MOUNTS_FILE="$mounts"
    export BOOTSTRAP_DOCKERENV_FILE="${dir}/fs/none1"
    export BOOTSTRAP_CONTAINERENV_FILE="${dir}/fs/none2"
    export CONTAINER_ID=""
    export BOOTSTRAP_IN_DISTROBOX=0
    bash "$BOOTSTRAP" --target=steamos --check 2>&1
  )"
  assert_contains "$out" "All host prerequisites satisfied for SteamOS / immutable Linux." "--target=steamos --check passes"
  [[ ! -f "${dir}/state/traps.log" ]] || fail "--check invoked forbidden host command"

  # 5d. --pg=native (normal and --check) and unsafe PG_CONTAINER_NAME in --check rejected cleanly
  local rc=0
  out="$(
    export PATH="${dir}/bin:/usr/bin:/bin"
    export HOME="${dir}/home"
    export BOOTSTRAP_DOCKERENV_FILE="${dir}/fs/none1"
    export BOOTSTRAP_CONTAINERENV_FILE="${dir}/fs/none2"
    export CONTAINER_ID=""
    export BOOTSTRAP_IN_DISTROBOX=0
    bash "$BOOTSTRAP" --target=steamos --pg=native 2>&1
  )" || rc=$?
  assert_eq "1" "$rc" "--target=steamos --pg=native fails cleanly"
  assert_contains "$out" "not supported with --target=steamos" "clear diagnostic for --pg=native on steamos"

  rc=0
  out="$(
    export PATH="${dir}/bin:/usr/bin:/bin"
    export HOME="${dir}/home"
    export BOOTSTRAP_DOCKERENV_FILE="${dir}/fs/none1"
    export BOOTSTRAP_CONTAINERENV_FILE="${dir}/fs/none2"
    export CONTAINER_ID=""
    export BOOTSTRAP_IN_DISTROBOX=0
    bash "$BOOTSTRAP" --target=steamos --pg=native --check 2>&1
  )" || rc=$?
  assert_eq "1" "$rc" "--target=steamos --pg=native --check also fails cleanly"

  rc=0
  out="$(
    export PATH="${dir}/bin:/usr/bin:/bin"
    export HOME="${dir}/home"
    export PG_CONTAINER_NAME="-evil"
    export BOOTSTRAP_DOCKERENV_FILE="${dir}/fs/none1"
    export BOOTSTRAP_CONTAINERENV_FILE="${dir}/fs/none2"
    export CONTAINER_ID=""
    export BOOTSTRAP_IN_DISTROBOX=0
    bash "$BOOTSTRAP" --target=steamos --check 2>&1
  )" || rc=$?
  assert_eq "1" "$rc" "unsafe PG_CONTAINER_NAME rejected in --target=steamos --check"

  # 5e. Missing distrobox fails with clear user-local ~/.local guidance (zero pacman/sudo calls)
  rm -f "${dir}/home/.local/bin/distrobox"
  rc=0
  out="$(
    export PATH="${dir}/bin:/usr/bin:/bin"
    export HOME="${dir}/home"
    export BOOTSTRAP_DOCKERENV_FILE="${dir}/fs/none1"
    export BOOTSTRAP_CONTAINERENV_FILE="${dir}/fs/none2"
    export CONTAINER_ID=""
    export BOOTSTRAP_IN_DISTROBOX=0
    bash "$BOOTSTRAP" --target=steamos 2>&1
  )" || rc=$?
  assert_eq "1" "$rc" "missing distrobox exits 1"
  # shellcheck disable=SC2088
  assert_contains "$out" "~/.local" "missing distrobox prints ~/.local user-local install guidance"
  [[ ! -f "${dir}/state/traps.log" ]] || fail "missing distrobox triggered host package manager"

  # 5f. Recursion guard & Distrobox-wrapped completion summary when BOOTSTRAP_IN_DISTROBOX=1
  out="$(
    export BOOTSTRAP_SOURCE_ONLY=1
    export BOOTSTRAP_IN_DISTROBOX=1
    export DISTROBOX_NAME="messenger"
    export PG_CONTAINER_NAME="messenger-postgres"
    export PG_PASSWORD="custom_secret_password"
    # shellcheck source=/dev/null
    source "$BOOTSTRAP"
    RELEASE_MODE=1
    # shellcheck disable=SC2034
    BUILD_WEB=0
    print_completion_summary
  )"
  assert_contains "$out" "distrobox enter messenger -- env" "Distrobox summary wraps server command"
  assert_contains "$out" "messenger --help" "Distrobox summary highlights messenger CLI on PATH"
  assert_contains "$out" "./scripts/uninstall.sh --dry-run" "Distrobox summary references uninstall.sh"
  assert_contains "$out" "podman start messenger-postgres" "Distrobox summary documents podman Postgres lifecycle"
  assert_contains "$out" "./scripts/bootstrap.sh --target=steamos --release --start" "Distrobox summary preserves --release in re-run hint"
  assert_not_contains "$out" "STATIC_DIR=" "Distrobox summary omits STATIC_DIR when BUILD_WEB=0"
  assert_not_contains "$out" "custom_secret_password" "Distrobox summary redacts custom PG_PASSWORD"

  pass "SteamOS / immutable Linux Distrobox handoff, traps, exact matching, secret hygiene, and summary"
}

# ---------- 6. start_server() TLS Scheme & Backwards-Compatibility Checks ----------
test_start_server_tls_and_backwards_compat() {
  local dir
  dir="$(make_case_dir start_tls)"

  # Create a fake repo layout with a stub messenger-server binary to test start_server() safely.
  mkdir -p "${dir}/repo/target/debug" "${dir}/repo/web/dist"
  touch "${dir}/repo/web/dist/index.html"
  write_stub "${dir}/repo/target/debug/messenger-server" <<'EOF'
#!/usr/bin/env bash
printf 'BIN_ENV:TLS_CERT=%s|TLS_KEY=%s|ENC=%s|ENCS=%s|STATIC=%s\n' \
  "${TLS_CERT_PATH:-}" "${TLS_KEY_PATH:-}" "${DATA_ENCRYPTION_KEY:-}" "${DATA_ENCRYPTION_KEYS:-}" "${STATIC_DIR:-}"
EOF

  # Without TLS -> http://
  local out_http
  out_http="$(
    export BOOTSTRAP_SOURCE_ONLY=1
    # shellcheck source=/dev/null
    source "$BOOTSTRAP"
    # shellcheck disable=SC2034
    REPO_ROOT="${dir}/repo"
    # shellcheck disable=SC2034
    MESSENGER_BIND_ADDR="127.0.0.1:8080"
    unset TLS_CERT_PATH TLS_KEY_PATH || true
    start_server
  )"
  assert_contains "$out_http" "Starting messenger-server on http://127.0.0.1:8080" "start_server logs http:// without TLS"

  # With TLS_CERT_PATH & TLS_KEY_PATH -> https:// and exports security env vars
  local out_https
  out_https="$(
    export BOOTSTRAP_SOURCE_ONLY=1
    # shellcheck source=/dev/null
    source "$BOOTSTRAP"
    # shellcheck disable=SC2034
    REPO_ROOT="${dir}/repo"
    # shellcheck disable=SC2034
    MESSENGER_BIND_ADDR="10.8.0.2:443"
    # shellcheck disable=SC2034
    TLS_CERT_PATH="/etc/messenger/certs/fullchain.pem"
    # shellcheck disable=SC2034
    TLS_KEY_PATH="/etc/messenger/certs/privkey.pem"
    # shellcheck disable=SC2034
    DATA_ENCRYPTION_KEY="test_key_marker"
    # shellcheck disable=SC2034
    DATA_ENCRYPTION_KEYS="k2:test_keyring_marker"
    start_server
  )"
  assert_contains "$out_https" "Starting messenger-server on https://10.8.0.2:443" "start_server logs https:// when TLS vars are set"
  assert_contains "$out_https" "BIN_ENV:TLS_CERT=/etc/messenger/certs/fullchain.pem|TLS_KEY=/etc/messenger/certs/privkey.pem|ENC=|ENCS=k2:test_keyring_marker|STATIC=${dir}/repo/web/dist" \
    "start_server exports DATA_ENCRYPTION_KEYS without conflicting legacy DATA_ENCRYPTION_KEY"

  local out_legacy_key
  out_legacy_key="$(
    export BOOTSTRAP_SOURCE_ONLY=1
    # shellcheck source=/dev/null
    source "$BOOTSTRAP"
    # shellcheck disable=SC2034
    REPO_ROOT="${dir}/repo"
    # shellcheck disable=SC2034
    MESSENGER_BIND_ADDR="127.0.0.1:8080"
    # shellcheck disable=SC2034
    DATA_ENCRYPTION_KEY="legacy_key_only"
    unset DATA_ENCRYPTION_KEYS
    start_server
  )"
  assert_contains "$out_legacy_key" "ENC=legacy_key_only|ENCS=|" \
    "start_server still exports legacy DATA_ENCRYPTION_KEY when DATA_ENCRYPTION_KEYS is unset"

  local out_ws_keys
  out_ws_keys="$(
    export BOOTSTRAP_SOURCE_ONLY=1
    # shellcheck source=/dev/null
    source "$BOOTSTRAP"
    # shellcheck disable=SC2034
    REPO_ROOT="${dir}/repo"
    # shellcheck disable=SC2034
    MESSENGER_BIND_ADDR="127.0.0.1:8080"
    # shellcheck disable=SC2034
    DATA_ENCRYPTION_KEY="legacy_key_preserved"
    # shellcheck disable=SC2034
    DATA_ENCRYPTION_KEYS="   "
    start_server
  )"
  assert_contains "$out_ws_keys" "ENC=legacy_key_preserved|ENCS=|" \
    "start_server preserves DATA_ENCRYPTION_KEY when DATA_ENCRYPTION_KEYS is whitespace-only"

  # Standard host summary (BOOTSTRAP_IN_DISTROBOX=0) remains backwards-compatible (not wrapped in distrobox)
  local out_std
  out_std="$(
    export BOOTSTRAP_SOURCE_ONLY=1
    export BOOTSTRAP_IN_DISTROBOX=0
    # shellcheck source=/dev/null
    source "$BOOTSTRAP"
    print_completion_summary
  )"
  assert_contains "$out_std" "Bootstrap complete!" "standard completion summary preserved"
  assert_not_contains "$out_std" "distrobox enter" "standard summary is not wrapped in distrobox"

  # Live --check smoke test on current host exits 0 or 1 cleanly without hanging
  local check_rc=0
  bash "$BOOTSTRAP" --check </dev/null >/dev/null 2>&1 || check_rc=$?
  if [[ "$check_rc" -ne 0 && "$check_rc" -ne 1 ]]; then
    fail "Unexpected --check exit code: ${check_rc}"
    return 1
  fi

  pass "start_server() http/https TLS logging and Linux/macOS backwards compatibility"
}

# ---------- 7. CLI PATH Wrapper Installation (Standard & Distrobox) ----------
test_cli_path_installation() {
  local dir
  dir="$(make_case_dir cli_path)"
  mkdir -p "${dir}/repo/target/release" "${dir}/home"
  printf '# existing user config\nexport FOO=bar\n' > "${dir}/home/.bashrc"

  write_stub "${dir}/repo/target/release/messenger" <<'EOF'
#!/usr/bin/env bash
printf 'CLI_DIRECT:%s\n' "$*"
EOF

  # 7a. Standard host installs managed wrapper + adds idempotent PATH block to ~/.bashrc
  (
    export HOME="${dir}/home"
    export CLI_INSTALL_DIR="${dir}/home/.local/bin"
    export BOOTSTRAP_IN_DISTROBOX=0
    export BOOTSTRAP_SOURCE_ONLY=1
    # shellcheck source=/dev/null
    source "$BOOTSTRAP"
    # shellcheck disable=SC2034
    REPO_ROOT="${dir}/repo"
    install_cli_to_path "release" >/dev/null
    # Re-run to verify idempotency (no duplicate PATH block)
    install_cli_to_path "release" >/dev/null
  )

  [[ -x "${dir}/home/.local/bin/messenger" ]] || fail "standard CLI wrapper not executable"
  local cli_out
  cli_out="$("${dir}/home/.local/bin/messenger" status --json)"
  assert_eq "CLI_DIRECT:status --json" "$cli_out" "standard CLI wrapper forwards args directly to binary"

  local block_count
  block_count="$(grep -cF '# >>> messenger cli path >>>' "${dir}/home/.bashrc")"
  assert_eq "1" "$block_count" "PATH block appended exactly once to ~/.bashrc"

  # 7b. Distrobox host installs Distrobox-aware wrapper (calls distrobox enter on host, direct inside container)
  write_stub "${dir}/bin/distrobox" <<'EOF'
#!/usr/bin/env bash
printf 'DBX_WRAP:%s\n' "$*"
EOF
  (
    export HOME="${dir}/home"
    export CLI_INSTALL_DIR="${dir}/home/.local/bin"
    export BOOTSTRAP_IN_DISTROBOX=1
    export DISTROBOX_NAME="messenger"
    export BOOTSTRAP_SOURCE_ONLY=1
    # shellcheck source=/dev/null
    source "$BOOTSTRAP"
    # shellcheck disable=SC2034
    REPO_ROOT="${dir}/repo"
    install_cli_to_path "release" >/dev/null
  )

  # Inside container (CONTAINER_ID set) -> invokes binary directly without nesting distrobox
  cli_out="$(CONTAINER_ID="messenger" PATH="${dir}/bin:/usr/bin:/bin" "${dir}/home/.local/bin/messenger" --version)"
  assert_eq "CLI_DIRECT:--version" "$cli_out" "Distrobox CLI wrapper runs binary directly inside container"

  # On host (explicitly isolated from real container marker files) -> wraps with distrobox enter messenger -- ...
  cli_out="$(
    CONTAINER_ID="" \
    BOOTSTRAP_CONTAINERENV_FILE="${dir}/no_containerenv" \
    BOOTSTRAP_DOCKERENV_FILE="${dir}/no_dockerenv" \
    PATH="${dir}/bin:/usr/bin:/bin" \
    "${dir}/home/.local/bin/messenger" send hi
  )"
  assert_contains "$cli_out" "DBX_WRAP:enter messenger -- ${dir}/repo/target/release/messenger send hi" \
    "Distrobox CLI wrapper delegates to distrobox enter on host"

  # On host when distrobox ONLY lives in ~/.local/bin (not in PATH) -> wrapper still finds it
  write_stub "${dir}/home/.local/bin/distrobox" <<'EOF'
#!/usr/bin/env bash
printf 'LOCAL_DBX_WRAP:%s\n' "$*"
EOF
  cli_out="$(
    HOME="${dir}/home" \
    CONTAINER_ID="" \
    BOOTSTRAP_CONTAINERENV_FILE="${dir}/no_containerenv" \
    BOOTSTRAP_DOCKERENV_FILE="${dir}/no_dockerenv" \
    PATH="/usr/bin:/bin" \
    "${dir}/home/.local/bin/messenger" ping
  )"
  assert_contains "$cli_out" "LOCAL_DBX_WRAP:enter messenger -- ${dir}/repo/target/release/messenger ping" \
    "Distrobox CLI wrapper finds distrobox in ~/.local/bin even when absent from PATH"
  rm -f -- "${dir}/home/.local/bin/distrobox"

  # 7c. Special characters in CLI_INSTALL_DIR are POSIX /bin/sh safe (no command injection!)
  local tricky_dir="${dir}/home/my \$pwn \"bin\" *glob"
  local inject_marker="${dir}/injected_should_not_exist"
  mkdir -p -- "$tricky_dir"
  (
    export HOME="${dir}/home"
    export CLI_INSTALL_DIR="$tricky_dir"
    export BOOTSTRAP_IN_DISTROBOX=0
    export BOOTSTRAP_SOURCE_ONLY=1
    # shellcheck source=/dev/null
    source "$BOOTSTRAP"
    # shellcheck disable=SC2034
    REPO_ROOT="${dir}/repo"
    install_cli_to_path "release" >/dev/null
  )
  local sh_path_out
  sh_path_out="$(HOME="${dir}/home" PATH="/usr/bin:/bin" /bin/sh -c '. "$1" && printf "%s\n" "$PATH"' _ "${dir}/home/.bashrc")"
  [[ ! -e "$inject_marker" ]] || fail "rc block executed injected command"
  assert_contains "$sh_path_out" "$tricky_dir" "POSIX /bin/sh safely exports CLI_INSTALL_DIR containing spaces/quotes/dollar/glob"

  # Restore standard CLI_INSTALL_DIR and verify managed block updates cleanly without duplicating
  (
    export HOME="${dir}/home"
    export CLI_INSTALL_DIR="${dir}/home/.local/bin"
    export BOOTSTRAP_IN_DISTROBOX=0
    export BOOTSTRAP_SOURCE_ONLY=1
    # shellcheck source=/dev/null
    source "$BOOTSTRAP"
    # shellcheck disable=SC2034
    REPO_ROOT="${dir}/repo"
    install_cli_to_path "release" >/dev/null
  )
  block_count="$(grep -cF '# >>> messenger cli path >>>' "${dir}/home/.bashrc")"
  assert_eq "1" "$block_count" "re-pointing CLI_INSTALL_DIR updates managed rc block in place without duplicating"

  # 7d. Refuses to clobber an unmanaged third-party binary named 'messenger'
  printf '#!/usr/bin/env bash\necho CUSTOM_USER_TOOL\n' > "${dir}/home/.local/bin/messenger"
  chmod +x "${dir}/home/.local/bin/messenger"
  local warn_out
  warn_out="$(
    export HOME="${dir}/home"
    export CLI_INSTALL_DIR="${dir}/home/.local/bin"
    export BOOTSTRAP_IN_DISTROBOX=0
    export BOOTSTRAP_SOURCE_ONLY=1
    # shellcheck source=/dev/null
    source "$BOOTSTRAP"
    # shellcheck disable=SC2034
    REPO_ROOT="${dir}/repo"
    install_cli_to_path "release" 2>&1
  )"
  assert_contains "$warn_out" "not managed by messenger bootstrap" "warns when unmanaged CLI binary exists"
  assert_eq "CUSTOM_USER_TOOL" "$("${dir}/home/.local/bin/messenger")" "unmanaged CLI binary preserved untouched"

  pass "CLI PATH wrapper installation (standard, Distrobox ~/.local/bin, POSIX quoting, rc update, unmanaged protection)"
}

# ---------- 8. scripts/uninstall.sh Verification ----------
test_uninstall_script() {
  local dir uninstall_script
  dir="$(make_case_dir uninstall)"
  uninstall_script="${SCRIPT_DIR}/uninstall.sh"
  [[ -f "$uninstall_script" ]] || fail "scripts/uninstall.sh not found"

  install_host_mutation_traps "${dir}/bin" "${dir}/state/traps.log"
  install_podman_stub "${dir}/bin" "${dir}/state"
  install_distrobox_stub "${dir}/home/.local/bin" "${dir}/state"

  # Seed a fake repo copy + Cargo.toml + build artifacts + custom DB + managed CLI + cargo metadata + rc files + Podman & Distrobox state
  mkdir -p "${dir}/fake_repo/scripts/lib" "${dir}/fake_repo/target/debug" "${dir}/fake_repo/web/dist" "${dir}/fake_repo/web/node_modules"
  mkdir -p "${dir}/home/.local/bin" "${dir}/home/.cargo/bin"
  touch "${dir}/fake_repo/Cargo.toml"
  cp "${SCRIPT_DIR}/lib/common.sh" "${dir}/fake_repo/scripts/lib/common.sh"
  cp "$uninstall_script" "${dir}/fake_repo/scripts/uninstall.sh"
  chmod +x "${dir}/fake_repo/scripts/uninstall.sh"
  touch "${dir}/fake_repo/target/debug/messenger" "${dir}/fake_repo/web/dist/index.html" "${dir}/fake_repo/messenger_custom.db"
  touch "${dir}/home/.cargo/bin/messenger"
  printf '{"installs":{"messenger 0.1.0 (path+file://%s)":{"bins":["messenger"]}}}\n' "${dir}/fake_repo" > "${dir}/home/.cargo/.crates2.json"
  printf '#!/usr/bin/env bash\n# messenger-bootstrap-managed\nexec true\n' > "${dir}/home/.local/bin/messenger"
  chmod +x "${dir}/home/.local/bin/messenger"
  cat > "${dir}/home/.bashrc" <<'EOF'
export BEFORE=1

# >>> messenger cli path >>>
case ":$PATH:" in
  *':/tmp/example:'*) ;;
  *) export PATH='/tmp/example'":$PATH" ;;
esac
# <<< messenger cli path <<<
export AFTER=2
EOF
  chmod 0644 "${dir}/home/.bashrc"

  # Seed an unclosed managed block in .zshrc (must NOT wipe remainder!) and a symlinked .profile (must NOT clobber symlink!)
  cat > "${dir}/home/.zshrc" <<'EOF'
export ZSH_KEEP_BEFORE=1
# >>> messenger cli path >>>
export ZSH_KEEP_AFTER=2
EOF
  printf 'export SYMLINK_RC=1\n# >>> messenger cli path >>>\n# <<< messenger cli path <<<\n' > "${dir}/real_profile"
  ln -s "${dir}/real_profile" "${dir}/home/.profile"

  touch "${dir}/state/container_messenger-postgres_exists" \
        "${dir}/state/container_messenger-postgres_running" \
        "${dir}/state/volume_messenger-pgdata_exists"
  cat > "${dir}/state/distrobox_list.txt" <<'EOF'
ID           | NAME                 | STATUS             | IMAGE
111111111111 | messenger-other      | Up 1 hour          | docker.io/library/debian:13
222222222222 | messenger            | Up 1 hour          | docker.io/library/debian:13
EOF

  # 8a. --help works and non-TTY without --yes fails safe (exits 1 without deleting anything)
  bash "${dir}/fake_repo/scripts/uninstall.sh" --help >/dev/null
  local rc=0 out=""
  out="$(
    export PATH="${dir}/bin:/usr/bin:/bin"
    export HOME="${dir}/home"
    bash "${dir}/fake_repo/scripts/uninstall.sh" </dev/null 2>&1
  )" || rc=$?
  assert_eq "1" "$rc" "non-interactive uninstall without --yes refuses safely"
  assert_contains "$out" "without --yes" "non-interactive refusal prints clear hint"
  [[ -f "${dir}/home/.local/bin/messenger" ]] || fail "non-interactive refusal deleted CLI"

  # 8b. --dry-run previews actions without modifying anything
  out="$(
    export PATH="${dir}/bin:/usr/bin:/bin"
    export HOME="${dir}/home"
    export BOOTSTRAP_DOCKERENV_FILE="${dir}/fs/none1"
    export BOOTSTRAP_CONTAINERENV_FILE="${dir}/fs/none2"
    export CONTAINER_ID=""
    bash "${dir}/fake_repo/scripts/uninstall.sh" --dry-run 2>&1
  )"
  assert_contains "$out" "[dry-run]" "--dry-run prints preview actions"
  [[ -f "${dir}/home/.local/bin/messenger" ]] || fail "--dry-run deleted CLI wrapper"
  [[ -f "${dir}/state/container_messenger-postgres_exists" ]] || fail "--dry-run removed Podman container"
  [[ -d "${dir}/fake_repo/target" ]] || fail "--dry-run removed target/"

  # 8c. Standard --yes uninstall removes CLI, PATH block, Podman container, Distrobox, builds — preserves DB volume & custom DB!
  out="$(
    export PATH="${dir}/bin:/usr/bin:/bin"
    export HOME="${dir}/home"
    export BOOTSTRAP_DOCKERENV_FILE="${dir}/fs/none1"
    export BOOTSTRAP_CONTAINERENV_FILE="${dir}/fs/none2"
    export CONTAINER_ID=""
    bash "${dir}/fake_repo/scripts/uninstall.sh" --yes 2>&1
  )"
  [[ ! -f "${dir}/state/traps.log" ]] || fail "uninstall.sh triggered forbidden host command: $(cat "${dir}/state/traps.log")"
  [[ ! -e "${dir}/home/.local/bin/messenger" ]] || fail "managed CLI wrapper was not removed"
  [[ ! -e "${dir}/home/.cargo/bin/messenger" ]] || fail "repo-installed legacy cargo CLI binary was not removed"
  [[ ! -e "${dir}/state/container_messenger-postgres_exists" ]] || fail "Podman Postgres container was not removed"
  [[ -f "${dir}/state/volume_messenger-pgdata_exists" ]] || fail "Podman data volume deleted without --purge-data"
  [[ -f "${dir}/fake_repo/messenger_custom.db" ]] || fail "messenger_custom.db deleted without --purge-data"
  [[ ! -d "${dir}/fake_repo/target" ]] || fail "target/ was not removed"
  [[ ! -d "${dir}/fake_repo/web/dist" ]] || fail "web/dist was not removed"

  # Verify exact Distrobox removal ('messenger' gone, 'messenger-other' untouched)
  local dbx_remaining
  dbx_remaining="$(cat "${dir}/state/distrobox_list.txt")"
  assert_contains "$dbx_remaining" "messenger-other" "unrelated Distrobox container preserved"
  assert_not_contains "$dbx_remaining" "| messenger " "target Distrobox container removed"

  # Verify ~/.bashrc PATH block stripped, permissions preserved (644), unclosed .zshrc untouched, symlink .profile preserved
  local bashrc_after bashrc_mode zshrc_after
  bashrc_after="$(cat "${dir}/home/.bashrc")"
  assert_contains "$bashrc_after" "export BEFORE=1" ".bashrc user content before block preserved"
  assert_contains "$bashrc_after" "export AFTER=2" ".bashrc user content after block preserved"
  assert_not_contains "$bashrc_after" "# >>> messenger cli path >>>" "managed PATH block stripped from .bashrc"
  bashrc_mode="$(stat -c '%a' "${dir}/home/.bashrc" 2>/dev/null || stat -f '%Lp' "${dir}/home/.bashrc")"
  assert_eq "644" "$bashrc_mode" ".bashrc permissions preserved after stripping PATH block"
  zshrc_after="$(cat "${dir}/home/.zshrc")"
  assert_contains "$zshrc_after" "export ZSH_KEEP_AFTER=2" "unclosed managed block in .zshrc left untouched (no data loss)"
  [[ -L "${dir}/home/.profile" ]] || fail "symlinked .profile was clobbered"

  # 8d. --purge-data --yes removes Podman volume + custom DB, and NEVER removes unmanaged CLI or directory CUSTOM_DB_PATH
  printf '#!/usr/bin/env bash\necho KEEP_ME\n' > "${dir}/home/.local/bin/messenger"
  chmod +x "${dir}/home/.local/bin/messenger"
  mkdir -p "${dir}/not_a_db_file"
  out="$(
    export PATH="${dir}/bin:/usr/bin:/bin"
    export HOME="${dir}/home"
    export BOOTSTRAP_DOCKERENV_FILE="${dir}/fs/none1"
    export BOOTSTRAP_CONTAINERENV_FILE="${dir}/fs/none2"
    export CONTAINER_ID=""
    export CUSTOM_DB_PATH="${dir}/not_a_db_file"
    bash "${dir}/fake_repo/scripts/uninstall.sh" --purge-data --yes 2>&1
  )"
  [[ -d "${dir}/not_a_db_file" ]] || fail "directory CUSTOM_DB_PATH was removed"
  assert_contains "$out" "not a regular non-symlink file" "warns when CUSTOM_DB_PATH is a directory"
  [[ ! -f "${dir}/state/volume_messenger-pgdata_exists" ]] || fail "--purge-data did not remove Podman volume"

  # Now purge the real custom DB file
  out="$(
    export PATH="${dir}/bin:/usr/bin:/bin"
    export HOME="${dir}/home"
    export BOOTSTRAP_DOCKERENV_FILE="${dir}/fs/none1"
    export BOOTSTRAP_CONTAINERENV_FILE="${dir}/fs/none2"
    export CONTAINER_ID=""
    bash "${dir}/fake_repo/scripts/uninstall.sh" --purge-data --yes 2>&1
  )"
  [[ ! -f "${dir}/fake_repo/messenger_custom.db" ]] || fail "--purge-data did not remove messenger_custom.db"
  assert_eq "KEEP_ME" "$("${dir}/home/.local/bin/messenger")" "unmanaged CLI binary left untouched by uninstall.sh"

  pass "scripts/uninstall.sh (dry-run, safety guards, PATH strip/perms/symlinks, containers, preserve vs --purge-data)"
}

# ---------- 9. Common Guards, PORT Precedence & Runtime Env Exports ----------
test_common_guards_and_runtime_env_exports() {
  local dir
  dir="$(make_case_dir guards_env)"
  mkdir -p "${dir}/repo/target/debug" "${dir}/outside"

  # 9a. is_managed_cli_path rejects external & .. traversal symlinks, accepts symlinks inside REPO_ROOT (including trailing /)
  printf '#!/usr/bin/env bash\necho ok\n' > "${dir}/repo/target/debug/messenger"
  printf '#!/usr/bin/env bash\necho external\n' > "${dir}/outside/messenger"
  ln -s "${dir}/repo/target/debug/messenger" "${dir}/inside_link"
  ln -s "${dir}/outside/messenger" "${dir}/outside_link"
  ln -s "${dir}/repo/../outside/messenger" "${dir}/traversal_link"

  local rc=0
  (
    export BOOTSTRAP_SOURCE_ONLY=1
    # shellcheck source=/dev/null
    source "$BOOTSTRAP"
    # shellcheck disable=SC2034
    REPO_ROOT="${dir}/repo/"
    is_managed_cli_path "${dir}/inside_link"
  ) || rc=$?
  assert_eq "0" "$rc" "is_managed_cli_path accepts symlink inside REPO_ROOT even with trailing slash"

  rc=0
  (
    export BOOTSTRAP_SOURCE_ONLY=1
    # shellcheck source=/dev/null
    source "$BOOTSTRAP"
    # shellcheck disable=SC2034
    REPO_ROOT="${dir}/repo"
    is_managed_cli_path "${dir}/outside_link"
  ) || rc=$?
  assert_eq "1" "$rc" "is_managed_cli_path rejects symlink pointing outside REPO_ROOT"

  rc=0
  (
    export BOOTSTRAP_SOURCE_ONLY=1
    # shellcheck source=/dev/null
    source "$BOOTSTRAP"
    # shellcheck disable=SC2034
    REPO_ROOT="${dir}/repo"
    is_managed_cli_path "${dir}/traversal_link"
  ) || rc=$?
  assert_eq "1" "$rc" "is_managed_cli_path rejects symlink with .. traversal segment"

  # 9b. validate_cli_install_dir rejects system directories and accepts user-local paths
  local sys_dir
  for sys_dir in "/" "/bin" "/sbin" "/usr" "/usr/bin" "/usr/sbin" "/etc" "/lib" "/lib64"; do
    rc=0
    (
      export BOOTSTRAP_SOURCE_ONLY=1
      # shellcheck source=/dev/null
      source "$BOOTSTRAP"
      validate_cli_install_dir "$sys_dir" 2>/dev/null
    ) || rc=$?
    assert_eq "1" "$rc" "validate_cli_install_dir rejects system directory '${sys_dir}'"
  done
  rc=0
  (
    export BOOTSTRAP_SOURCE_ONLY=1
    # shellcheck source=/dev/null
    source "$BOOTSTRAP"
    validate_cli_install_dir "${dir}/home/.local/bin"
  ) || rc=$?
  assert_eq "0" "$rc" "validate_cli_install_dir accepts user-local directory"

  # 9c. PORT trimming/validation parity with src/config.rs & runtime env var exports
  local out=""
  # shellcheck disable=SC2034
  out="$(
    unset MESSENGER_BIND_ADDR PORT MIRROR_MODE MAX_MESSAGES_PER_MINUTE MAX_ATTACHMENTS_PER_MINUTE \
      MAX_TOTAL_ATTACHMENT_BYTES SECURE_COOKIES SESSION_IDLE_TTL_DAYS PG_MAX_CONNECTIONS \
      MAX_DISCREPANCY_LOG MIRROR_BACKFILL_ON_START
    PORT=" 9090 "
    MIRROR_MODE="async"
    MAX_MESSAGES_PER_MINUTE="240"
    MAX_ATTACHMENTS_PER_MINUTE="60"
    MAX_TOTAL_ATTACHMENT_BYTES="2048"
    SECURE_COOKIES="true"
    SESSION_IDLE_TTL_DAYS="14"
    PG_MAX_CONNECTIONS="32"
    MAX_DISCREPANCY_LOG="500"
    MIRROR_BACKFILL_ON_START="false"
    export BOOTSTRAP_SOURCE_ONLY=1
    # shellcheck source=/dev/null
    source "$BOOTSTRAP"
    export_runtime_env_vars
    bash -c 'printf "BIND=%s PORT=%s MIRROR=%s MSG=%s ATT=%s QUOTA=%s SC=%s IDLE=%s PGMAX=%s DISC=%s BACKFILL=%s\n" \
      "${MESSENGER_BIND_ADDR:-}" "${PORT:-}" "${MIRROR_MODE:-}" "${MAX_MESSAGES_PER_MINUTE:-}" \
      "${MAX_ATTACHMENTS_PER_MINUTE:-}" "${MAX_TOTAL_ATTACHMENT_BYTES:-}" "${SECURE_COOKIES:-}" \
      "${SESSION_IDLE_TTL_DAYS:-}" "${PG_MAX_CONNECTIONS:-}" "${MAX_DISCREPANCY_LOG:-}" \
      "${MIRROR_BACKFILL_ON_START:-}"'
  )"
  assert_contains "$out" "BIND=127.0.0.1:9090" "whitespace-padded PORT trims and sets default MESSENGER_BIND_ADDR"
  assert_contains "$out" "PORT=9090" "trimmed PORT exported to child process"
  assert_contains "$out" "MIRROR=async" "MIRROR_MODE exported to child process"
  assert_contains "$out" "MSG=240" "MAX_MESSAGES_PER_MINUTE exported to child process"
  assert_contains "$out" "ATT=60" "MAX_ATTACHMENTS_PER_MINUTE exported to child process"
  assert_contains "$out" "QUOTA=2048" "MAX_TOTAL_ATTACHMENT_BYTES exported to child process"
  assert_contains "$out" "SC=true" "SECURE_COOKIES exported to child process"
  assert_contains "$out" "IDLE=14" "SESSION_IDLE_TTL_DAYS exported to child process"
  assert_contains "$out" "PGMAX=32" "PG_MAX_CONNECTIONS exported to child process"
  assert_contains "$out" "DISC=500" "MAX_DISCREPANCY_LOG exported to child process"
  assert_contains "$out" "BACKFILL=false" "MIRROR_BACKFILL_ON_START exported to child process"

  # PORT=0 rejected when MESSENGER_BIND_ADDR is unset (matching src/config.rs)
  rc=0
  out="$(
    unset MESSENGER_BIND_ADDR
    PORT="0"
    export BOOTSTRAP_SOURCE_ONLY=1
    # shellcheck source=/dev/null
    source "$BOOTSTRAP" 2>&1
  )" || rc=$?
  assert_eq "1" "$rc" "PORT=0 rejected when MESSENGER_BIND_ADDR is unset"
  assert_contains "$out" "Invalid PORT value" "PORT=0 prints clear diagnostic"

  # Whitespace-only PORT falls back cleanly to 127.0.0.1:8080
  # shellcheck disable=SC2034
  out="$(
    unset MESSENGER_BIND_ADDR
    PORT="   "
    export BOOTSTRAP_SOURCE_ONLY=1
    # shellcheck source=/dev/null
    source "$BOOTSTRAP"
    printf 'BIND=%s\n' "$MESSENGER_BIND_ADDR"
  )"
  assert_contains "$out" "BIND=127.0.0.1:8080" "whitespace-only PORT falls back to 127.0.0.1:8080"

  # Explicit MESSENGER_BIND_ADDR still takes precedence over PORT (even PORT=0)
  # shellcheck disable=SC2034
  out="$(
    MESSENGER_BIND_ADDR="0.0.0.0:7070"
    PORT="0"
    export BOOTSTRAP_SOURCE_ONLY=1
    # shellcheck source=/dev/null
    source "$BOOTSTRAP"
    export_runtime_env_vars
    bash -c 'printf "BIND=%s PORT=%s\n" "${MESSENGER_BIND_ADDR:-}" "${PORT:-}"'
  )"
  assert_contains "$out" "BIND=0.0.0.0:7070" "explicit MESSENGER_BIND_ADDR takes precedence over PORT"

  # 9d. run_docker_compose dispatches both 'docker compose' and legacy 'docker-compose'
  write_stub "${dir}/bin/docker" <<'EOF'
#!/usr/bin/env bash
printf 'docker:%s\n' "$*"
EOF
  write_stub "${dir}/bin/docker-compose" <<'EOF'
#!/usr/bin/env bash
printf 'docker-compose:%s\n' "$*"
EOF
  out="$(
    export PATH="${dir}/bin:/usr/bin:/bin"
    export BOOTSTRAP_SOURCE_ONLY=1
    # shellcheck source=/dev/null
    source "$BOOTSTRAP"
    run_docker_compose "docker compose" up -d postgres
    run_docker_compose "docker-compose" down -v
  )"
  assert_contains "$out" "docker:compose up -d postgres" "run_docker_compose dispatches docker compose plugin"
  assert_contains "$out" "docker-compose:down -v" "run_docker_compose dispatches legacy docker-compose"

  pass "Common CLI guards, PORT/MESSENGER_BIND_ADDR precedence, compose dispatch, and runtime env exports"
}

main() {
  test_target_autodetection
  test_flags_and_profile_defaults
  test_interactive_and_noninteractive_prompts
  test_podman_postgres_lifecycle
  test_steamos_distrobox_flow
  test_start_server_tls_and_backwards_compat
  test_cli_path_installation
  test_uninstall_script
  test_common_guards_and_runtime_env_exports

  printf '\nSummary: %d passed, %d failed\n' "$TESTS_PASSED" "$TESTS_FAILED"
  [[ "$TESTS_FAILED" -eq 0 ]]
}

main "$@"

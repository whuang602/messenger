#!/usr/bin/env bash
# Automated shell test suite for scripts/bootstrap.sh.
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
    while [[ \$# -gt 0 ]]; do
      if [[ "\$1" == "--name" ]]; then
        cname="\${2:-}"
        shift 2
      elif [[ "\$1" == "-p" ]]; then
        pmap="\${2:-}"
        shift 2
      else
        shift
      fi
    done
    touch "\${STATE}/container_\${cname}_exists" "\${STATE}/container_\${cname}_running"
    if [[ -n "\$pmap" ]]; then
      printf '%s\n' "\${pmap%:*}" > "\${STATE}/container_\${cname}_port"
    fi
    echo "cid-123456"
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
  enter)
    printf 'BOOTSTRAP_IN_DISTROBOX=%s\nPG_PASSWORD=%s\nDATA_ENCRYPTION_KEY=%s\nADMIN_TOKEN=%s\nREGISTRATION_INVITE_CODE=%s\nDATABASE_URL=%s\n' \
      "\${BOOTSTRAP_IN_DISTROBOX:-}" "\${PG_PASSWORD:-}" "\${DATA_ENCRYPTION_KEY:-}" \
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
    export DATA_ENCRYPTION_KEY="$secret_key"
    export ADMIN_TOKEN="$secret_admin"
    export REGISTRATION_INVITE_CODE="$secret_invite"
    bash "$BOOTSTRAP" --release --no-web --install-cli --yes 2>&1
  )"

  [[ ! -f "${dir}/state/traps.log" ]] || fail "SteamOS flow invoked forbidden host command: $(cat "${dir}/state/traps.log")"

  local dbx_argv dbx_env
  dbx_argv="$(cat "${dir}/state/distrobox_argv.log")"
  dbx_env="$(cat "${dir}/state/distrobox_enter_env.log")"

  assert_contains "$dbx_argv" "create --name messenger --image docker.io/library/debian:13 --yes" \
    "creates Debian 13 Distrobox 'messenger' despite 'messenger-old' and 'my-messenger' existing"
  assert_contains "$dbx_argv" "enter messenger -- env BOOTSTRAP_IN_DISTROBOX=1 DISTROBOX_NAME=messenger PG_CONTAINER_NAME=messenger-postgres" \
    "re-execs bootstrap.sh inside Distrobox with BOOTSTRAP_IN_DISTROBOX=1"
  assert_contains "$dbx_argv" "--target=linux --pg=skip --release --no-web --install-cli --yes" \
    "forwards flags cleanly into Distrobox"

  # Verify ZERO secrets leaked into distrobox argv, and ALL secrets inherited via environment!
  assert_not_contains "$dbx_argv" "$secret_pw" "PG_PASSWORD must not appear in distrobox argv"
  assert_not_contains "$dbx_argv" "$secret_key" "DATA_ENCRYPTION_KEY must not appear in distrobox argv"
  assert_not_contains "$dbx_argv" "$secret_admin" "ADMIN_TOKEN must not appear in distrobox argv"
  assert_not_contains "$dbx_argv" "$secret_invite" "REGISTRATION_INVITE_CODE must not appear in distrobox argv"

  assert_contains "$dbx_env" "BOOTSTRAP_IN_DISTROBOX=1" "BOOTSTRAP_IN_DISTROBOX=1 inherited"
  assert_contains "$dbx_env" "PG_PASSWORD=${secret_pw}" "PG_PASSWORD inherited via env"
  assert_contains "$dbx_env" "DATA_ENCRYPTION_KEY=${secret_key}" "DATA_ENCRYPTION_KEY inherited via env"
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
  assert_contains "$out" "distrobox enter messenger -- " "Distrobox summary wraps CLI command"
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
printf 'BIN_ENV:TLS_CERT=%s|TLS_KEY=%s|ENC=%s|STATIC=%s\n' \
  "${TLS_CERT_PATH:-}" "${TLS_KEY_PATH:-}" "${DATA_ENCRYPTION_KEY:-}" "${STATIC_DIR:-}"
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
    start_server
  )"
  assert_contains "$out_https" "Starting messenger-server on https://10.8.0.2:443" "start_server logs https:// when TLS vars are set"
  assert_contains "$out_https" "BIN_ENV:TLS_CERT=/etc/messenger/certs/fullchain.pem|TLS_KEY=/etc/messenger/certs/privkey.pem|ENC=test_key_marker|STATIC=${dir}/repo/web/dist" \
    "start_server exports TLS, encryption, and static dir env vars"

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

main() {
  test_target_autodetection
  test_flags_and_profile_defaults
  test_interactive_and_noninteractive_prompts
  test_podman_postgres_lifecycle
  test_steamos_distrobox_flow
  test_start_server_tls_and_backwards_compat

  printf '\nSummary: %d passed, %d failed\n' "$TESTS_PASSED" "$TESTS_FAILED"
  [[ "$TESTS_FAILED" -eq 0 ]]
}

main "$@"

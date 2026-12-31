# Bootstrap & Operations Scripts (`scripts/`)

## `bootstrap.sh`

One-command fresh-machine setup for **Linux (Ubuntu/Debian, Fedora/RHEL, Arch), Raspberry Pi, Steam Deck / immutable Linux (SteamOS, Bazzite, Fedora Silverblue/Kinoite), and macOS**. It verifies or installs missing prerequisites (`git`, C compiler toolchain, Rust `>= 1.89`, Node.js `>= 22.18`), provisions PostgreSQL (Docker Compose, rootless Podman, or native), builds `web/dist` (via `npm ci --ignore-scripts`) and both Rust binaries (`messenger-server` and `messenger`, via `cargo build --locked`), and can launch the server immediately.

### Usage

```bash
./scripts/bootstrap.sh                                 # Interactive target picker on TTY, install & build
./scripts/bootstrap.sh --check                         # Audit prerequisites without modifying the machine
./scripts/bootstrap.sh --start                         # Auto Postgres (Docker -> Podman -> native) + web UI + server on :8080
./scripts/bootstrap.sh --target=pi --start             # Raspberry Pi / Debian server (defaults: --pg=native --release)
./scripts/bootstrap.sh --target=steamos --start        # Steam Deck / immutable Linux (rootless Podman + Debian 13 Distrobox)
./scripts/bootstrap.sh --pg=podman --start             # Any Linux/macOS host using rootless Podman PostgreSQL
./scripts/bootstrap.sh --no-web                        # Server + CLI only (skip Node.js / web/dist build)
./scripts/bootstrap.sh --help                          # Show all flags and environment overrides
```

### Flags

| Flag | Behavior |
| --- | --- |
| `--target=<mode>` | Target machine profile: `auto` (default), `linux`, `pi`, `steamos`, or `macos` |
| `--pg=<mode>` | PostgreSQL setup mode: `auto` (default: reuse -> Docker -> Podman -> native), `docker`, `podman`, `native`, or `skip` |
| `--release` | Build optimized release binaries (`cargo build --locked --release`) |
| `--no-web` | Skip building `web/dist` (API/CLI-only server) |
| `--install-cli` | Install the `messenger` CLI wrapper into `~/.local/bin` and add it to `PATH` (enabled by default) |
| `--no-cli` | Skip installing the `messenger` CLI wrapper into `~/.local/bin` and `PATH` |
| `--start` | Start `messenger-server` automatically after setup completes (logs `https://` when `TLS_CERT_PATH` and `TLS_KEY_PATH` are set) |
| `--check` | Read-only check of installed tools, versions, and PostgreSQL reachability |
| `-y`, `--yes` | Non-interactive mode: skip the target picker and pass `-y` / `--noconfirm` to package managers |

### Machine / Target Auto-Detection & Interactive Picker

- When `--target=auto` (the default), `bootstrap.sh` detects `macos` (`Darwin`), `pi` (`/proc/device-tree/model` or `/sys/firmware/devicetree/base/model` mentioning Raspberry Pi), `steamos` (`/etc/os-release` `ID`/`VARIANT_ID` matching immutable distros or a read-only `/` mount when not already inside a container), or `linux` otherwise.
- On interactive TTY runs (no explicit `--target`, no `-y`/`--yes`, no `--check`, and not inside the Distrobox handoff), `bootstrap.sh` presents a numbered target picker with the auto-detected profile pre-selected so pressing Enter accepts the default.
- Non-interactive invocations (`-y`, piped stdin, `--check`, explicit `--target=...`) never block on input.
- Profile defaults apply only when not explicitly overridden on the CLI:
  - `pi` defaults to `--pg=native --release`.
  - `steamos` defaults to `--pg=podman` (and stays in debug mode unless `--release` is passed).

### CLI Installation on `PATH`

- After building the Rust binaries, `bootstrap.sh` automatically installs a managed `messenger` CLI wrapper into `~/.local/bin/messenger` (configurable via `CLI_INSTALL_DIR`) and appends an idempotent `# >>> messenger cli path >>>` block to your shell profile (`~/.bashrc`, `~/.zshrc`, or `~/.profile`) so `messenger` works directly without `cargo run --bin messenger` or rebuilding via `cargo install`.
- On Steam Deck / Distrobox setups, the installed `~/.local/bin/messenger` wrapper is container-aware: invoking `messenger` from the host transparently runs `distrobox enter messenger -- ...`, while invoking it inside the Distrobox executes the compiled binary directly.
- Existing non-managed binaries at `~/.local/bin/messenger` are never overwritten. Pass `--no-cli` to skip CLI wrapper installation.

### Steam Deck / Immutable Linux (`--target=steamos`)

Immutable hosts like SteamOS keep `/` read-only and small (~5 GB) while keeping `/home` writable and large. Running `--target=steamos` avoids touching the host root filesystem entirely:

1. **Zero host root mutation**: Never runs `pacman`, `apt-get`, `dnf`, `sudo`, or `steamos-readonly disable` on the host.
2. **Host prerequisites**: Verifies `podman` and `distrobox` (also checking `~/.local/bin`); exits with user-local installation instructions if either is missing.
3. **Rootless Podman PostgreSQL**: Starts a digest-pinned `docker.io/library/postgres:16-alpine` container bound strictly to `127.0.0.1:${PG_PORT}:5432` with `--security-opt=no-new-privileges` and a named Podman volume (`PG_VOLUME_NAME`, default `messenger-pgdata`) stored under `$HOME`. `PG_PASSWORD` is passed by env-var name (`-e POSTGRES_PASSWORD`, `-e PGPASSWORD`) so credentials never appear in `ps`/argv.
4. **Debian 13 Distrobox handoff**: Creates or reuses a Distrobox container (`DISTROBOX_NAME`, default `messenger`; `DISTROBOX_IMAGE`, default `docker.io/library/debian:13`) that shares `$HOME` and host networking (`127.0.0.1:5432` and WireGuard `wg0`), then re-invokes `scripts/bootstrap.sh` inside the container with `BOOTSTRAP_IN_DISTROBOX=1 --target=linux --pg=skip` to install build dependencies and compile `web/dist` and Rust binaries.
5. **Running binaries**: The installed `messenger` wrapper in `~/.local/bin` automatically enters Distrobox when run on the host; invoke `messenger-server` or `cargo` through `distrobox enter messenger -- ...` (since binaries link against the container's glibc). Manage Postgres on the host with `podman start messenger-postgres` / `podman stop messenger-postgres`.

Customizable environment variables for Podman / Distrobox / CLI: `PG_CONTAINER_NAME` (`messenger-postgres`), `PG_VOLUME_NAME` (`messenger-pgdata`), `PG_IMAGE` (digest-pinned `postgres:16-alpine`), `DISTROBOX_NAME` (`messenger`), `DISTROBOX_IMAGE` (`docker.io/library/debian:13`), and `CLI_INSTALL_DIR` (`~/.local/bin`).

### Supply-Chain & Self-Hosted Deployment Notes

- **Verified toolchain installs (no remote pipe-to-root-shell)**: On Debian/Ubuntu and Fedora/RHEL, `bootstrap.sh` configures the NodeSource 22.x package repository directly after verifying the downloaded GPG signing key's exact fingerprint before installing the keyring (`/usr/share/keyrings/nodesource.gpg` or `/etc/pki/rpm-gpg/RPM-GPG-KEY-nodesource`). When installing Rust from scratch, it downloads the official `rustup-init` binary and verifies its `.sha256` checksum from `static.rust-lang.org` before executing.
- **Safe PostgreSQL provisioning**: Native provisioning base64-encodes `PG_PASSWORD` before interpolation and decodes inside PostgreSQL via `format(...)` over stdin without overwriting existing roles' passwords; Podman provisioning passes `POSTGRES_PASSWORD` and `PGPASSWORD` strictly through process environment variables.
- Pair `--target=pi` (or `--pg=native --release` / `--target=steamos --release`) with native TLS (`TLS_CERT_PATH` / `TLS_KEY_PATH`) and `DATA_ENCRYPTION_KEYS` (or legacy `DATA_ENCRYPTION_KEY`; see [`../src/README.md`](../src/README.md)) for encrypted LAN or WireGuard/Tailscale deployments.

## `uninstall.sh`

Safe, repeatable cleanup script for messenger bootstrap artifacts (never modifies `/`, never runs `sudo`/`pacman`/`steamos-readonly`, and never deletes system toolchains or the git repository).

```bash
./scripts/uninstall.sh --dry-run            # Preview what would be removed without making changes
./scripts/uninstall.sh                      # Interactive uninstall (preserves DB volumes & custom DB)
./scripts/uninstall.sh --yes                # Non-interactive uninstall (preserves DB volumes & custom DB)
./scripts/uninstall.sh --purge-data --yes   # Also delete Podman/Docker DB volumes and messenger_custom.db
```

| Flag | Behavior |
| --- | --- |
| `--dry-run` | Show planned removals without deleting or modifying any files or containers |
| `--purge-data` | Also remove PostgreSQL data volumes (`PG_VOLUME_NAME` / Docker Compose volumes) and `CUSTOM_DB_PATH` |
| `--keep-postgres` | Leave Podman and Docker Compose PostgreSQL containers untouched |
| `--keep-distrobox` | Leave the Distrobox container untouched |
| `--keep-builds` | Leave local `target/`, `web/dist`, and `web/node_modules` directories untouched |
| `-y`, `--yes` | Skip confirmation prompt (required when stdin/stdout is not a TTY) |

`uninstall.sh` only removes `~/.local/bin/messenger` when marked as managed by `bootstrap.sh` (or symlinked into this repo), only removes `~/.cargo/bin/messenger` when Cargo metadata confirms it was installed from this repository, and strips only balanced `# >>> messenger cli path >>>` blocks from non-symlinked shell profiles while preserving file permissions.

## `test_bootstrap.sh`

Automated offline regression test suite for `bootstrap.sh` and `uninstall.sh` covering target auto-detection, flag validation, interactive TTY picker & non-interactive skipping, rootless Podman PostgreSQL lifecycle/secret hygiene/`--pg=auto` fallback, SteamOS Distrobox handoff + host mutation traps, CLI PATH wrapper installation, `uninstall.sh` safety & cleanup, TLS `https://` launch logging, and Linux/macOS backwards compatibility.

```bash
bash -n scripts/lib/common.sh scripts/bootstrap.sh scripts/uninstall.sh scripts/test_bootstrap.sh
shellcheck -x -P SCRIPTDIR -S warning scripts/lib/common.sh scripts/bootstrap.sh scripts/uninstall.sh scripts/test_bootstrap.sh
./scripts/test_bootstrap.sh
```

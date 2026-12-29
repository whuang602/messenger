# Bootstrap & Operations Scripts (`scripts/`)

## `bootstrap.sh`

One-command fresh-machine setup for **Linux (Ubuntu/Debian, Fedora/RHEL, Arch), macOS, and Raspberry Pi**. It verifies or installs missing prerequisites (`git`, C compiler toolchain, Rust `>= 1.89`, Node.js `>= 22.18`), provisions PostgreSQL, builds `web/dist` (via `npm ci --ignore-scripts`) and both Rust binaries (`messenger-server` and `messenger`, via `cargo build --locked`), and can launch the server immediately.

### Usage

```bash
./scripts/bootstrap.sh --check                         # Audit prerequisites without modifying the machine
./scripts/bootstrap.sh --start                         # Docker Postgres (or native fallback) + web UI + server on :8080
./scripts/bootstrap.sh --pg=native --release --start   # Bare-metal Linux / Raspberry Pi optimized release build
./scripts/bootstrap.sh --no-web                        # Server + CLI only (skip Node.js / web/dist build)
./scripts/bootstrap.sh --help                          # Show all flags and environment overrides
```

### Flags

| Flag | Behavior |
| --- | --- |
| `--check` | Read-only check of installed tools, versions, and PostgreSQL reachability |
| `--pg=docker` / `--pg=native` / `--pg=auto` | Choose Docker Compose PostgreSQL, local native PostgreSQL, or automatic fallback (`auto`) |
| `--release` | Build optimized release binaries (`cargo build --locked --release`) |
| `--no-web` | Skip building `web/dist` (API/CLI-only server) |
| `--start` | Start `messenger-server` automatically after setup completes |
| `-y`, `--yes` | Pass non-interactive confirmation flags (`-y` / `--noconfirm`) to system package managers |

### Supply-Chain & Self-Hosted Deployment Notes

- **Verified toolchain installs (no remote pipe-to-root-shell)**: On Debian/Ubuntu and Fedora/RHEL, `bootstrap.sh` configures the NodeSource 22.x package repository directly after verifying the downloaded GPG signing key's exact fingerprint before installing the keyring (`/usr/share/keyrings/nodesource.gpg` or `/etc/pki/rpm-gpg/RPM-GPG-KEY-nodesource`). When installing Rust from scratch, it downloads the official `rustup-init` binary and verifies its `.sha256` checksum from `static.rust-lang.org` before executing.
- **Safe native PostgreSQL provisioning**: `PG_PASSWORD` is base64-encoded before interpolation and decoded inside PostgreSQL via `format(...)` over stdin, and existing roles' passwords are never overwritten.
- Pair `--pg=native --release` with native TLS (`TLS_CERT_PATH` / `TLS_KEY_PATH`) and `DATA_ENCRYPTION_KEY` (see [`../src/README.md`](../src/README.md)) for encrypted LAN or Tailscale deployments.
- CI verifies script syntax (`bash -n scripts/bootstrap.sh`), ShellCheck (`shellcheck -S warning scripts/bootstrap.sh`), and `--help`/`--check` smoke tests on every push and pull request.

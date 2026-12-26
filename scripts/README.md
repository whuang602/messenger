# Bootstrap & Operations Scripts (`scripts/`)

## `bootstrap.sh`

One-command fresh-machine setup for **Linux (Ubuntu/Debian), macOS, and Raspberry Pi**. It verifies or installs missing prerequisites (`git`, C compiler toolchain, Rust `>= 1.89`, Node.js `>= 22`), provisions PostgreSQL, builds `web/dist` and both Rust binaries (`messenger-server` and `messenger`), and can launch the server immediately.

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
| `--release` | Build optimized release binaries (`cargo build --release`) |
| `--no-web` | Skip building `web/dist` (API/CLI-only server) |
| `--start` | Start `messenger-server` automatically after setup completes |

### Notes for Raspberry Pi / Self-Hosted Deployments

- Pair `--pg=native --release` with native TLS (`TLS_CERT_PATH` / `TLS_KEY_PATH`) and `DATA_ENCRYPTION_KEY` (see [`../src/README.md`](../src/README.md)) for encrypted LAN or Tailscale deployments.
- CI verifies script syntax (`bash -n scripts/bootstrap.sh`), ShellCheck, and `--check`/`--help` behavior on every pull request.

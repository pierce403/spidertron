# Spidertron v0.1.0 — Phase 1 Single-Machine Release

First packaged release of **Spidertron** (Apache 2.0): an open-source, raw-byte-accurate attack proxy harness and local node built in Rust, TypeScript, Vue 3, and Tauri v2.

## Install (Linux x86_64, no sudo)

```bash
curl -fsSL https://spidertron.org/install.sh | bash
```

This verifies the release SHA-256 checksum and installs `spidertron-desktop`, `spidertrond`, and `spidertron` into `~/.local/bin` (plus desktop launcher and icons under `~/.local/share`). Set `SPIDERTRON_NO_AUTO_UPDATE=1` if you prefer manual updates only.

### Runtime Requirements
- Linux x86_64 (`glibc 2.39+`, built on Ubuntu 24.04)
- For `spidertron-desktop`: X11 or Wayland desktop with `libwebkit2gtk-4.1-0` and `libgtk-3-0`
- For headless usage (`spidertrond` + `spidertron`): no GUI libraries required

## Highlights

- **Custom Rust MITM HTTP/HTTPS/WebSocket Proxy (`spidertron-proxy`):** Local persisted Root CA + cached per-host leaf certs, raw wire-byte preservation (exact header casing, duplicates, chunking, `Connection: close`), upstream proxy chaining, and RFC 6455 WebSocket frame logging/interception/injection.
- **Complete Request/Response Logging, Project Isolation & Attribution (`spidertron-store`):** Every outbound request and inbound response across Proxy, Intercept, Replay, Automate, Scanner, and CLI is recorded per project in SQLite WAL (or scale-out PostgreSQL via `--database-url` and lossless `--migrate-to-postgres`), stamped with named actor attributions (`human`/`agent`/`browser`/`engine`), linked tasks, and an immutable `actions` audit ledger.
- **Bug-Hunting Workbench (`spidertron-desktop` & `spidertron` CLI):**
  - Searchable raw-byte HTTP History & artifact export
  - Live Intercept (pause, edit raw bytes, forward/drop)
  - Raw TCP/TLS Replay (Repeater) with manual or automatic `Content-Length`
  - Scope & ordered Match/Replace rules
  - Decoder / JWT / Hexdump chained pipeline workbench
  - Concurrent 4-mode Automate / Fuzzer (`Sniper`, `Battering Ram`, `Pitchfork`, `Cluster Bomb`)
  - Passive & scope-enforced Active Scanner
  - Tasks & Attribution Audit views
- **Reproducible Builds & Hardened Self-Updater:** Consistent `--version`/`--about` across all binaries, automated per-push CI, deterministic ustar release packaging, and zero-shell/zero-`sudo` certificate-verifying self-updates (`spidertron update`, `/api/update*`, and desktop About & Updates dialog).

## Phase 2+ Roadmap

Distributed `libp2p` node discovery & crawling, manually configured peering ACL tiers, sanitized scan artifact exchange (`nweb` datasets, endpoint graphs, findings), and Ethereum reputation / `scantoken` integration are queued for Phase 2+ now that the single-machine harness is packaged.

See [docs/UPDATES.md](https://github.com/pierce403/spidertron/blob/main/docs/UPDATES.md) and [FEATURES.md](https://github.com/pierce403/spidertron/blob/main/FEATURES.md) for full details.

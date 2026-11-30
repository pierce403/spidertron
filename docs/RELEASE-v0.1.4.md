# Spidertron v0.1.4 — Multi-OS Releases, Local-Core Workbench & Automatic Feature Releases

This release adds native builds, user-level installers, and built-in self-updates across **Linux**, **macOS**, and **Windows** (6 targets), along with the full local-core P0 exit gate and P1 daily testing workbench implemented since `v0.1.2`.

## Supported Targets

| Target | Archive | Installer |
|---|---|---|
| Linux x86_64 | `spidertron-linux-x86_64.tar.gz` | `install.sh` |
| Linux ARM64 | `spidertron-linux-aarch64.tar.gz` | `install.sh` |
| macOS Apple Silicon (`aarch64`) | `spidertron-macos-aarch64.tar.gz` | `install.sh` |
| macOS Intel (`x86_64`) | `spidertron-macos-x86_64.tar.gz` | `install.sh` |
| Windows x86_64 | `spidertron-windows-x86_64.zip` | `install.ps1` |
| Windows ARM64 | `spidertron-windows-aarch64.zip` | `install.ps1` |

Every release asset ships with a verified `.sha256` checksum and architecture-checked binaries (`spidertron`, `spidertrond`, `spidertron-desktop`).

## Highlights Since v0.1.2

- **Multi-OS Desktop, Node, CLI & Self-Updater (`PAR-30`):**
  - Native builds across Linux (`x86_64`, `aarch64`), macOS (`aarch64`, `x86_64`), and Windows (`x86_64`, `aarch64`) with `.ico`/`.icns` native icons, macOS `~/Applications/Spidertron.app` launcher, and Windows per-user Start Menu shortcut (`Spidertron.lnk`).
  - Pure-Rust hardened `.tar.gz` (POSIX ustar) and `.zip` built-in self-updater with atomic Unix swap and Windows rename-aside hot-upgrade.
  - Automatic 6-target GitHub Releases on new feature pushes to `main`.
- **Site Map, Quickscan & Branding:**
  - Hierarchical target Site Map (`Alt+0`, Control API, `spidertron sitemap`) and one-step domain/URL Quickscan (`spidertron quickscan <target>`) with expanded passive checks.
  - Updated Spidertron robot icon and graphite/orange/cyan palette across desktop, website, and social previews.
- **Local-Core P0 Exit Gate (`PAR-01`, `PAR-02`, `PAR-03`, `PAR-05`, `PAR-08`, `PAR-10`, `PAR-28`):**
  - Failure-complete raw-byte capture (interim 1xx, chunked trailers, bounded body limits).
  - Shared routing, DNS/SNI overrides, upstream HTTP/SOCKS5 proxies, TLS pass-through, mTLS, and multi-listener management.
  - Dual-leg HTTP/2 multiplexing, raw frames, trailers, `RST_STREAM`, and live SSE streaming.
  - Lossless byte-span Inspector, Smart Decode, and insertion/deletion-aware Comparer with volatile masking (`stable`).
  - Isolated sessions, cookie jars, environments, redacted secrets, single-flight refresh, and auth macros.
  - Lazy O(1) fuzzing, shared resource pools, live pool reassignment, cancellation, and restart recovery.
  - Scoped revocable SHA-256 API tokens, unforgeable `authenticated_principal` lineage, API version negotiation, `Idempotency-Key` deduplication, and sequenced event cursors with `resync_required`.
- **Daily Testing Workbench (`PAR-04`, `PAR-07`, `PAR-09`, `PAR-12`, `PAR-16`, `PAR-18`–`PAR-22`, `PAR-24`, `PAR-26`, `PAR-27`):**
  - Typed HTTPQL query engine, saved presets, `CapturePolicy`, and bounded intercept queues.
  - Replay collections, single-connection sequences, HTTP/1.1 last-byte sync, H2 burst, and lossless cURL import/export.
  - 13 payload sources, composable processors, `RecursiveGrep`, OpenAPI/Postman/GraphQL import, multi-identity authz matrices, local HTTP OAST callback correlator, RFC 6455 WebSocket reassembly & reconnectable replay, passive surface extraction & Soft-404 active discovery, Sequencer/JWT/SAML inspectors, manual findings/collections + redacted HTML/SARIF/JSON/CSV reports, declarative cycle-guarded workflows, sealed project archives + HAR 1.2 + XXE-safe Burp XML interchange, and `Ctrl+K` Command Palette.

## Install or Upgrade

### Linux & macOS

```bash
curl -fsSL https://spidertron.org/install.sh | bash
```

### Windows (PowerShell)

```powershell
irm https://spidertron.org/install.ps1 | iex
```

Or run `spidertron update` from an existing install (re-run the website installer if you also want updated desktop launcher icons). See [Updates and Build Identity](https://github.com/pierce403/spidertron/blob/main/docs/UPDATES.md) for checksum verification and auto-update opt-out details.

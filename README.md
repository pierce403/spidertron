<p align="center"><img src="site/assets/spidertron.svg" alt="Spidertron" width="128" height="128"></p>

# Spidertron

**An attack proxy for you and your agents.** A local-first, open-source attack proxy with raw-byte control, a desktop app, and a scriptable CLI. Keep requests, responses, and named activity together in one project.

- **Website:** https://spidertron.org (`site/`)
- **Repository:** https://github.com/pierce403/spidertron

> **Status:** The **Phase 1 local workbench baseline is available**: Rust daemon, HTTP/1.1 MITM proxy, interception, Replay, fuzzing, heuristic checks, static crawling, WebSocket frame inspection/injection, project storage, CLI, and Vue/Tauri desktop client. Transport fidelity, failure-complete capture, authenticated workflows, and full Burp/Caido capability coverage remain in progress or planned. See [FEATURES.md](FEATURES.md) for exact boundaries and acceptance criteria.

## Install (Linux x86_64, no sudo)

```bash
curl -fsSL https://spidertron.org/install.sh | bash
```

Installs `spidertron-desktop`, `spidertrond`, and `spidertron` into `~/.local/bin` after verifying the GitHub Release SHA-256 checksum. See [docs/UPDATES.md](docs/UPDATES.md) for the trust model, automatic update marker (`.spidertron-auto-update`), and opt-out controls (`--no-auto-update` / `SPIDERTRON_NO_AUTO_UPDATE=1`).

## Build from Source (Single Machine)

```bash
# 1. Run all Rust unit & loopback integration tests
cargo test --workspace

# 2. Build the Vue 3 + TypeScript UI (pnpm mandatory)
cd ui && pnpm install --frozen-lockfile && pnpm build && cd ..

# 3. Build the native Tauri v2 desktop app (embeds local spidertrond node by default)
cargo build --manifest-path src-tauri/Cargo.toml
./src-tauri/target/debug/spidertron-desktop

# Or run the local daemon & headless CLI directly:
cargo run -p spidertron-node --bin spidertrond
cargo run -p spidertron-cli --bin spidertron -- --token <TOKEN> status
```

## Vision

1. **Low-Level Attack Proxy Harness (Phase 1 — Single Machine):** Custom Rust MITM HTTP/HTTPS/WebSocket proxy, live Intercept, fast searchable raw-byte History, Repeater-grade Replay, Scope & Match/Replace, Decoder, Automate/Fuzzer, and Passive/Active scanning—controlled by a **Tauri + Vue.js + TypeScript** desktop app and headless CLI talking to a local Rust node by default.
2. **Distributed Scan-Data Economy (Phase 2+):** Hybrid `libp2p` network supporting open peer discovery/crawling alongside manually configured peering tiers, sharing scan data artifacts (HTTP traces, endpoint graphs, findings, `nweb` datasets) with Ethereum-based reputation and `scantoken` integration.

## Project Documentation

- [FEATURES.md](FEATURES.md) — Behavioral specifications, stability levels, and test criteria.
- [Competitive research](docs/COMPETITIVE-RESEARCH.md) — Dated Burp/Caido capability inventory, primary sources, implementation gaps, and roadmap mappings.
- [docs/UPDATES.md](docs/UPDATES.md) — Website installer, build identity, automatic update lifecycle, and security trust model.
- [docs/BRANDING.md](docs/BRANDING.md) — Primary icon, robotic mascot, palette, and reproducible asset exports.
- [AGENTS.md](AGENTS.md) — Collaboration guide, project bounds, and conventions for coding agents (lead dev agent: **Fabian**).
- [MEMORY.md](MEMORY.md) — Index to project charter, ADRs, notes, and dated logs.
- [SKILLS.md](SKILLS.md) — Catalog of reusable project procedures.

## License

Licensed under the [Apache License 2.0](LICENSE).

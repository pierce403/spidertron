# Spidertron

An open-source attack proxy harness and distributed scan-data node network—built so practitioners don't feel like they need to pay for Burp Suite or Caido.

- **Website:** https://spidertron.org (`site/`)
- **Repository:** https://github.com/pierce403/spidertron

> **Status:** Charter & architecture ratified; `spidertron.org` site ready. Starting **Phase 1** (single-machine local node + Tauri/Vue desktop client).

## Vision

1. **Low-Level Attack Proxy Harness (Phase 1 — Single Machine):** Custom Rust MITM HTTP/HTTPS/WebSocket proxy, live Intercept, fast searchable raw-byte History, Repeater-grade Replay, Scope & Match/Replace, Decoder, Automate/Fuzzer, and Passive/Active scanning—controlled by a **Tauri + Vue.js + TypeScript** desktop app and headless CLI talking to a local Rust node by default.
2. **Distributed Scan-Data Economy (Phase 2+):** Hybrid `libp2p` network supporting open peer discovery/crawling alongside manually configured peering tiers, sharing scan data artifacts (HTTP traces, endpoint graphs, findings, `nweb` datasets) with Ethereum-based reputation and `scantoken` integration.

## Project Documentation

- [FEATURES.md](FEATURES.md) — Behavioral specifications, stability levels, and test criteria.
- [AGENTS.md](AGENTS.md) — Collaboration guide, project bounds, and conventions for coding agents (lead dev agent: **Fabian**).
- [MEMORY.md](MEMORY.md) — Index to project charter, ADRs, notes, and dated logs.
- [SKILLS.md](SKILLS.md) — Catalog of reusable project procedures.

## License

Licensed under the [Apache License 2.0](LICENSE).

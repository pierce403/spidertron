# Spidertron Project Charter (Ratified 2026-11-29)

## North Star

Build an open-source (Apache 2.0) attack proxy harness and distributed scan-data node network so practitioners **don't feel like they need to pay for Burp Suite or Caido**.

First and foremost, Spidertron must be able to **find any bugs that Burp or Caido can find**, and provide **comfortable, fast, low-level control** for people experienced in using those tools.

## Fabian's Mandate

- **Lead Dev Agent:** Fabian (named after Adrian Tchaikovsky's *Children of Time*).
- **Primary Responsibility:** Guide development of Spidertron and enforce the bounds of its goals—stopping scope creep, premature complexity, or compromises to low-level proxy fidelity before they happen.

## Ratified Decisions

1. **Build vs. Wrap:** Build most of the core ourselves (custom Rust proxy, raw wire engine, storage, fuzzing/scanning harness, and node daemon).
2. **Tech Stack (Caido-inspired split):**
   - **Rust** for basically everything in the core/backend (proxy engine, storage, CLI, local node daemon, future `libp2p` & economy modules).
   - **TypeScript + Vue.js** for the graphical UX.
   - **Tauri v2** native desktop client controlling a **local node by default**.
3. **Phase 1 Scope (Current Milestone):**
   - **Single machine first** (e.g., Dean's laptop): local Rust node daemon (`spidertrond`) + Tauri/Vue desktop app + headless CLI.
   - Deliver real, comfortable Burp/Caido-grade bug-hunting capabilities locally before opening the distributed networking floodgates.
4. **Phase 2+ Network Model (Hybrid):**
   - `libp2p`-based network of nodes that can be **crawled/discovered** openly, combined with **manually configured peering arrangements** for special access levels / private trust tiers.
5. **Phase 2+ Scan Data Economy:**
   - Support **all scan data artifact types** (HTTP traces, endpoint/asset graphs, fingerprints, findings, and `nweb` nmap/masscan scan collections).
   - **Ethereum-based reputation** and **`scantoken`** (GST) integration for incentives and trust.

## Explicit Non-Goals & Guardrails

- **No premature Web3/P2P bloat during Phase 1:** Keep clean architectural seams (local node identity, versioned artifact schema), but don't stall single-machine proxy utility on smart contracts or live swarms.
- **No lossy HTTP abstractions on the proxy/replay path:** Practitioners need raw bytes, non-standard headers, exact framing control, and low-level ergonomics.
- **No SaaS lock-in, telemetry, or paywalled features:** 100% local-first Apache 2.0.
- **No enterprise GRC/compliance fluff:** Stay laser-focused on bug discovery, low-level security workflows, and cooperative scan intelligence.
- **No accidental target-data leakage:** Scope enforcement and explicit opt-in redaction before any artifact is ever published to peers.

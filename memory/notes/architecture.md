# Architecture Decision Record — ADR-001: Local-First Node + Raw-Byte Rust Core + Tauri/Vue Client

**Date:** 2026-11-29
**Status:** Accepted (Phase 1 baseline)

## Context

Spidertron has two closely linked ambitions:
1. Replace paid Burp Suite / Caido for real, low-level security testing on a single machine (Phase 1).
2. Evolve into a hybrid `libp2p` distributed network of nodes sharing diverse scan data (`nweb`, HTTP traces, graphs, findings) with Ethereum reputation and `scantoken` integration (Phase 2+).

## Decision

Adopt a **daemon + thin client** architecture (similar to Caido), where even a single-machine install runs a real local Spidertron node:

### Rust Cargo Workspace (`crates/`)
1. **`spidertron-core`**
   - Raw-byte-preserving HTTP/1.1 wire parser & serializer (`RawHttpRequest`, `RawHttpResponse` storing exact bytes alongside parsed headers/metadata).
   - Scope matcher, Match/Replace engine, codec/decoder utilities, and versioned content-addressed scan artifact types.
2. **`spidertron-proxy`**
   - Custom async Rust (`tokio`) TCP/TLS MITM proxy with locally generated Root CA and cached dynamic leaf certs (`rcgen` + `rustls` / `tokio-rustls`).
   - Intercept queue (pause/edit/forward/drop).
   - Raw Replay engine (raw TCP/TLS socket sender with optional `Content-Length` recalculation so parser differentials and malformed requests work faithfully).
   - Subsequent modules in Phase 1: WebSocket MITM/replay, Automate/Fuzzer (Intruder-class), Passive/Active Scanner + extensible workflow harness.
3. **`spidertron-store`**
   - Project-driven SQLite persistence (`rusqlite` bundled, WAL mode, `foreign_keys = ON`) behind a backend-agnostic `ProjectStore` trait.
   - **100% Request/Response Logging:** Every single request across Proxy, Intercept, Replay, Automate, Scanner, and CLI logs both raw outbound request bytes and raw inbound response bytes into `exchanges`.
   - **PostgreSQL-Compatible Schema:** Uses `SqlDialect::{Sqlite, Postgres}` (`TEXT` UUID PKs, `BIGINT`, `BLOB`/`BYTEA`, explicit FKs, zero `AUTOINCREMENT`/`ROWID` reliance) so a `PostgresStore` (`postgres://...`) backend plugs in seamlessly when datasets scale.
   - **Named Attribution & Task Linkage:** Built-in `tasks` table and `actions` audit ledger stamp `actor_name`, `actor_kind`, `source`, and `task_id` onto every request and control mutation (via `X-Spidertron-Actor`/`X-Spidertron-Task` headers and proxy-auth `Basic actor:task_id`).
4. **`spidertron-node` (`spidertrond`)**
   - Local daemon binding `127.0.0.1` by default.
   - Holds a local Ed25519 node identity and manages proxy listeners, store, active jobs, and localhost HTTP + WebSocket Control API (`axum`).
   - Exposes an internal `PeerLayer` boundary (no-op / local-only in Phase 1) so Phase 2 `libp2p` discovery, manual peering/ACLs, `nweb` sync, and Ethereum/`scantoken` hooks attach cleanly.
5. **`spidertron-cli` (`spidertron`)**
   - Headless CLI controller talking to `spidertrond` (or launching it) for terminal/scripted workflows.

### Graphical Client (`ui/` + `src-tauri/`)
- **`ui/`:** TypeScript + Vue 3 + Vite SPA communicating with `spidertrond` over localhost HTTP + WebSocket. Works directly in a browser during development and testing.
- **`src-tauri/`:** Tauri v2 desktop wrapper that manages/connects to the local `spidertrond` node by default and presents the Vue UI as a lightweight native desktop app.

## Why This Matters

- **Low-level fidelity:** Owning the Rust wire layer means we never fight `reqwest`/`hyper` header normalization when a researcher wants raw bytes in Intercept or Replay.
- **Smooth Phase 1 → Phase 2 transition:** Because "localhost" is already a `spidertron-node` with a node identity and structured artifact store, adding `libp2p` peering and scan-data exchange later requires zero rewrite of the proxy engine or Vue UI.
- **Fast iteration on Dean's laptop:** Even before installing Tauri Linux `-dev` packages (`libwebkit2gtk-4.1-dev`, `libgtk-3-dev`, etc.), `spidertrond` + `ui/` can be built, verified, and iterated immediately.

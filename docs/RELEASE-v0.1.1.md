# Spidertron v0.1.1 — Embedded Desktop UI & WebKitGTK CORS Fix

Bugfix release addressing desktop startup when installed via `https://spidertron.org/install.sh` (or direct GitHub Release tarball) and adding automated live Xvfb WebKitGTK end-to-end verification in CI and release builds.

## Fixes

- **Embedded desktop UI assets (`custom-protocol` enabled by default):** `src-tauri/Cargo.toml` now enables `tauri/custom-protocol` by default so `cargo build` / `cargo build --release` embeds `ui/dist` directly into `spidertron-desktop` instead of pointing WebKitGTK at `http://127.0.0.1:5173` (which caused `Could not connect to 127.0.0.1: Connection refused` when launched standalone).
- **WebKitGTK cross-origin `Authorization` preflight fix:** Switched `spidertron-node` Control API `CorsLayer` from wildcard `Access-Control-Allow-Headers: *` (which excludes `Authorization` per the WHATWG Fetch spec) to mirrored `AllowOrigin` / `AllowMethods` / `AllowHeaders`, plus explicit `OPTIONS` passthrough in `auth_middleware`, ensuring `tauri://localhost` → `http://127.0.0.1:<port>` authenticated requests and WebSockets work cleanly out of the box.
- **Live desktop E2E smoke tests in CI & Release:** Added automated `xvfb-run` desktop launch verification in both `.github/workflows/ci.yml` and `tools/release-smoke.py` asserting that `spidertron-desktop` starts its embedded `spidertrond` node, loads the embedded Vue UI, queries `get_node_connection` via Tauri IPC, authenticates `GET /api/status`, and connects to `/api/ws` before any release is published.

## Upgrading from v0.1.0

Existing installs created with `install.sh` will automatically pick up `v0.1.1` on launch (or run manually):

```bash
spidertron update
```

Or re-run the checksum-verifying installer:

```bash
curl -fsSL https://spidertron.org/install.sh | bash
```

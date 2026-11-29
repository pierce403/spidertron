# Spidertron Control API & Headless CLI Action Inventory (PAR-28)

This document is the authoritative contract for Spidertron's local Control API (`X-Spidertron-API-Version: 1`), headless CLI (`spidertron`), desktop/browser GUI, and planned external adapters (Typed SDK, MCP Server).

## Protocol & Reliability Contract

- **Version Negotiation**: Every Control API response includes `X-Spidertron-API-Version: 1`. Clients may send `X-Spidertron-API-Version: 1` (or `1.0`). Unsupported versions fail closed with `426 Upgrade Required`, typed error code `api_version_mismatch`, and `supported_versions: ["1"]`.
- **Binary Transport**: Endpoints carrying raw HTTP wire messages or WebSocket frames accept and emit lossless Base64 fields (`raw_request_base64`, `raw_response_base64`, `template_base64`, `payload_base64`, `raw_base64`) alongside diagnostic UTF-8 lossy views. Original captured wire bytes are never overwritten by parsed views (PAR-01/PAR-05).
- **Typed Error Envelope**: All `4xx`/`5xx` JSON responses return `{ "code": "<machine_code>", "error": "<human_message>" }`, including `unauthorized`, `token_revoked`, `token_expired`, `project_forbidden`, `insufficient_role`, `api_version_mismatch`, `idempotency_conflict`, `bad_request`, `not_found`, `conflict`, and `internal_error`.
- **Scoped Revocable Credentials & Attribution Lineage**:
  - Root token (`spidertrond --token`) authenticates as principal `root-admin` (`admin`, all projects).
  - Scoped credentials (`POST /api/tokens`, `spidertron tokens create`) support roles `read_only`, `request_gen`, and `admin`, optional `project_ids` isolation, optional TTL (`expires_at_ms` / `expires_in_secs`), and immediate revocation (`POST /api/tokens/{id}/revoke`, returning `401 token_revoked`).
  - Caller-supplied labels (`X-Spidertron-Actor`, `X-Spidertron-Actor-Kind`, `X-Spidertron-Task`) are retained as workflow attribution while the daemon stamps unforgeable `authenticated_principal`, `authenticated_role`, and `authenticated_token_id` onto every `ActionRecord` in the audit ledger.
- **Idempotency**: `POST /api/projects/{pid}/fuzz` and `POST /api/projects/{pid}/quickscan` honor `Idempotency-Key`. Identical retries return the original job record without duplicating work; reusing a key with different parameters returns `409 Conflict` (`idempotency_conflict`).
- **Sequenced Event Cursors & Reconnect Recovery**:
  - Every `NodeEvent` receives a monotonic `seq` and `timestamp_ms` inside a bounded ring buffer (`2048` events by default).
  - `GET /api/events?since=<seq>&limit=<n>` returns `{ latest_seq, oldest_available_seq, resync_required, events }` filtered strictly to projects authorized for the caller's credential.
  - `GET /api/ws?since=<seq>` replays all missed buffered events with `seq > since` before streaming live events. If `since` predates `oldest_available_seq` (or a slow client lags), the server emits `{ "type": "resync_required", "data": { ... } }` so clients refresh authoritative state deterministically.
- **Adapter Support Policy**: Native HTTP/WS Control API, CLI (`spidertron`), and Tauri/Vue GUI are live. Standalone Typed Client SDK and MCP Control Server adapters are **planned** (not yet shipped); unsupported adapters are documented explicitly below rather than implied.

## Complete Local-Core Action Matrix

| Domain | Action | Control API (`v1`) | Required Role | CLI (`spidertron`) | Desktop/Web GUI | Typed SDK / MCP |
|---|---|---|---|---|---|---|
| **Node & Health** | Health probe | `GET /api/health` | Public | — | Auto | Planned |
| **Node & Health** | Node status, version, principal & latest seq | `GET /api/status` | `read_only` | `status` | Header bar | Planned |
| **Node & Health** | Check / apply self-update | `GET /api/update`, `POST /api/update/check`, `POST /api/update/apply` | `read_only` / `admin` | `update [--check]` | About dialog | Planned |
| **Credentials** | List scoped API tokens | `GET /api/tokens` | Global `admin` | `tokens list` | — (CLI/API) | Planned |
| **Credentials** | Create scoped API token | `POST /api/tokens` | Global `admin` | `tokens create` | — (CLI/API) | Planned |
| **Credentials** | Revoke API token | `POST /api/tokens/{tid}/revoke` | Global `admin` | `tokens revoke` | — (CLI/API) | Planned |
| **Events** | Poll events from cursor | `GET /api/events?since=&limit=` | `read_only` (project-filtered) | `events --since` | — | Planned |
| **Events** | Live WS event stream + cursor replay | `GET /api/ws?since=` | `read_only` (project-filtered) | — (use `events`) | Auto cursor reconnect | Planned |
| **CA & Listeners** | Export / inspect Root CA | `GET /api/ca.pem`, `GET /api/ca.der`, `GET /api/ca/info` | `read_only` | `ca-export`, `ca info` | Scope & TLS tab | Planned |
| **CA & Listeners** | Import / rotate Root CA | `POST /api/ca/import`, `POST /api/ca/rotate` | Global `admin` | `ca rotate` | Scope & TLS tab | Planned |
| **CA & Listeners** | List / add / remove proxy listeners | `GET/POST /api/listeners`, `DELETE /api/listeners/{lid}` | Global `admin` | `listeners list\|add\|delete` | Scope & TLS tab | Planned |
| **Projects** | List visible projects | `GET /api/projects` | `read_only` (project-filtered) | `projects list` | Project switcher | Planned |
| **Projects** | Create / activate project | `POST /api/projects`, `POST /api/projects/active` | Global `admin` | `projects create\|use` | Project modal | Planned |
| **Tasks & Audit** | List / create / update / activate tasks | `GET/POST /api/projects/{pid}/tasks`, `PATCH .../tasks/{tid}`, `POST /api/tasks/active` | `read_only` / `request_gen` | `tasks list\|create\|use` | Tasks & Audit view | Planned |
| **Tasks & Audit** | Query attributed action audit ledger | `GET /api/projects/{pid}/actions` | `read_only` | `actions` | Tasks & Audit view | Planned |
| **History & Site Map** | Search/filter HTTP history | `GET /api/projects/{pid}/exchanges` | `read_only` | `history` | History view | Planned |
| **History & Site Map** | Fetch raw exchange / annotate / export artifact | `GET/PATCH /api/projects/{pid}/exchanges/{eid}`, `GET .../artifact` | `read_only` / `request_gen` | `show` | History detail | Planned |
| **History & Site Map** | Build live hierarchical Site Map & export graph | `GET /api/projects/{pid}/sitemap`, `GET .../sitemap/artifact` | `read_only` | `sitemap` | Site Map view | Planned |
| **WebSockets** | List frames / live inject frame | `GET .../ws-frames`, `POST .../ws-inject` | `read_only` / `request_gen` | `ws frames\|inject` | WebSockets view | Planned |
| **Intercept** | View / toggle intercept config | `GET /api/intercept`, `POST /api/intercept/config` | `read_only` / `request_gen` | `intercept status\|on\|off` | Intercept view | Planned |
| **Intercept** | List / forward / drop held items | `GET /api/projects/{pid}/intercept`, `POST .../{id}/forward\|drop` | `read_only` / `request_gen` | `intercept list\|forward\|drop` | Intercept view | Planned |
| **Replay** | One-shot raw request replay | `POST /api/projects/{pid}/replay/oneshot` | `request_gen` | `replay` | — | Planned |
| **Replay** | Persistent Replay sessions & entries | `GET/POST .../replay`, `PUT/DELETE .../replay/{sid}`, `POST .../send`, `GET .../entries` | `read_only` / `request_gen` | `replay-sessions list\|create\|send\|entries\|delete` | Replay view | Planned |
| **Scope & Rewrites** | Manage project scope rules | `GET/POST .../scope`, `DELETE .../scope/{rid}` | `read_only` / `admin` | `scope list\|add\|delete` | Scope view | Planned |
| **Scope & Rewrites** | Manage Match/Replace rewrite rules | `GET/POST .../rewrites`, `DELETE .../rewrites/{rid}` | `read_only` / `admin` | `rewrites list\|add\|delete` | Scope view | Planned |
| **Routing & TLS** | Manage project routing, DNS, pass-through & mTLS | `GET/PUT /api/projects/{pid}/routing` | `read_only` / `admin` | `route show\|set-json\|clear` | Scope & TLS tab | Planned |
| **Sessions & Secrets** | Manage sessions, cookie jars, env vars & macros | `GET/PUT /api/projects/{pid}/sessions/workspace` | `read_only` / `admin` | `sessions show\|set-json\|clear` | Sessions tab | Planned |
| **Resource Pools** | Manage shared pools & inspect live stats | `GET/PUT /api/projects/{pid}/pools`, `GET .../pools/stats` | `read_only` / `admin` | `pools show\|stats\|set-json\|clear` | Automate pool selector | Planned |
| **Automate / Fuzz** | Start / list / results / checkpoint / pause / resume / resume-interrupted / reassign pool / cancel | `GET/POST .../fuzz`, `GET .../results\|checkpoint`, `POST .../pause\|resume\|resume-interrupted\|pool\|cancel` | `read_only` / `request_gen` | `fuzz start\|list\|results\|checkpoint\|pause\|resume\|resume-interrupted\|reassign-pool\|cancel` | Automate view | Planned |
| **Quickscan** | Start / list / inspect / cancel auto-scope crawl | `GET/POST .../quickscan`, `GET .../{jid}`, `POST .../{jid}/cancel` | `read_only` / `request_gen` | `quickscan` | Site Map Quickscan bar | Planned |
| **Scanner & Findings** | Run active scan / list & triage findings | `POST .../scan/active`, `GET .../findings`, `PATCH .../findings/{fid}` | `read_only` / `request_gen` | `scan`, `findings list\|set-status` | Findings view | Planned |
| **Workbench Tools** | Decoder, Smart Decode, Re-encode, Span Inspector, Comparer | `POST /api/decoder/*`, `POST /api/inspector/*`, `POST /api/compare` | `request_gen` | `decode`, `inspect`, `compare` (offline + online) | Decoder / Inspector / Comparer views | Planned |

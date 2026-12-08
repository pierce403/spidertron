# Spidertron HTTPQL Reference (Grammar Version `1`, PAR-04)

Spidertron implements a deterministic, typed **HTTPQL-compatible query subset** shared identically across stored HTTP/WebSocket History fetches, live evaluation (`/api/projects/{pid}/query/eval`), saved query presets, ordered Capture Rules, and ordered Intercept Rules.

## Precedence & Grouping

1. `(...)` — Explicit grouping
2. `NOT` / `!` — Unary negation (highest operator precedence)
3. `AND` / `&&` — Logical conjunction
4. `OR` / `||` — Logical disjunction (lowest operator precedence)

## Predicate Forms

- **HTTPQL dotted form**: `field.op:value` or `field.op value` (e.g. `req.method.eq:"POST"`, `resp.code.gte:400`)
- **Symbolic comparator form**: `field == value`, `!=`, `>`, `>=`, `<`, `<=` (e.g. `resp.code >= 400 && resp.time > 100`)
- **Boolean shorthand**: `in_scope`, `has_error`, `is_ws`, `req.tls` (equivalent to `.eq:true`)
- **Full-text shorthand**: `"secret"` (case-insensitive substring across `host`, `path`, `query`, `note`, `tags`, `req.raw`, and `resp.raw`)

## Escaping, Case Rules, Lengths & Absent Fields

- **String literals**: Single (`'...'`) or double (`"..."`) quoted strings support `\"`, `\'`, `\\`, `\n`, `\r`, `\t` escapes.
- **Case sensitivity**: `eq`, `ne`, `cont`, `ncont`, `like`, `nlike` are ASCII case-insensitive; `regex` and `nregex` follow standard Rust `regex` semantics (use `(?i)` for case-insensitive regex).
- **Length & time units**: `req.len`, `resp.len`, and `ws.len` are measured in **raw wire bytes**; `resp.time` is measured in **milliseconds**.
- **Absent numeric fields**: When `resp.code` is absent (for example on a connection failure or dropped request), numeric comparisons (`resp.code.gte:200`, `resp.code.lt:500`, etc.) evaluate to `false`. Query failures explicitly with `has_error` or `state.eq:"failed"`.
- **Fail-closed diagnostics**: Unknown fields (`UnknownField`), wrong operator/value types (`TypeMismatch`), invalid regexes (`InvalidRegex`), and syntax errors (`SyntaxError`) return explicit error diagnostics with byte offsets rather than silently returning empty or broadened results.

## Supported Fields

### HTTP Exchanges

- **Strings**: `req.method`, `req.host`, `req.scheme`, `req.path`, `req.query`, `req.ext`, `req.raw`, `req.header`, `resp.content_type`, `resp.raw`, `resp.header`, `protocol` (alias `req.protocol`), `source`, `actor`, `actor_kind`, `actor_basis` (alias `attribution_basis`), `task`, `tag`, `note`, `state`, `failure_stage`
- **Integers**: `req.port`, `req.len`, `resp.code` (alias `resp.status`), `resp.len`, `resp.time` (alias `resp.roundtrip`), `seq`
- **Booleans**: `req.tls`, `in_scope`, `has_error`, `is_ws`

### WebSocket Frames

- **Strings**: `ws.direction`, `ws.raw`, `ws.actor`, `ws.task`
- **Integers**: `ws.opcode`, `ws.len`
- **Booleans**: `ws.masked`

## Supported Operators

- **String**: `eq`, `ne`, `cont`, `ncont`, `like` (SQL `%` and `_` wildcards), `nlike`, `regex`, `nregex`
- **Integer**: `eq`, `ne`, `gt`, `gte`, `lt`, `lte`
- **Boolean**: `eq`, `ne`

## Capture & Intercept Policy Separation

Capture exclusions (`CapturePolicy.capture_rules`, evaluated highest priority first) apply **only** to clean completed proxied responses so capture filters never hide TLS, connect, framing, or drop failures. Intercept rules (`CapturePolicy.intercept_rules`) and queue bounds (`max_intercept_queue`, `intercept_timeout_secs`, `queue_overflow_action`) are configured separately via `GET/PUT /api/projects/{pid}/capture` and `spidertron capture`.

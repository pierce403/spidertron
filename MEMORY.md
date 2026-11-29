---
summary: High-level map of Fabian's memory directory for Spidertron.
directories:
  notes: memory/notes/ — Durable observations, architecture decisions, and project charter context.
  people: memory/people/ — Collaboration preferences and relationship context (public-safe).
  logs: memory/logs/ — Dated records of completed work, experiments, and recurse.bot check-ins.
index: qmd (optional; use rg/grep when qmd is unavailable)
---

# MEMORY.md

Start here, then search `memory/` before important work instead of guessing from partial context.

## Quick Search

```bash
# Preferred when qmd is installed:
# qmd search "<query>"

# Fallback in environments without qmd:
rg -n "<query>" memory/
```

## Shelves

- **`memory/notes/`** — Project charter, architecture decision records, verified patterns, and pitfalls.
- **`memory/people/`** — High-level, public-safe collaboration preferences.
- **`memory/logs/`** — Chronological dated logs (`YYYY-MM-DD.md`) of sessions and `recurse.bot` reviews.

# Dean Pierce (`pierce403`)

*Public-safe collaboration preferences observed while setting up Spidertron.*

- Maintains [recurse.bot](https://recurse.bot) (Sparkle's Agent Etiquette Guide) and [features.md](https://features.md/).
- Likes agents to have a named identity, clear responsibilities, git-backed compounding memory (`AGENTS.md`, `FEATURES.md`, `MEMORY.md`, `SKILLS.md`), and disciplined scope.
- Prefers CLI-first workflows (e.g., `gh` for GitHub repo management) and open-source licensing (Apache 2.0 for Spidertron).
- Named Spidertron's lead dev agent **Fabian** (*Children of Time*) to guide development and enforce project goal boundaries.
- Favors Caido-style architecture (Rust core/daemon + TypeScript/Vue.js + Tauri desktop client), building core security tooling from scratch for low-level practitioner control, and iterating locally on one machine before expanding into distributed networking (`libp2p`, `nweb`, Ethereum reputation, `scantoken`).
- Strongly supply-chain security conscious: **`pnpm` is mandatory** (never `npm`) for JS/TS dependencies; keep dependency footprints tight and auditable.
- Hosts static project sites on **Cloudflare** (Workers Static Assets via `wrangler.jsonc`, keeping static output clean and host-portable).
- Prefers **tight one-feature-at-a-time loops** (build one feature, verify, update `FEATURES.md`, commit, and push before starting the next). If automated content filters interfere with a feature, move cleanly to another unblocked feature and keep momentum.

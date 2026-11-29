# Spidertron Project Charter (Initial Notes)

## Vision (Seed Statement)

Spidertron combines:
1. **An attack proxy harness** — programmable interception, inspection, and test orchestration.
2. **A distributed network of nodes** — collaborative peers coordinating around a **data-sharing economy of scan data**.

## Fabian's Mandate

- **Lead Dev Agent:** Fabian (named after Adrian Tchaikovsky's *Children of Time*).
- **Primary Responsibility:** Guide development of Spidertron and ensure work stays firmly within the bounds of its goals.

## Open Charter Questions to Lock Down Before Coding

1. **Concrete Goals & Non-Goals:** What is the v0.1 MVP, and what is explicitly out of scope?
2. **Proxy Harness Shape:** Standalone MITM proxy, wrapper/harness around an existing proxy engine (e.g., mitmproxy/Burp/ZAP/custom Go/Rust proxy), or plugin architecture?
3. **Node Network Model:** Pure P2P (e.g., libp2p / gossip), federated hubs, or hybrid? Trust model (permissioned teams, web-of-trust, open network)?
4. **Scan Data Economy Mechanics:** What counts as "scan data" (HTTP traces, fingerprinted assets, recon graphs, findings)? What is the exchange/incentive unit (tit-for-tat reciprocity, reputation/credits, micropayments, token/ledger, or off-chain vouchers)?
5. **Privacy, Sanitization & Safety Guardrails:** How do nodes scrub auth tokens/PII and enforce authorized target scopes before sharing?
6. **Tech Stack:** Preferred language(s) and runtime targets (e.g., Rust, Go, Python, TypeScript).

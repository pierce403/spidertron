# Spidertron - Features

> Living feature specification following the [features.md](https://features.md/) format.
> Stability values are strictly `stable`, `in-progress`, or `planned`.
>
> *Note: Initial entries below are high-level charter stubs to be refined once project goals, boundaries, and architecture are finalized.*

## Features

### Attack Proxy Harness
- **Stability**: planned
- **Description**: Core programmable attack proxy harness for intercepting, inspecting, replaying, and scripting traffic during authorized security testing.
- **Properties**:
  - Intercepts and logs target traffic in a structured, queryable format suitable for local analysis and downstream sharing
  - Exposes a repeatable CLI/scriptable harness interface for driving tests and plugins
  - Enforces explicit target scoping rules so out-of-scope traffic is never actively probed or leaked
- **Test Criteria**:
  - [ ] Proxy intercepts and forwards baseline HTTP/HTTPS traffic cleanly in a local test harness
  - [ ] Scope configuration blocks active actions against out-of-scope hosts
  - [ ] Captured artifacts serialize deterministically to the shared scan data schema

### Distributed Node Network
- **Stability**: planned
- **Description**: Peer-to-peer or federated network of Spidertron nodes that discover each other, coordinate tasks, and exchange signed messages reliably.
- **Properties**:
  - Each node holds a verifiable cryptographic identity
  - Nodes can join the network, advertise capabilities/datasets, and exchange messages without a mandatory single point of failure
  - Network communication protects integrity and authenticity of peer metadata and payloads
- **Test Criteria**:
  - [ ] Two or more local test nodes establish authenticated peer connections
  - [ ] Nodes advertise and discover available scan datasets across the test network
  - [ ] Tampered peer messages are rejected during verification

### Collaborative Scan Data Economy
- **Stability**: planned
- **Description**: Coordination and incentive layer enabling Spidertron nodes to publish, validate, request, and trade scan data across the network.
- **Properties**:
  - Scan artifacts carry provenance metadata (origin node, timestamp, scope/sanitization flags, integrity hash)
  - Nodes can query, exchange, and account for contributions according to the network's economic/reciprocity rules
  - Sensitive credentials or private operator data can be scrubbed/redacted prior to publication
- **Test Criteria**:
  - [ ] A node publishes a sanitized scan artifact with verifiable provenance metadata
  - [ ] A peer node discovers, retrieves, and validates the artifact's integrity and provenance
  - [ ] Economic/accounting state updates accurately after a completed data exchange

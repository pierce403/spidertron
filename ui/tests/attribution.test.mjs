import test from "node:test";
import assert from "node:assert/strict";
import { h } from "vue";
import { findNodes, mount, settle, textContent } from "./helpers.mjs";

globalThis.Document ??= class {};
globalThis.ShadowRoot ??= class {};
const { basisLabel, basisVerified, basisOf } = await import("../src/attribution.ts");
const { default: HistoryView } = await import("../src/components/HistoryView.vue");

test("attribution basis labels distinguish claims from verified identities", () => {
  assert.equal(basisLabel("agent_token"), "verified agent");
  assert.equal(basisLabel("proxy_credential"), "verified agent (proxy)");
  assert.equal(basisLabel("proxy_claim"), "claimed");
  assert.equal(basisLabel("unauthenticated"), "unauthenticated");
  // A daemon that predates the field sends none; an unknown value is not trusted.
  assert.equal(basisLabel(undefined), "unknown");
  assert.equal(basisOf("from-the-future"), "unknown");
  assert.equal(basisVerified("agent_token"), true);
  assert.equal(basisVerified("proxy_claim"), false);
  assert.equal(basisVerified("operator_claim"), false);
  assert.equal(basisVerified(undefined), false);
});

test("History shows how each row's actor was established", async () => {
  const row = (id, seq, actor, kind, basis) => ({
    id, project_id: "p", sequence_num: seq, created_at_ms: 0, method: "GET", scheme: "http", host: "h", port: 80,
    path: `/${id}`, query: "", status_code: 200, source: "proxy", actor_name: actor, actor_kind: kind,
    attribution_basis: basis, task_id: null, is_websocket: false, req_len: 0, resp_len: 0, duration_ms: 1, tags: [],
    notes: "",
  });
  const exchanges = [
    row("a", 3, "unattributed", "external", "unauthenticated"),
    row("b", 2, "daybreak", "agent", "proxy_claim"),
    row("c", 1, "daybreak", "agent", "proxy_credential"),
  ];
  const legacy = { ...row("d", 0, "browser", "browser", undefined) };
  delete legacy.attribution_basis;
  exchanges.push(legacy);
  const client = { get: async () => { throw new Error("no detail in this test"); } };
  const view = mount({ render: () => h(HistoryView, {
    client, projectId: "p", exchanges, tasks: [], selectedId: null, onSelect() {}, onNotify() {},
  }) });
  await settle();
  const tags = findNodes(view.root, el => typeof el.props?.["data-basis"] === "string");
  assert.deepEqual(tags.map(el => el.props["data-basis"]), ["unauthenticated", "proxy_claim", "proxy_credential", "unknown"]);
  assert.deepEqual(tags.map(el => textContent(el).trim()), ["unauthenticated", "claimed", "verified agent (proxy)", "unknown"]);
});

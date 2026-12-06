import test from "node:test";
import assert from "node:assert/strict";
import { h } from "vue";
import { findNodes, mount, settle, textContent } from "./helpers.mjs";

globalThis.Document ??= class {};
globalThis.ShadowRoot ??= class {};
globalThis.document ??= { activeElement: null };
const { default: ScannerView } = await import("../src/components/ScannerView.vue");

const finding = (id, severity, title, status, category, at) => ({
  id, project_id: "p", exchange_id: null, rule_id: `rule.${id}`, title, severity, category, confidence: "medium",
  description: "", evidence: "", remediation: "", status, actor_name: "scanner", actor_kind: "system", task_id: null,
  created_at_ms: at,
});

test("findings sort by column and filter by text, severity and status", async () => {
  const findings = [
    finding("a", "low", "Cookie flag", "open", "cookies", 1),
    finding("b", "high", "SQL differential", "confirmed", "injection", 2),
    finding("c", "medium", "Missing CSP", "open", "headers", 3),
    finding("d", "info", "Other project", "open", "headers", 4),
  ];
  findings[3].project_id = "other";
  const client = { get: async () => ({}), post: async () => ({}), patch: async () => ({}) };
  const view = mount({ render: () => h(ScannerView, { client, projectId: "p", findings }) });
  await settle();
  const titles = () => findNodes(view.root, el => el.type === "strong").map(textContent);
  const press = async (label) => {
    findNodes(view.root, el => el.type === "button" && textContent(el).trim().startsWith(label))[0].props.onClick();
    await settle();
  };
  const set = async (label, value) => {
    findNodes(view.root, el => el.props["aria-label"] === label)[0].props["onUpdate:modelValue"](value);
    await settle();
  };
  assert.deepEqual(titles(), ["Missing CSP", "SQL differential", "Cookie flag"], "newest first by default");
  await press("Sev");
  assert.deepEqual(titles(), ["SQL differential", "Missing CSP", "Cookie flag"], "severity ranks, not alphabet");
  await press("Sev");
  assert.deepEqual(titles(), ["Cookie flag", "Missing CSP", "SQL differential"]);
  await press("Title");
  assert.deepEqual(titles(), ["Cookie flag", "Missing CSP", "SQL differential"]);
  await set("Status", "open");
  assert.deepEqual(titles(), ["Cookie flag", "Missing CSP"]);
  await set("Filter text", "csp");
  assert.deepEqual(titles(), ["Missing CSP"]);
  assert.match(textContent(view.root), /1 of 3 shown/);
  await set("Filter text", "nothing-matches");
  assert.match(textContent(view.root), /No finding matches these filters/);
  await press("Clear");
  assert.equal(titles().length, 3);
  view.unmount();
});

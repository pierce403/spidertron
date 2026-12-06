import test from "node:test";
import assert from "node:assert/strict";
import { h, ref } from "vue";
import { findNodes, mount, settle } from "./helpers.mjs";

globalThis.Document ??= class {};
globalThis.ShadowRoot ??= class {};
const { default: HistoryView } = await import("../src/components/HistoryView.vue");

test("arrow, page, Home and End keys move the History selection", async () => {
  const exchanges = Array.from({ length: 30 }, (_, i) => ({
    id: `e${i}`, project_id: "p", sequence_num: 30 - i, created_at_ms: 0, method: "GET", scheme: "http", host: "h",
    port: 80, path: `/${i}`, query: "", status_code: 200, source: "proxy", actor_name: "a", actor_kind: "human",
    task_id: null, is_websocket: false, request_len: 0, response_len: 0, duration_ms: 1, tags: [], notes: "",
  }));
  const selected = ref(null);
  const client = { get: async () => { throw new Error("no detail in this test"); } };
  const view = mount({ render: () => h(HistoryView, {
    client, projectId: "p", exchanges, tasks: [], selectedId: selected.value,
    onSelect: (id) => { selected.value = id; }, onNotify() {},
  }) });
  await settle();
  const list = findNodes(view.root, el => el.props.tabindex === "0" && typeof el.props.onKeydown === "function")[0];
  const press = async (key, extra = {}) => {
    let prevented = false;
    list.props.onKeydown({ key, preventDefault() { prevented = true; }, ...extra });
    await settle();
    return prevented;
  };
  assert.equal(await press("ArrowDown"), true);
  assert.equal(selected.value, "e0", "first key selects the first entry");
  await press("ArrowDown"); await press("ArrowDown");
  assert.equal(selected.value, "e2");
  await press("ArrowUp");
  assert.equal(selected.value, "e1");
  await press("PageDown");
  assert.equal(selected.value, "e11");
  await press("End"); await press("ArrowDown");
  assert.equal(selected.value, "e29", "stops at the last entry");
  await press("Home"); await press("ArrowUp");
  assert.equal(selected.value, "e0", "stops at the first entry");
  assert.equal(await press("ArrowDown", { ctrlKey: true }), false, "modified keys are left alone");
  assert.equal(await press("a"), false);
  assert.equal(selected.value, "e0");
  view.unmount();
});

import assert from "node:assert/strict";
import test from "node:test";
import { findNodes, mount, textContent } from "./helpers.mjs";

const { default: AboutBuildInfo } = await import("../src/components/AboutBuildInfo.vue");
const build = {
  version: "1.2.3",
  revision: "0123456789".repeat(4),
  compiledUtc: "2026-12-01T01:02:03Z",
  nodeId: "abcdef01".repeat(8),
};

function renderRows(t, autoUpdateEnabled) {
  const { root, unmount } = mount(AboutBuildInfo, { ...build, autoUpdateEnabled });
  t.after(unmount);
  const lists = findNodes(root, (el) => el.type === "dl");
  assert.equal(lists.length, 1);
  return lists[0].children.filter((el) => el.type === "div").map((row) => {
    assert.deepEqual(row.children.map((el) => el.type), ["dt", "dd"]);
    return row.children.map(textContent);
  });
}

test("About pairs labels with complete values and omits unknown update preferences", (t) => {
  assert.deepEqual(renderRows(t, null), [
    ["Version", "v1.2.3"],
    ["Commit", build.revision],
    ["Built", build.compiledUtc],
    ["Node ID", build.nodeId],
  ]);
});

test("About distinguishes an explicitly disabled preference from an enabled one", (t) => {
  assert.deepEqual(renderRows(t, false).at(-1), ["Auto-update", "Disabled"]);
  assert.deepEqual(renderRows(t, true).at(-1), ["Auto-update", "Enabled"]);
});

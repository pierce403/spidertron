import test from "node:test";
import assert from "node:assert/strict";
import { h, ref } from "vue";
import { findNodes, mount, settle, textContent } from "./helpers.mjs";

const { default: LocalImagePreview } = await import("../src/components/LocalImagePreview.vue");

test("local preview fits by default, magnifies at native dimensions, and resets for a new image", async () => {
  const src = ref("blob:first");
  const view = mount({ render: () => h(LocalImagePreview, { src: src.value, key: src.value }) });
  const image = () => findNodes(view.root, el => el.type === "img")[0];
  const select = () => findNodes(view.root, el => el.type === "select")[0];
  const loaded = async (width, height) => {
    image().props.onLoad({ target: { naturalWidth: width, naturalHeight: height } });
    await settle();
  };
  assert.equal(select().props.disabled, true);
  await loaded(800, 600);
  assert.equal(select().props.disabled, false);
  assert.equal(image().props.style.maxWidth, "100%");
  assert.match(textContent(view.root), /800 × 600 px/);
  select().props.onChange({ target: { value: "200" } });
  await settle();
  assert.equal(image().props.style.width, "1600px");
  assert.equal(image().props.style.maxWidth, "none");
  select().props.onChange({ target: { value: "100" } });
  await settle();
  assert.equal(image().props.style.width, "800px");
  src.value = "blob:second";
  await settle();
  await loaded(400, 300);
  assert.equal(image().props.style.maxWidth, "100%");
  assert.match(textContent(view.root), /400 × 300 px/);
  const viewport = findNodes(view.root, el => el.props.role === "region")[0];
  assert.equal(viewport.props.tabindex, "0");
  view.unmount();
});

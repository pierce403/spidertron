import test from "node:test";
import assert from "node:assert/strict";
import { h } from "vue";
import { findNodes, mount, settle, textContent } from "./helpers.mjs";

globalThis.Document ??= class {};
globalThis.ShadowRoot ??= class {};
const { default: ArtifactView } = await import("../src/components/ArtifactView.vue");

function report(preview) {
  return {
    size: 12, detected: { kind: "png", mime: "image/png", description: "PNG image" },
    hashes: { sha256: "a", sha1: "b", md5: "c" }, entropy_bits_per_byte: 0,
    embedded_signatures: [], warnings: [], source: { kind: "exchange", exchange_id: "photo" },
    image: { format: "PNG", width: 2, height: 1, text: [], exif: [], thumbnails: [], warnings: [] },
    preview_image: preview,
  };
}

test("History image is previewed from the saved exchange bytes, then revoked", async () => {
  const imageBytes = Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]);
  const calls = [];
  const client = { post: async (path, body) => {
    calls.push({ path, body });
    return report({ mime: "image/png", data_base64: imageBytes.toString("base64") });
  } };
  const originalCreate = URL.createObjectURL;
  const originalRevoke = URL.revokeObjectURL;
  let created;
  let revoked;
  URL.createObjectURL = blob => { created = blob; return "blob:synthetic-image"; };
  URL.revokeObjectURL = url => { revoked = url; };
  try {
    const view = mount({ render: () => h(ArtifactView, {
      client, projectId: "project-a", seed: { exchangeId: "photo", label: "/photo.png" }, onNotify() {},
    }) });
    await settle();
    assert.equal(calls.length, 1);
    assert.equal(calls[0].path, "/api/projects/project-a/artifacts/inspect");
    assert.deepEqual(calls[0].body, { exchange_id: "photo", part: "response-body", preview_image: true });
    assert.deepEqual(Buffer.from(await created.arrayBuffer()), imageBytes);
    const image = findNodes(view.root, el => el.type === "img")[0];
    assert.equal(image.props.src, "blob:synthetic-image");
    view.unmount();
    assert.equal(revoked, "blob:synthetic-image");
  } finally {
    URL.createObjectURL = originalCreate;
    URL.revokeObjectURL = originalRevoke;
  }
});

test("an unavailable captured image shows the limit instead of a stale preview", async () => {
  const client = { post: async () => report({ error: "image exceeds the 8388608-byte preview limit" }) };
  const view = mount({ render: () => h(ArtifactView, {
    client, projectId: "project-a", seed: { exchangeId: "large", label: "/large.png" }, onNotify() {},
  }) });
  await settle();
  assert.equal(findNodes(view.root, el => el.type === "img").length, 0);
  assert.match(textContent(view.root), /image exceeds the 8388608-byte preview limit/);
  view.unmount();
});

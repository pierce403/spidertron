import test from "node:test";
import assert from "node:assert/strict";
import { h, ref } from "vue";
import { deferred, findNodes, mount, settle, textContent } from "./helpers.mjs";

globalThis.Document ??= class {};
globalThis.ShadowRoot ??= class {};
const { default: JwtReplayEditor } = await import("../src/components/JwtReplayEditor.vue");
const { default: HistoryView } = await import("../src/components/HistoryView.vue");

const header = Buffer.from('{"alg":"RS256","typ":"JWT"}').toString("base64url");
const payload = Buffer.from('{"data":{"email":"user@example.test"}}').toString("base64url");
const token = `${header}.${payload}.c2ln`;
const detail = {
  summary: {
    id: "source-jwt", project_id: "project-a", sequence_num: 7, scheme: "http", host: "127.0.0.1", port: 8080,
    method: "POST", path: "/login", query: "", http_version: "HTTP/1.1", status_code: 401,
    req_len: 300, resp_len: 40, duration_ms: 4, source: "proxy", actor_name: "operator", actor_kind: "human",
    attribution_basis: "operator_claim", task_id: null, parent_exchange_id: null, in_scope: true, intercepted: false,
    modified: false, is_websocket: false, tags: [], notes: "", error_text: "", attempt_state: "completed",
    failure_stage: "", transforms: [], truncated: false, created_at_ms: 0,
  },
  req_raw_base64: "", resp_raw_base64: "", req_original_raw_base64: "", resp_original_raw_base64: "",
  interim_responses_base64: [], req_text: `POST /login HTTP/1.1\r\nAuthorization: Bearer ${token}\r\n\r\n`,
  resp_text: "HTTP/1.1 401 Unauthorized\r\n\r\n", req_original_text: "", resp_original_text: "",
  interim_responses_text: [], req_headers: [{ name: "Authorization", value: `Bearer ${token}` }], resp_headers: [],
};

const find = (root, label) => findNodes(root, el => el.props["aria-label"] === label)[0];
const button = (root, label) => findNodes(root, el => el.type === "button" && textContent(el).trim() === label)[0];
async function set(root, label, value) {
  find(root, label).props["onUpdate:modelValue"](value);
  await settle();
}

test("captured JWT editor sends structured edits and exact key-file bytes without token in request payload", async () => {
  const calls = [];
  const replayed = [];
  const client = { post: async (path, body) => { calls.push({ path, body }); return { replay_exchange_id: "derived-jwt" }; } };
  const view = mount({ render: () => h(JwtReplayEditor, { client, projectId: "project-a", exchange: detail, onReplayed: id => replayed.push(id) }) });
  await settle();
  assert.match(textContent(view.root), /alg RS256/);
  assert.match(find(view.root, "JWT header JSON").value, /"typ": "JWT"/);
  assert.match(find(view.root, "JWT payload JSON").value, /user@example.test/);
  assert.ok(!textContent(view.root).includes(token), "compact token is not shown in editor metadata");

  await set(view.root, "JWT payload JSON", '{"data":{"email":"admin@example.test"}}');
  await set(view.root, "JWT signing mode", "HS256");
  const key = Buffer.from("-----BEGIN PUBLIC KEY-----\nfixture\n-----END PUBLIC KEY-----\n");
  find(view.root, "JWT signing key file").props.onChange({ target: { files: [new File([key], "public.pem")] } });
  button(view.root, "Forge & Replay").props.onClick();
  await new Promise(resolve => setImmediate(resolve));
  await settle();

  assert.equal(calls.length, 1);
  assert.equal(calls[0].path, "/api/projects/project-a/replay/jwt");
  assert.equal(calls[0].body.source_exchange_id, "source-jwt");
  assert.equal(calls[0].body.alg, "HS256");
  assert.equal(calls[0].body.header_json, undefined, "unchanged header remains byte-exact on the node");
  assert.deepEqual(JSON.parse(calls[0].body.payload_json), { data: { email: "admin@example.test" } });
  assert.deepEqual(Buffer.from(calls[0].body.key_base64, "base64"), key, "PEM final newline is part of the HMAC key");
  assert.ok(!JSON.stringify(calls[0].body).includes(token), "captured token never crosses the editor API request");
  assert.deepEqual(replayed, ["derived-jwt"]);
  view.unmount();
});

test("editor rejects malformed JSON and missing key, and hides a server error containing secret material", async () => {
  let calls = 0;
  const client = { post: async () => { calls++; throw new Error("secret key or edit value from upstream"); } };
  const view = mount({ render: () => h(JwtReplayEditor, { client, projectId: "project-a", exchange: detail }) });
  await settle();
  await set(view.root, "JWT payload JSON", "private-edit-value");
  button(view.root, "Forge & Replay").props.onClick();
  await settle();
  assert.equal(calls, 0);
  assert.match(textContent(view.root), /Payload must be a JSON object/);
  assert.ok(!textContent(view.root).includes("private-edit-value"));

  await set(view.root, "JWT payload JSON", '{"data":{"email":"admin@example.test"}}');
  await set(view.root, "JWT signing mode", "RS256");
  button(view.root, "Forge & Replay").props.onClick();
  await settle();
  assert.equal(calls, 0);
  assert.match(textContent(view.root), /Choose a signing key file/);

  await set(view.root, "JWT signing mode", "none");
  button(view.root, "Forge & Replay").props.onClick();
  await new Promise(resolve => setImmediate(resolve));
  await settle();
  assert.equal(calls, 1);
  assert.match(textContent(view.root), /JWT forge or Replay failed/);
  assert.ok(!textContent(view.root).includes("secret key or edit value"));
  view.unmount();
});

test("History opens the editor for a captured JWT and hands the recorded exchange ID to navigation", async () => {
  const replayed = [];
  const client = {
    get: async path => path.endsWith("/queries") ? [] : detail,
    post: async path => path.endsWith("/replay/jwt") ? { replay_exchange_id: "derived-jwt" } : {},
  };
  const view = mount({ render: () => h(HistoryView, {
    client, projectId: "project-a", exchanges: [detail.summary], tasks: [], selectedId: "source-jwt",
    onJwtReplayed: id => replayed.push(id), onNotify() {},
  }) });
  await settle();
  const action = button(view.root, "JWT editor");
  assert.equal(action.props.disabled, false);
  action.props.onClick();
  await settle();
  assert.match(textContent(view.root), /Captured JWT editor/);
  await set(view.root, "JWT signing mode", "none");
  button(view.root, "Forge & Replay").props.onClick();
  await new Promise(resolve => setImmediate(resolve));
  await settle();
  assert.deepEqual(replayed, ["derived-jwt"]);
  view.unmount();
});

test("a derived History exchange links back to the captured source", async () => {
  const selected = [];
  const derived = {
    ...detail,
    summary: { ...detail.summary, id: "derived-jwt", sequence_num: 8, parent_exchange_id: "source-jwt", source: "replay" },
  };
  const client = { get: async path => path.endsWith("/queries") ? [] : derived };
  const view = mount({ render: () => h(HistoryView, {
    client, projectId: "project-a", exchanges: [derived.summary], tasks: [], selectedId: "derived-jwt",
    onSelect: id => selected.push(id), onNotify() {},
  }) });
  await settle();
  assert.match(textContent(view.root), /Derived from/);
  button(view.root, "Exchange source-j").props.onClick();
  assert.deepEqual(selected, ["source-jwt"]);
  view.unmount();
});

test("History discards a source detail that arrives after its project changed", async () => {
  const oldDetail = deferred();
  const projectId = ref("project-a");
  const newDetail = {
    ...detail,
    summary: { ...detail.summary, project_id: "project-b", id: "new-source", sequence_num: 19 },
  };
  const client = {
    get: async path => {
      if (path.endsWith("/queries")) return [];
      if (path.includes("/project-a/")) return oldDetail.promise;
      return newDetail;
    },
  };
  const view = mount({ render: () => h(HistoryView, {
    client, projectId: projectId.value, exchanges: [newDetail.summary], tasks: [], selectedId: "new-source", onNotify() {},
  }) });
  await settle();
  projectId.value = "project-b";
  await settle();
  oldDetail.resolve(detail);
  await settle();
  assert.match(textContent(view.root), /Request #19/);
  assert.ok(!textContent(view.root).includes("Request #7"));
  view.unmount();
});

test("captured RSA key import keeps response bytes out of the API request and exposes only a saved name", async () => {
  const calls = [];
  const notices = [];
  const source = { ...detail, summary: { ...detail.summary, id: "key-source", sequence_num: 10 },
    resp_raw_base64: Buffer.from("HTTP/1.1 200 OK\r\n\r\n-----BEGIN PRIVATE KEY-----\nsecret\n-----END PRIVATE KEY-----").toString("base64"),
    resp_text: "HTTP/1.1 200 OK\r\n\r\n-----BEGIN PRIVATE KEY-----\nsecret\n-----END PRIVATE KEY-----" };
  const client = {
    get: async path => path.endsWith("/queries") ? [] : source,
    post: async (path, body) => { calls.push({ path, body }); return { name: "captured-rsa" }; },
  };
  const view = mount({ render: () => h(HistoryView, { client, projectId: "project-a", exchanges: [source.summary],
    tasks: [], selectedId: "key-source", onNotify: msg => notices.push(msg) }) });
  await settle();
  button(view.root, "Save RSA key…").props.onClick();
  await settle();
  await set(view.root, "Captured JWT key name", "captured-rsa");
  findNodes(view.root, el => el.type === "form" && textContent(el).includes("Save as project key"))[0].props.onSubmit({ preventDefault() {} });
  await new Promise(resolve => setImmediate(resolve));
  await settle();
  assert.equal(calls.length, 1);
  assert.equal(calls[0].path, "/api/projects/project-a/replay/jwt/keys/import");
  assert.deepEqual(calls[0].body, { source_exchange_id: "key-source", name: "captured-rsa" });
  assert.ok(!JSON.stringify(calls).includes("secret"));
  assert.match(notices.join(" "), /redacted project signing key/);
  view.unmount();
});

test("JWT editor signs with a redacted project key name without loading key bytes", async () => {
  const calls = [];
  const client = {
    get: async () => ({ environments: [{ id: "captured-jwt-signing-keys", vars: [{ key: "captured-rsa", value: "<REDACTED>", is_secret: true }] }] }),
    post: async (_path, body) => { calls.push(body); return { replay_exchange_id: "saved-key-result" }; },
  };
  const view = mount({ render: () => h(JwtReplayEditor, { client, projectId: "project-a", exchange: detail }) });
  await settle();
  await set(view.root, "Saved JWT signing key", "captured-rsa");
  button(view.root, "Forge & Replay").props.onClick();
  await new Promise(resolve => setImmediate(resolve));
  await settle();
  assert.equal(calls.length, 1);
  assert.equal(calls[0].key_name, "captured-rsa");
  assert.equal(calls[0].key_base64, undefined);
  assert.ok(!JSON.stringify(calls).includes("<REDACTED>"));
  view.unmount();
});

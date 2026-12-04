import test from "node:test";
import assert from "node:assert/strict";
import { h, reactive } from "vue";
import { deferred, FakeClock, findNodes, mount, settle, textContent } from "./helpers.mjs";

const { createCoalescedRefresh } = await import("../src/coalescedRefresh.ts");
const { default: SiteMapView } = await import("../src/components/SiteMapView.vue");
const { default: App } = await import("../src/App.vue");

test("10,000 live invalidations keep one timer and the first refresh deadline", async () => {
  const clock = new FakeClock();
  const calls = [];
  const refresh = createCoalescedRefresh(async () => { calls.push(clock.now); }, 350, assert.fail, clock);
  for (let i = 0; i < 10_000; i++) refresh.schedule();
  assert.equal(clock.timers.size, 1, "event volume must not create queued work per event");
  for (let i = 0; i < 3; i++) {
    await clock.tick(100);
    refresh.schedule();
  }
  await clock.tick(50);
  assert.deepEqual(calls, [350], "continuous traffic must not indefinitely postpone refresh");
  refresh.dispose();
});

test("slow refreshes never overlap and coalesce events into one follow-up", async () => {
  const clock = new FakeClock();
  const first = deferred();
  let calls = 0;
  let active = 0;
  let peak = 0;
  const refresh = createCoalescedRefresh(async () => {
    peak = Math.max(peak, ++active);
    if (++calls === 1) await first.promise;
    active--;
  }, 350, assert.fail, clock);
  refresh.schedule();
  await clock.tick(350);
  for (let i = 0; i < 10_000; i++) refresh.schedule();
  await clock.tick(3500);
  assert.equal(calls, 1);
  assert.equal(clock.timers.size, 0, "do not poll or spin while an API request is in flight");
  first.resolve();
  await settle();
  assert.equal(clock.timers.size, 1);
  await clock.tick(350);
  assert.equal(calls, 2);
  assert.equal(peak, 1);
  await clock.tick(3500);
  assert.equal(calls, 2, "completed burst must not leave a growing backlog");
  refresh.dispose();
});

test("manual refreshes share the queue, and failed refreshes do not wedge it", async () => {
  const clock = new FakeClock();
  const first = deferred();
  const errors = [];
  let calls = 0;
  const refresh = createCoalescedRefresh(async () => {
    if (++calls === 1) await first.promise;
  }, 350, (error) => errors.push(error), clock);
  const initial = refresh.flush();
  const next = refresh.flush();
  refresh.schedule();
  assert.equal(calls, 1);
  first.reject(new Error("synthetic API failure"));
  await Promise.all([initial, next]);
  assert.equal(calls, 2, "manual refresh while busy runs immediately after the current request");
  assert.equal(errors.length, 1);
  refresh.schedule();
  await clock.tick(350);
  assert.equal(calls, 3);
  refresh.dispose();
});

test("cancel and unmount discard queued work without restarting after an in-flight request", async () => {
  const clock = new FakeClock();
  const first = deferred();
  let calls = 0;
  const refresh = createCoalescedRefresh(async () => { calls++; await first.promise; }, 350, assert.fail, clock);
  refresh.schedule();
  refresh.cancel();
  await clock.tick(350);
  assert.equal(calls, 0);
  const active = refresh.flush();
  const queued = refresh.flush();
  refresh.dispose();
  await queued;
  first.resolve();
  await active;
  refresh.schedule();
  await refresh.flush();
  await clock.tick(3500);
  assert.equal(calls, 1);
  assert.equal(clock.timers.size, 0);
});

function siteMapFixture(t) {
  const clock = new FakeClock();
  const oldWindow = globalThis.window;
  const oldDocument = globalThis.Document;
  const oldShadowRoot = globalThis.ShadowRoot;
  globalThis.Document = class {};
  globalThis.ShadowRoot = class {};
  globalThis.window = { ...clock, setTimeout: clock.setTimeout, clearTimeout: clock.clearTimeout, addEventListener() {}, removeEventListener() {} };
  const requests = [];
  const notifications = [];
  const props = reactive({
    projectId: "project-a", refreshTick: 0, quickscanJobs: [], projectFindings: null,
    client: { get(path) { const response = deferred(); requests.push({ path, ...response }); return response.promise; } },
    onNotify: (msg) => notifications.push(msg),
  });
  const view = mount({ render: () => h(SiteMapView, props) });
  t.after(() => {
    view.unmount();
    globalThis.window = oldWindow;
    globalThis.Document = oldDocument;
    globalThis.ShadowRoot = oldShadowRoot;
  });
  return { clock, props, requests, notifications, ...view };
}

const emptyTree = (count = 0) => ({ total_hosts: 0, total_nodes: 0, total_exchanges: count, total_findings: 0, roots: [] });

function treeWithHosts(...hosts) {
  return {
    total_hosts: hosts.length, total_nodes: hosts.length, total_exchanges: hosts.length, total_findings: 0,
    roots: hosts.map((host) => ({
      id: `https://${host}:443/`, kind: "host", label: host, scheme: "https", host, port: 443, path: "/",
      in_scope: true, request_count: 1, methods: ["GET"], status_codes: [200], content_types: ["text/plain"],
      latest_exchange_id: null, latest_status_code: 200, latest_seen_ms: 0,
      finding_count: 0, max_severity: null, subtree_exchange_count: 1, subtree_finding_count: 0,
      subtree_max_severity: null, has_params: false, has_websockets: false, children: [],
    })),
  };
}

function exchangeFixture(id, host, response = `response-${id}`) {
  const req = `GET /${id} HTTP/1.1\r\nHost: ${host}\r\n\r\n`;
  const resp = `HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n${response}`;
  return {
    summary: {
      id, project_id: "project-a", sequence_num: 1, scheme: "https", host, port: 443,
      method: "GET", path: `/${id}`, query: "", http_version: "HTTP/1.1", status_code: 200,
      content_type: "text/plain", req_len: req.length, resp_len: resp.length, duration_ms: 1,
      source: "proxy", actor_name: "fixture", actor_kind: "human", task_id: null, parent_exchange_id: null,
      in_scope: true, intercepted: false, modified: false, is_websocket: false, tags: [], notes: "",
      error_text: "", attempt_state: "completed", failure_stage: "", transforms: [], truncated: false, created_at_ms: 0,
    },
    req_text: req, resp_text: resp,
    req_raw_base64: Buffer.from(req).toString("base64"), resp_raw_base64: Buffer.from(resp).toString("base64"),
    req_original_raw_base64: "", resp_original_raw_base64: "", interim_responses_base64: [],
    req_original_text: "", resp_original_text: "", interim_responses_text: [], req_headers: [], resp_headers: [],
  };
}

function hostRow(root, host) {
  const rows = findNodes(root, (el) => el.props.role === "treeitem" && textContent(el).includes(host));
  assert.equal(rows.length, 1);
  return rows[0];
}

test("Site Map opens the first host when its first child arrives and respects Collapse All", async (t) => {
  const f = siteMapFixture(t);
  const host = "local.fixture.test";
  f.requests[0].resolve(treeWithHosts(host));
  await settle();
  f.requests[1].resolve([]);
  f.requests[2].resolve([]);
  await settle();

  const populated = treeWithHosts(host);
  const root = populated.roots[0];
  root.children.push({ ...root, children: [], kind: "endpoint", id: root.id + "mapped",
    label: "mapped", path: "/mapped" });
  async function refresh() {
    const first = f.requests.length;
    f.props.refreshTick++;
    await settle();
    await f.clock.tick(350);
    f.requests[first].resolve(populated);
    await settle();
    f.requests[first + 1].resolve([]);
    f.requests[first + 2].resolve([]);
    await settle();
  }
  await refresh();
  const childRows = () => findNodes(f.root, el => el.props.role === "treeitem" && textContent(el).includes("mapped"));
  assert.equal(childRows().length, 1, "sitemap-only page should appear under its host");
  findNodes(f.root, el => el.type === "button" && textContent(el) === "Collapse All")[0].props.onClick();
  await refresh();
  assert.equal(childRows().length, 0, "an operator's collapse survives refresh");
});

test("shipped Site Map keeps the new branch when an old branch page arrives late", async (t) => {
  const f = siteMapFixture(t);
  f.requests[0].resolve(treeWithHosts("a.fixture.test", "b.fixture.test"));
  await settle();
  assert.equal(f.requests.length, 3, "initial tree selects A and requests its exchanges/findings");
  const oldPage = f.requests[1];
  const oldFindings = f.requests[2];
  assert.equal(new URL(oldPage.path, "http://fixture.test").searchParams.get("host_exact"), "a.fixture.test");

  void hostRow(f.root, "b.fixture.test").props.onClick();
  await settle();
  const current = exchangeFixture("branch-b-current", "b.fixture.test");
  assert.equal(new URL(f.requests[3].path, "http://fixture.test").searchParams.get("host_exact"), "b.fixture.test");
  f.requests[3].resolve([current.summary]);
  f.requests[4].resolve([]);
  await settle();
  assert.equal(f.requests[5].path, `/api/projects/project-a/exchanges/${current.summary.id}`);
  f.requests[5].resolve(current);
  await settle();

  oldPage.resolve([exchangeFixture("branch-a-stale", "a.fixture.test").summary]);
  oldFindings.resolve([]);
  await settle();
  assert.equal(f.requests.length, 6, "discarding the old page must not fetch its detail");
  assert.match(hostRow(f.root, "b.fixture.test").props.class, /selected/);
  assert.doesNotMatch(hostRow(f.root, "a.fixture.test").props.class, /selected/);
  assert.match(textContent(f.root), /response-branch-b-current/);
  assert.doesNotMatch(textContent(f.root), /branch-a-stale/);
  assert.deepEqual(f.notifications, []);
});

test("shipped Site Map rejects older pages and details even when the selected IDs match", async (t) => {
  const f = siteMapFixture(t);
  f.requests[0].resolve(treeWithHosts("a.fixture.test"));
  await settle();
  const oldPage = f.requests[1];
  const oldFindings = f.requests[2];

  // Selecting the same branch again must invalidate its earlier response too.
  void hostRow(f.root, "a.fixture.test").props.onClick();
  await settle();
  const current = exchangeFixture("same-exchange", "a.fixture.test", "fresh-detail-marker");
  f.requests[3].resolve([current.summary]);
  f.requests[4].resolve([]);
  await settle();
  const oldDetail = f.requests[5];
  const rows = findNodes(f.root, (el) => el.type === "tr" && typeof el.props.onClick === "function"
    && textContent(el).includes("/same-exchange"));
  assert.equal(rows.length, 1);
  void rows[0].props.onClick();
  await settle();
  assert.equal(f.requests[6].path, oldDetail.path, "both detail requests target the same exchange ID");
  f.requests[6].resolve(current);
  await settle();

  oldDetail.resolve(exchangeFixture("same-exchange", "a.fixture.test", "stale-detail-marker"));
  await settle();
  assert.match(textContent(f.root), /fresh-detail-marker/);
  assert.doesNotMatch(textContent(f.root), /stale-detail-marker/);

  oldPage.resolve([exchangeFixture("stale-page-marker", "a.fixture.test").summary]);
  oldFindings.resolve([]);
  await settle();
  assert.equal(f.requests.length, 7, "the same-node stale page must not replace rows or trigger another detail fetch");
  assert.match(textContent(f.root), /fresh-detail-marker/);
  assert.doesNotMatch(textContent(f.root), /stale-page-marker/);
  assert.match(hostRow(f.root, "a.fixture.test").props.class, /selected/);
  assert.deepEqual(f.notifications, []);
});

test("shipped Site Map refreshes during continuous traffic with one API request in flight", async (t) => {
  const f = siteMapFixture(t);
  assert.equal(f.requests.length, 1);
  f.requests[0].resolve(emptyTree());
  await settle();
  for (let i = 0; i < 8; i++) {
    f.props.refreshTick++;
    await settle();
    await f.clock.tick(100);
  }
  assert.equal(f.requests.length, 2, "the mounted component must refresh before traffic stops");
  for (let i = 0; i < 100; i++) { f.props.refreshTick++; await settle(); }
  await f.clock.tick(1000);
  assert.equal(f.requests.length, 2, "slow Site Map response must not accumulate parallel fetches");
  f.requests[1].resolve(emptyTree(17));
  await settle();
  await f.clock.tick(350);
  assert.equal(f.requests.length, 3, "one trailing refresh must catch updates received during the slow request");
  f.requests[2].resolve(emptyTree(18));
  await settle();
  assert.match(textContent(f.root), /18 reqs/);
  f.unmount();
  await f.clock.tick(1000);
  assert.equal(f.requests.length, 3);
});

test("shipped Site Map ignores stale project and filter responses", async (t) => {
  const f = siteMapFixture(t);
  f.props.projectId = "project-b";
  await settle();
  assert.equal(f.requests.length, 1, "project changes wait for the current request without overlap");
  f.requests[0].resolve(emptyTree(999));
  await settle();
  assert.doesNotMatch(textContent(f.root), /999 reqs/);
  assert.equal(f.requests.length, 2);
  assert.equal(f.requests[1].path, "/api/projects/project-b/sitemap");
  const input = findNodes(f.root, (el) => el.type === "input" && el.props.placeholder === "Filter host...")[0];
  input.props["onUpdate:modelValue"]("new.example");
  const form = findNodes(f.root, (el) => el.type === "form")[1];
  void form.props.onSubmit({ preventDefault() {} });
  // Submission queues work; do not await its completion while the fixture is held.
  f.requests[1].resolve(emptyTree(888));
  await settle();
  assert.doesNotMatch(textContent(f.root), /888 reqs/);
  assert.equal(f.requests.length, 3);
  assert.equal(f.requests[2].path, "/api/projects/project-b/sitemap?host=new.example");
  f.requests[2].resolve(emptyTree(21));
  await settle();
  assert.match(textContent(f.root), /21 reqs/);
});

test("shipped Site Map discards an in-flight failure and follow-up work on unmount", async (t) => {
  const f = siteMapFixture(t);
  f.props.refreshTick++;
  await settle();
  f.unmount();
  f.requests[0].reject(new Error("response after closing the view"));
  await settle();
  await f.clock.tick(1000);
  assert.equal(f.requests.length, 1);
  assert.equal(f.clock.timers.size, 0);
  assert.deepEqual(f.notifications, []);
});

function appFixture(t, extraResponse = () => undefined) {
  const clock = new FakeClock();
  const originals = Object.fromEntries(["window", "Document", "ShadowRoot", "localStorage", "WebSocket", "fetch"].map((key) => [key, globalThis[key]]));
  globalThis.Document = class {};
  globalThis.ShadowRoot = class {};
  globalThis.window = { location: { search: "" }, setTimeout: clock.setTimeout, clearTimeout: clock.clearTimeout, addEventListener() {}, removeEventListener() {} };
  globalThis.localStorage = { getItem: () => null, setItem() {} };
  let socket;
  globalThis.WebSocket = class { constructor() { socket = this; } close() {} };
  const requests = [];
  const response = (data) => ({ ok: true, headers: { get: () => "application/json" }, json: async () => data });
  globalThis.fetch = async (url) => {
    const path = new URL(url).pathname;
    if (path.endsWith("/exchanges")) {
      const pending = deferred();
      requests.push({ url, ...pending });
      return response(await pending.promise);
    }
    const extra = extraResponse(path);
    if (extra !== undefined) return response(await extra);
    if (path === "/api/status") return response({ version: "test", build_revision: "0000000", peer_layer: { mode: "local" } });
    if (path === "/api/projects") return response({ active_project_id: "project-a", projects: [{ id: "project-a", name: "Fixture" }] });
    if (path === "/api/update") return response(null);
    if (path.endsWith("/sessions/workspace")) return response({ sessions: [] });
    return response([]);
  };
  const view = mount(App);
  t.after(() => {
    view.unmount();
    for (const [key, value] of Object.entries(originals)) globalThis[key] = value;
  });
  return { view, clock, requests, get socket() { return socket; } };
}

test("completed job evidence survives a late running snapshot", async (t) => {
  const running = {
    id: "audited", project_id: "project-a", status: "running", operation: "selected_audit",
    audit_level: "passive", passive_responses_submitted: 0, passive_check_coverage: [],
    seed_url: "https://example.test/page", created_at_ms: 1,
  };
  const older = { ...running, id: "older", status: "completed", seed_url: "https://example.test/older" };
  const f = appFixture(t, path => {
    if (path.endsWith("/quickscan")) return [running, older];
    if (path.endsWith("/sitemap")) return emptyTree();
  });
  await settle();
  assert.equal(f.requests.length, 1);
  const done = { ...running, status: "completed", passive_responses_submitted: 1 };
  f.socket.onmessage({ data: JSON.stringify({ type: "quick_scan_updated", data: done }) });
  f.requests[0].resolve([]);
  await settle();
  const nav = findNodes(f.view.root, el => el.type === "button" && el.props.title?.includes("0. Site Map"))[0];
  nav.props.onClick();
  await settle();
  assert.match(textContent(f.view.root), /COMPLETED/);
  assert.match(textContent(f.view.root), /passive submissions 1/);
  assert.match(textContent(f.view.root), /example.test\/older/);
  assert.doesNotMatch(textContent(f.view.root), /Cancel job/);
});

test("shipped filtered History refreshes during event traffic and rejects superseded queries", async (t) => {
  const f = appFixture(t);
  const { view, clock, requests } = f;
  await settle();
  assert.equal(requests.length, 1);
  requests[0].resolve([]);
  await settle();
  const input = findNodes(view.root, (el) => el.props.placeholder === "Search raw req/resp...")[0];
  const form = findNodes(view.root, (el) => el.type === "form")[0];
  input.props["onUpdate:modelValue"]("old-filter");
  void form.props.onSubmit({ preventDefault() {} });
  await settle();
  requests[1].resolve([]);
  await settle();
  for (let i = 0; i < 8; i++) {
    f.socket.onmessage({ data: JSON.stringify({ type: "exchange_recorded", data: { project_id: "project-a" } }) });
    await clock.tick(100);
  }
  assert.equal(requests.length, 3, "actual History event handler must refresh during continuous traffic");
  input.props["onUpdate:modelValue"]("new-filter");
  void form.props.onSubmit({ preventDefault() {} });
  await settle();
  assert.equal(requests.length, 3, "new filter waits for the current request without overlap");
  const summary = (id) => ({ id, project_id: "project-a", sequence_num: 1, method: "GET", host: "fixture.test", path: `/${id}`, query: "", status_code: 200, content_type: "text/plain", actor_name: "test", source: "proxy", tags: [], notes: "" });
  requests[2].resolve([summary("stale-result")]);
  await settle();
  assert.doesNotMatch(textContent(view.root), /stale-result/);
  assert.equal(requests.length, 4);
  assert.equal(new URL(requests[3].url).searchParams.get("search"), "new-filter");
  requests[3].resolve([summary("fresh-result")]);
  await settle();
  assert.match(textContent(view.root), /fresh-result/);
});

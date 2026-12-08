<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref, watch } from "vue";
import { SpidertronClient } from "../api";
import type { BrowserActionEntry, BrowserNetworkEntry, BrowserSessionSummary } from "../types";

// Project-bound headless browser sessions on the node (R2). Agents usually drive them; the
// operator watches their screenshots, actions and requests here, and can close any of them.
// Every request a session sends is a normal exchange in History.

const props = defineProps<{
  client: SpidertronClient;
  projectId: string;
}>();

const emit = defineEmits<{
  (e: "notify", msg: string): void;
  (e: "open-exchange", exchangeId: string): void;
}>();

const sessions = ref<BrowserSessionSummary[]>([]);
const maxSessions = ref(4);
const selectedId = ref<string | null>(null);
const actions = ref<BrowserActionEntry[]>([]);
const network = ref<BrowserNetworkEntry[]>([]);
const screenshot = ref<string | null>(null);
const screenshotAt = ref<number | null>(null);
const loadError = ref("");
const busy = ref(false);
const newUrl = ref("");
const newAllowScript = ref(false);
const networkFilter = ref<"all" | "sent" | "blocked" | "failed">("all");

const base = computed(() => `/api/projects/${encodeURIComponent(props.projectId)}/browser/sessions`);
const selected = computed(() => sessions.value.find((s) => s.id === selectedId.value) ?? null);
const live = computed(() => selected.value?.state === "live");
const shownNetwork = computed(() =>
  [...network.value].reverse().filter((n) => networkFilter.value === "all" || n.status === networkFilter.value),
);
const actionOps = computed(() => {
  const map = new Map<string, string>();
  for (const a of actions.value) map.set(a.action_id, a.op);
  return map;
});

function fmtTime(ms: number | null | undefined) {
  return ms ? new Date(ms).toLocaleTimeString() : "";
}

async function refreshList() {
  if (!props.projectId) return;
  try {
    const res = await props.client.get<{ sessions: BrowserSessionSummary[]; max_sessions: number }>(base.value);
    sessions.value = res.sessions;
    maxSessions.value = res.max_sessions;
    loadError.value = "";
    if (selectedId.value && !res.sessions.some((s) => s.id === selectedId.value)) selectedId.value = null;
    if (!selectedId.value && res.sessions.length) selectedId.value = res.sessions[0].id;
  } catch (err) {
    loadError.value = String(err);
  }
}

async function refreshSelected() {
  const s = selected.value;
  if (!s || s.state !== "live") return;
  const path = `${base.value}/${encodeURIComponent(s.id)}`;
  try {
    const [a, n] = await Promise.all([
      props.client.get<{ actions: BrowserActionEntry[] }>(`${path}/actions`),
      props.client.get<{ entries: BrowserNetworkEntry[] }>(`${path}/network`),
    ]);
    actions.value = a.actions;
    network.value = n.entries;
    if (s.has_screenshot && s.screenshot_at_ms !== screenshotAt.value) {
      const shot = await props.client.get<{ png_base64: string; captured_at_ms: number }>(`${path}/screenshot`);
      screenshot.value = shot.png_base64;
      screenshotAt.value = shot.captured_at_ms;
    }
  } catch (err) {
    loadError.value = String(err);
  }
}

async function refresh() {
  await refreshList();
  await refreshSelected();
}

async function capture() {
  const s = selected.value;
  if (!s) return;
  busy.value = true;
  try {
    const shot = await props.client.post<{ png_base64: string; captured_at_ms: number }>(
      `${base.value}/${encodeURIComponent(s.id)}/screenshot`, {},
    );
    screenshot.value = shot.png_base64;
    screenshotAt.value = shot.captured_at_ms;
    await refresh();
  } catch (err) {
    emit("notify", `Screenshot failed: ${String(err)}`);
  } finally {
    busy.value = false;
  }
}

async function closeSession(id: string) {
  busy.value = true;
  try {
    await props.client.post(`${base.value}/${encodeURIComponent(id)}/close`, {});
    emit("notify", "Browser session closed");
    await refresh();
  } catch (err) {
    emit("notify", `Close failed: ${String(err)}`);
  } finally {
    busy.value = false;
  }
}

async function createSession() {
  busy.value = true;
  try {
    const res = await props.client.post<{ session: BrowserSessionSummary; navigation_error?: { error: string } }>(base.value, {
      start_url: newUrl.value.trim() || undefined,
      allow_script: newAllowScript.value,
    });
    selectedId.value = res.session.id;
    if (res.navigation_error) emit("notify", `Session started; navigation failed: ${res.navigation_error.error}`);
    await refresh();
  } catch (err) {
    emit("notify", `Could not start a browser session: ${String(err)}`);
  } finally {
    busy.value = false;
  }
}

watch(selectedId, () => {
  actions.value = [];
  network.value = [];
  screenshot.value = null;
  screenshotAt.value = null;
  void refreshSelected();
});
watch(() => props.projectId, () => {
  selectedId.value = null;
  void refresh();
});

let timer: number | undefined;
onMounted(() => {
  void refresh();
  timer = window.setInterval(() => void refresh(), 3000);
});
onUnmounted(() => window.clearInterval(timer));
</script>

<template>
  <div class="toolbar" style="flex-wrap: wrap">
    <label class="mono muted">Start URL
      <input v-model="newUrl" class="input mono" style="width: 320px" placeholder="http://target.test/ (must be in Include scope)" spellcheck="false" />
    </label>
    <label class="check-label" title="Allow JavaScript evaluation in this session"><input v-model="newAllowScript" type="checkbox" /> Allow script</label>
    <button type="button" class="btn btn-primary" :disabled="busy || sessions.filter((s) => s.state === 'live').length >= maxSessions" @click="createSession">
      New headless session
    </button>
    <span style="flex: 1"></span>
    <span class="muted">{{ sessions.filter((s) => s.state === "live").length }} live · at most {{ maxSessions }} per node</span>
    <button type="button" class="btn" @click="refresh">Refresh</button>
  </div>

  <div class="split-h">
    <section class="panel" style="max-width: 360px">
      <div class="panel-head"><span>Sessions</span></div>
      <div class="table-wrap">
        <table class="grid" aria-label="Browser sessions">
          <thead><tr><th>Session</th><th>State</th><th>Requests</th></tr></thead>
          <tbody>
            <tr
              v-for="s in sessions"
              :key="s.id"
              :class="{ selected: s.id === selectedId }"
              tabindex="0"
              style="cursor: pointer"
              @click="selectedId = s.id"
              @keydown.enter="selectedId = s.id"
            >
              <td>
                <strong>{{ s.name }}</strong>
                <div class="muted mono" style="font-size: 11px">{{ s.owner.actor_name }} · {{ s.url }}</div>
              </td>
              <td>
                <span class="pill" :class="{ warn: s.state !== 'live' }">{{ s.state }}</span>
                <span v-if="s.pending_dialog" class="pill warn">dialog</span>
              </td>
              <td class="mono">{{ s.requests_sent }} / {{ s.requests_blocked }} blocked</td>
            </tr>
            <tr v-if="!sessions.length"><td colspan="3" class="empty-state">{{ loadError || "No browser sessions in this project." }}</td></tr>
          </tbody>
        </table>
      </div>
    </section>

    <section v-if="selected" class="panel">
      <div class="panel-head">
        <span>{{ selected.name }} <span class="muted mono">{{ selected.id }}</span></span>
        <span>
          <button type="button" class="btn" :disabled="busy || !live" @click="capture">Refresh screenshot</button>
          <button type="button" class="btn btn-danger" :disabled="busy || !live" @click="closeSession(selected.id)">Close session</button>
        </span>
      </div>
      <div class="panel-body mono" style="font-size: 12px">
        <div>{{ selected.title || "(untitled)" }} — {{ selected.url }}</div>
        <div class="muted">
          owner {{ selected.owner.actor_name }} ({{ selected.owner.actor_kind }}) · budget {{ selected.requests_used }}/{{ selected.max_requests }}
          · idle timeout {{ selected.idle_timeout_secs }}s · last activity {{ fmtTime(selected.last_activity_ms) }}
          <span v-if="selected.allow_script"> · script allowed</span>
          <span v-if="selected.authenticators.length"> · {{ selected.authenticators.length }} virtual authenticator(s)</span>
        </div>
        <div v-if="Object.keys(selected.blocked_by_reason).length" class="muted">
          blocked: <span v-for="(n, reason) in selected.blocked_by_reason" :key="reason">{{ reason }} {{ n }} </span>
        </div>
        <div v-if="selected.pending_dialog" class="pill warn">Open {{ selected.pending_dialog.kind }}: {{ selected.pending_dialog.message }}</div>
        <div v-if="selected.close_reason" class="muted">closed: {{ selected.close_reason }}</div>
        <div v-if="selected.crashed" class="muted">browser stopped: {{ selected.crashed }}</div>
      </div>
      <div class="panel-body">
        <img
          v-if="screenshot"
          :src="`data:image/png;base64,${screenshot}`"
          :alt="`Screenshot of ${selected.url}`"
          style="max-width: 100%; border: 1px solid var(--border, #444)"
        />
        <p v-else class="muted">No screenshot yet. Refresh screenshot captures one.</p>
        <div v-if="screenshotAt" class="muted mono" style="font-size: 11px">captured {{ fmtTime(screenshotAt) }}</div>
      </div>

      <div class="panel-head"><span>Actions ({{ actions.length }})</span></div>
      <div class="table-wrap" style="max-height: 220px">
        <table class="grid" aria-label="Browser session actions">
          <thead><tr><th>Time</th><th>Action</th><th>Actor</th><th>Result</th></tr></thead>
          <tbody>
            <tr v-for="a in [...actions].reverse()" :key="a.action_id">
              <td class="mono">{{ fmtTime(a.started_at_ms) }}</td>
              <td>{{ a.summary }}</td>
              <td class="mono">{{ a.actor_name }}<span class="muted"> ({{ a.attribution_basis }})</span></td>
              <td>
                <span v-if="a.ok === false" class="pill warn" :title="a.error">failed</span>
                <span v-else-if="a.ok" class="muted">ok</span>
                <span v-else class="muted">running</span>
              </td>
            </tr>
          </tbody>
        </table>
      </div>

      <div class="panel-head">
        <span>Network ({{ network.length }})</span>
        <select v-model="networkFilter" class="input" aria-label="Filter requests">
          <option value="all">all</option>
          <option value="sent">sent</option>
          <option value="blocked">blocked</option>
          <option value="failed">failed</option>
        </select>
      </div>
      <div class="table-wrap" style="max-height: 300px">
        <table class="grid" aria-label="Browser session requests">
          <thead><tr><th>#</th><th>Method</th><th>URL</th><th>Result</th><th>Action</th></tr></thead>
          <tbody>
            <tr v-for="n in shownNetwork" :key="n.seq">
              <td class="mono">{{ n.seq }}</td>
              <td class="mono">{{ n.method }}</td>
              <td class="mono" style="word-break: break-all">{{ n.url }}</td>
              <td class="mono">
                <button
                  v-if="n.exchange_id"
                  type="button"
                  class="btn"
                  :title="`Open exchange ${n.exchange_id} in History`"
                  @click="emit('open-exchange', n.exchange_id)"
                >{{ n.status_code ?? n.status }}</button>
                <span v-else :class="{ pill: true, warn: n.status !== 'sent' }" :title="n.reason">{{ n.status }}{{ n.reason ? `: ${n.reason}` : "" }}</span>
              </td>
              <td class="mono muted">{{ actionOps.get(n.action_id) ?? "" }}</td>
            </tr>
            <tr v-if="!shownNetwork.length"><td colspan="5" class="empty-state">No requests.</td></tr>
          </tbody>
        </table>
      </div>
    </section>
  </div>
</template>

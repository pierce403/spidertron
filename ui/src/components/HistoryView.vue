<script setup lang="ts">
import { computed, nextTick, ref, watch } from "vue";
import { base64ToHexdump, formatTime, SpidertronClient } from "../api";
import type { ArtifactSeed, ComparerSeed, ExchangeDetail, ExchangeSummary, SseReport, TaskRecord } from "../types";
import MessageInspectorPanel from "./MessageInspectorPanel.vue";
import JwtReplayEditor from "./JwtReplayEditor.vue";
import { basisDescription, basisLabel, basisVerified } from "../attribution";

const props = defineProps<{
  client: SpidertronClient;
  projectId: string;
  exchanges: ExchangeSummary[];
  tasks: TaskRecord[];
  selectedId: string | null;
}>();

const emit = defineEmits<{
  (e: "select", id: string): void;
  (e: "refresh", query: Record<string, string>): void;
  (e: "send-to-replay", detail: ExchangeDetail): void;
  (e: "send-to-automate", detail: ExchangeDetail): void;
  (e: "send-to-comparer", slot: "left" | "right", seed: ComparerSeed): void;
  (e: "send-to-artifacts", seed: ArtifactSeed): void;
  (e: "jwt-replayed", exchangeId: string): void;
  (e: "run-active-scan", exchangeId: string, allowStateChanging: boolean): void;
  (e: "notify", msg: string): void;
}>();

// Keyboard navigation of the entry list: arrows step, Page keys jump ten, Home and End go
// to the first and last loaded entry.
const historyList = ref<HTMLElement | null>(null);
function selectRow(id: string) {
  emit("select", id);
  historyList.value?.focus?.({ preventScroll: true });
}
function onListKeydown(event: KeyboardEvent) {
  if (event.ctrlKey || event.metaKey || event.altKey) return;
  const rows = props.exchanges;
  if (!rows.length) return;
  const current = rows.findIndex(ex => ex.id === props.selectedId);
  const last = rows.length - 1;
  let next: number;
  switch (event.key) {
    case "ArrowDown": next = current < 0 ? 0 : current + 1; break;
    case "ArrowUp": next = current < 0 ? 0 : current - 1; break;
    case "PageDown": next = current + 10; break;
    case "PageUp": next = current - 10; break;
    case "Home": next = 0; break;
    case "End": next = last; break;
    default: return;
  }
  event.preventDefault();
  next = Math.max(0, Math.min(last, next));
  if (next === current) return;
  const id = rows[next].id;
  emit("select", id);
  nextTick(() => {
    const row = Array.from(historyList.value?.querySelectorAll?.("tr[data-exchange]") ?? [])
      .find(el => (el as HTMLElement).dataset.exchange === id);
    row?.scrollIntoView({ block: "nearest" });
  });
}


const filterHost = ref("");
const filterMethod = ref("");
const filterSearch = ref("");
const filterHttpql = ref("");
const filterActor = ref("");
const filterBasis = ref("");
const filterSource = ref("");
const filterTask = ref("");
const filterRegex = ref(false);
const filterInScope = ref(false);
const filterWsOnly = ref(false);
const savedQueries = ref<{ id: string; name: string; query: string }[]>([]);
const httpqlError = ref("");

const detail = ref<ExchangeDetail | null>(null);
const jwtEditorOpen = ref(false);
const jwtKeyImportOpen = ref(false);
const jwtKeyName = ref("");
const savingJwtKey = ref(false);
const hasBearerJwt = computed(() => detail.value?.summary.http_version === "HTTP/1.1"
  && !detail.value.summary.truncated
  && !detail.value.summary.is_websocket
  && detail.value.req_headers.filter(h => h.name.toLowerCase() === "authorization").length === 1
  && /^Bearer[ \t]+[^ \t]+/i.test(detail.value.req_headers.find(h => h.name.toLowerCase() === "authorization")?.value ?? ""));
const auditPostForms = ref(false);
const reqTab = ref<"raw" | "original" | "inspector" | "headers" | "hex">("raw");
const respTab = ref<"raw" | "original" | "interim" | "inspector" | "headers" | "hex" | "events">("raw");
const notesDraft = ref("");
const tagsDraft = ref("");
const artifactPreview = ref("");
const sseReport = ref<SseReport | null>(null);
const sseError = ref("");

const isEventStream = computed(() => (detail.value?.summary.content_type ?? "").toLowerCase().includes("text/event-stream"));

/** Server-sent events of the selected response, interpreted by the node. */
async function showEvents() {
  respTab.value = "events";
  artifactPreview.value = "";
  if (!detail.value || sseReport.value?.exchange_id === detail.value.summary.id) return;
  sseError.value = "";
  try {
    sseReport.value = await props.client.get<SseReport>(
      `/api/projects/${props.projectId}/exchanges/${detail.value.summary.id}/sse`
    );
  } catch (err) {
    sseReport.value = null;
    sseError.value = String(err);
  }
}

const taskTitleMap = computed(() => {
  const m = new Map<string, string>();
  for (const t of props.tasks) m.set(t.id, t.title);
  return m;
});

function statusClass(code: number | null): string {
  if (!code) return "muted";
  if (code < 300) return "status-2xx";
  if (code < 400) return "status-3xx";
  if (code < 500) return "status-4xx";
  return "status-5xx";
}

async function loadSavedQueries() {
  if (!props.projectId) return;
  try {
    savedQueries.value = await props.client.get<{ id: string; name: string; query: string }[]>(
      `/api/projects/${props.projectId}/queries`
    );
  } catch {
    savedQueries.value = [];
  }
}

async function saveCurrentPreset() {
  const q = filterHttpql.value.trim();
  if (!q) return;
  const name = window.prompt("Name for saved HTTPQL preset:", q.slice(0, 32));
  if (!name?.trim()) return;
  try {
    await props.client.post(`/api/projects/${props.projectId}/queries`, {
      name: name.trim(),
      query: q,
      target: "http",
    });
    await loadSavedQueries();
    emit("notify", `Saved HTTPQL preset '${name.trim()}'`);
  } catch (err) {
    emit("notify", `Failed to save preset: ${String(err)}`);
  }
}

function applyPreset(ev: Event) {
  const sel = (ev.target as HTMLSelectElement).value;
  if (!sel) return;
  filterHttpql.value = sel;
  void applyFilters();
}

async function applyFilters() {
  httpqlError.value = "";
  const q: Record<string, string> = {};
  if (filterHost.value.trim()) q.host = filterHost.value.trim();
  if (filterMethod.value) q.method = filterMethod.value;
  if (filterSearch.value.trim()) q.search = filterSearch.value.trim();
  if (filterHttpql.value.trim()) {
    try {
      const check = await props.client.post<{ valid: boolean; error?: string }>(
        "/api/query/validate",
        { query: filterHttpql.value.trim() }
      );
      if (!check.valid) {
        httpqlError.value = check.error || "Invalid HTTPQL expression";
        return;
      }
      q.httpql = filterHttpql.value.trim();
    } catch (err) {
      httpqlError.value = String(err);
      return;
    }
  }
  if (filterActor.value.trim()) q.actor_name = filterActor.value.trim();
  if (filterBasis.value) q.attribution_basis = filterBasis.value;
  if (filterSource.value) q.source = filterSource.value;
  if (filterTask.value) q.task_id = filterTask.value;
  if (filterRegex.value) q.is_regex = "true";
  if (filterInScope.value) q.in_scope_only = "true";
  if (filterWsOnly.value) q.websockets_only = "true";
  emit("refresh", q);
}

watch(() => props.projectId, loadSavedQueries, { immediate: true });

let detailLoadVersion = 0;
async function loadDetail(id: string | null) {
  const version = ++detailLoadVersion;
  const projectId = props.projectId;
  detail.value = null;
  jwtKeyImportOpen.value = false;
  jwtKeyName.value = "";
  artifactPreview.value = "";
  sseReport.value = null;
  sseError.value = "";
  if (!id || !projectId) {
    return;
  }
  try {
    const d = await props.client.get<ExchangeDetail>(
      `/api/projects/${projectId}/exchanges/${id}`
    );
    if (version !== detailLoadVersion || props.selectedId !== id || props.projectId !== projectId) return;
    detail.value = d;
    if (respTab.value === "events") {
      if (isEventStream.value) void showEvents();
      else respTab.value = "raw";
    }
    notesDraft.value = d.summary.notes;
    tagsDraft.value = d.summary.tags.join(", ");
  } catch (err) {
    if (version === detailLoadVersion && props.selectedId === id && props.projectId === projectId) {
      emit("notify", `Failed to load exchange: ${String(err)}`);
    }
  }
}

watch(
  () => [props.selectedId, props.projectId] as const,
  ([id]) => {
    jwtEditorOpen.value = false;
    void loadDetail(id);
  },
  { immediate: true }
);

function onJwtReplayed(exchangeId: string) {
  jwtEditorOpen.value = false;
  emit("jwt-replayed", exchangeId);
}

async function saveCapturedJwtKey() {
  const source = detail.value;
  const projectId = props.projectId;
  const name = jwtKeyName.value.trim();
  if (!source || savingJwtKey.value) return;
  if (!/^[A-Za-z0-9_-]{1,64}$/.test(name)) {
    emit("notify", "Key name must use 1–64 letters, digits, underscores or dashes.");
    return;
  }
  savingJwtKey.value = true;
  try {
    await props.client.post(`/api/projects/${projectId}/replay/jwt/keys/import`, {
      source_exchange_id: source.summary.id,
      name,
    });
    if (props.projectId === projectId && detail.value?.summary.id === source.summary.id) {
      jwtKeyName.value = "";
      jwtKeyImportOpen.value = false;
      emit("notify", `Saved ${name} as a redacted project signing key.`);
    }
  } catch {
    emit("notify", "Could not save a single RSA private key from this captured response.");
  } finally {
    savingJwtKey.value = false;
  }
}

async function saveAnnotation() {
  if (!detail.value) return;
  const tags = tagsDraft.value
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);
  await props.client.patch(
    `/api/projects/${props.projectId}/exchanges/${detail.value.summary.id}`,
    { tags, notes: notesDraft.value }
  );
  emit("notify", "Saved tags & notes");
  applyFilters();
}

async function exportArtifact() {
  if (!detail.value) return;
  const art = await props.client.get<Record<string, unknown>>(
    `/api/projects/${props.projectId}/exchanges/${detail.value.summary.id}/artifact`
  );
  artifactPreview.value = JSON.stringify(art, null, 2);
}
</script>

<template>
  <form class="toolbar" @submit.prevent="applyFilters">
    <input v-model="filterHost" class="input mono" placeholder="Host..." style="width: 140px" />
    <select v-model="filterMethod" class="select">
      <option value="">Any Method</option>
      <option>GET</option>
      <option>POST</option>
      <option>PUT</option>
      <option>PATCH</option>
      <option>DELETE</option>
      <option>OPTIONS</option>
    </select>
    <input
      v-model="filterSearch"
      class="input mono"
      placeholder="Search raw req/resp..."
      style="flex: 1; min-width: 150px"
    />
    <label class="check-label">
      <input v-model="filterRegex" type="checkbox" /> Regex
    </label>
    <select v-model="filterSource" class="select">
      <option value="">Any Source</option>
      <option value="proxy">proxy</option>
      <option value="intercept">intercept</option>
      <option value="replay">replay</option>
      <option value="automate">automate</option>
      <option value="scanner">scanner</option>
      <option value="crawler">crawler</option>
      <option value="cli">cli</option>
    </select>
    <input v-model="filterActor" class="input mono" placeholder="Actor..." style="width: 105px" />
    <select v-model="filterBasis" class="select" aria-label="Attribution basis" title="How the actor was established">
      <option value="">Any Attribution</option>
      <option value="agent_token">verified agent</option>
      <option value="proxy_credential">verified agent (proxy)</option>
      <option value="operator_claim">operator claim</option>
      <option value="proxy_claim">claimed (proxy)</option>
      <option value="unauthenticated">unauthenticated</option>
      <option value="rejected_credential">rejected credential</option>
      <option value="unknown">unknown (older rows)</option>
    </select>
    <select v-model="filterTask" class="select" style="max-width: 150px">
      <option value="">Any Task</option>
      <option v-for="t in tasks" :key="t.id" :value="t.id">{{ t.title }}</option>
    </select>
    <label class="check-label">
      <input v-model="filterInScope" type="checkbox" /> Scope
    </label>
    <label class="check-label">
      <input v-model="filterWsOnly" type="checkbox" /> WS
    </label>
    <button type="submit" class="btn btn-primary">Filter</button>
  </form>
  <form class="toolbar" @submit.prevent="applyFilters">
    <input
      v-model="filterHttpql"
      class="input mono"
      placeholder='HTTPQL: req.method.eq:"POST" AND resp.code.gte:400 AND in_scope'
      style="flex: 1; min-width: 240px"
    />
    <select class="select" @change="applyPreset" style="max-width: 170px">
      <option value="">Saved Presets ({{ savedQueries.length }})</option>
      <option v-for="p in savedQueries" :key="p.id" :value="p.query">{{ p.name }}</option>
    </select>
    <button type="button" class="btn" :disabled="!filterHttpql.trim()" @click="saveCurrentPreset">
      Save Preset
    </button>
    <span v-if="httpqlError" class="badge badge-danger">{{ httpqlError }}</span>
  </form>

  <div class="split-v">
    <section class="panel">
      <div class="panel-head">
        <span>HTTP / HTTPS / WS History ({{ exchanges.length }})</span>
        <span class="muted">Every outbound &amp; inbound request logged</span>
      </div>
      <div
        ref="historyList"
        class="table-wrap history-list"
        tabindex="0"
        aria-label="History entries. Up and Down arrows move between entries."
        @keydown="onListKeydown"
      >
        <table class="grid">
          <thead>
            <tr>
              <th>#</th>
              <th>Time</th>
              <th>Method</th>
              <th>Host</th>
              <th>Path</th>
              <th>Status</th>
              <th>Bytes</th>
              <th>ms</th>
              <th>Source</th>
              <th>Actor</th>
              <th>Task</th>
            </tr>
          </thead>
          <tbody>
            <tr
              v-for="ex in exchanges"
              :key="ex.id"
              :class="{ selected: ex.id === selectedId }"
              :data-exchange="ex.id"
              :aria-selected="ex.id === selectedId"
              @click="selectRow(ex.id)"
            >
              <td class="mono muted">#{{ ex.sequence_num }}</td>
              <td class="mono muted">{{ formatTime(ex.created_at_ms) }}</td>
              <td class="mono">
                {{ ex.method }}
                <span v-if="ex.http_version === 'HTTP/2'" class="tree-tag" style="margin-left: 4px">H2</span>
              </td>
              <td class="mono">{{ ex.scheme }}://{{ ex.host }}:{{ ex.port }}</td>
              <td class="mono">{{ ex.path }}{{ ex.query ? "?" + ex.query : "" }}</td>
              <td class="mono" :class="statusClass(ex.status_code)">
                {{ ex.status_code ?? (ex.attempt_state && ex.attempt_state !== "completed" ? ex.attempt_state.toUpperCase() : "-") }}
                <span
                  v-if="ex.attempt_state && ex.attempt_state !== 'completed'"
                  class="tree-tag"
                  :class="ex.attempt_state === 'failed' || ex.attempt_state === 'dropped' ? 'sev-high' : 'sev-medium'"
                  :title="ex.error_text || ex.failure_stage"
                  style="margin-left: 4px"
                >
                  {{ ex.failure_stage || ex.attempt_state }}
                </span>
              </td>
              <td class="mono muted">{{ ex.req_len }} / {{ ex.resp_len }}</td>
              <td class="mono muted">{{ ex.duration_ms }}</td>
              <td class="mono">{{ ex.source }}{{ ex.is_websocket ? "·ws" : "" }}</td>
              <td class="mono">
                {{ ex.actor_name }}
                <span
                  class="tree-tag attribution-basis"
                  :class="{ 'sev-medium': !basisVerified(ex.attribution_basis) && ex.attribution_basis !== 'operator_claim' }"
                  :title="basisDescription(ex.attribution_basis)"
                  :data-basis="ex.attribution_basis ?? 'unknown'"
                  style="margin-left: 4px"
                >{{ basisLabel(ex.attribution_basis) }}</span>
              </td>
              <td class="muted">{{ ex.task_id ? taskTitleMap.get(ex.task_id) ?? ex.task_id.slice(0, 8) : "-" }}</td>
            </tr>
            <tr v-if="!exchanges.length">
              <td colspan="11" class="empty-state">
                No traffic captured in this project yet. Point a browser, curl, or agent at the local proxy.
              </td>
            </tr>
          </tbody>
        </table>
      </div>
    </section>

    <section v-if="detail" class="split-h">
      <div class="panel">
        <div class="panel-head">
          <span>
            Request #{{ detail.summary.sequence_num }} · {{ detail.summary.source }} · {{ detail.summary.actor_name }} ({{ detail.summary.actor_kind }})
            · <span :title="basisDescription(detail.summary.attribution_basis)">attribution: {{ basisLabel(detail.summary.attribution_basis) }}</span>
          </span>
          <div class="tabs-row">
            <button type="button" class="tab-chip" :class="{ active: reqTab === 'raw' }" @click="reqTab = 'raw'">Transmitted</button>
            <button
              v-if="detail.req_original_raw_base64"
              type="button"
              class="tab-chip"
              :class="{ active: reqTab === 'original' }"
              @click="reqTab = 'original'"
            >
              Original
            </button>
            <button type="button" class="tab-chip" :class="{ active: reqTab === 'inspector' }" @click="reqTab = 'inspector'">Inspector</button>
            <button type="button" class="tab-chip" :class="{ active: reqTab === 'headers' }" @click="reqTab = 'headers'">Headers</button>
            <button type="button" class="tab-chip" :class="{ active: reqTab === 'hex' }" @click="reqTab = 'hex'">Hex</button>
            <button type="button" class="btn btn-primary" @click="emit('send-to-replay', detail)">→ Replay</button>
            <button
              type="button"
              class="btn"
              :disabled="!hasBearerJwt"
              title="Edit the captured Bearer JWT and replay the original request"
              @click="jwtEditorOpen = true"
            >JWT editor</button>
            <button type="button" class="btn" @click="emit('send-to-automate', detail)">→ Automate</button>
            <button
              type="button"
              class="btn"
              title="Send request to Comparer Left (A)"
              @click="
                emit('send-to-comparer', 'left', {
                  label: `Req #${detail.summary.sequence_num} ${detail.summary.method} ${detail.summary.path}`,
                  rawBase64: detail.req_raw_base64,
                  rawText: detail.req_text,
                })
              "
            >
              → Cmp A
            </button>
            <button
              type="button"
              class="btn"
              title="Send request to Comparer Right (B)"
              @click="
                emit('send-to-comparer', 'right', {
                  label: `Req #${detail.summary.sequence_num} ${detail.summary.method} ${detail.summary.path}`,
                  rawBase64: detail.req_raw_base64,
                  rawText: detail.req_text,
                })
              "
            >
              → Cmp B
            </button>
            <label v-if="detail.summary.method === 'POST'" class="check-label" title="Permit active probes of this recorded URL-encoded POST form">
              <input v-model="auditPostForms" type="checkbox" /> Audit POST form
            </label>
            <button type="button" class="btn btn-mint" @click="emit('run-active-scan', detail.summary.id, auditPostForms && detail.summary.method === 'POST')">Active Scan</button>
          </div>
        </div>
        <JwtReplayEditor
          v-if="jwtEditorOpen"
          :key="detail.summary.id"
          :client="client"
          :project-id="projectId"
          :exchange="detail"
          @close="jwtEditorOpen = false"
          @replayed="onJwtReplayed"
        />
        <div
          v-if="detail.summary.transforms.length || detail.summary.attempt_state !== 'completed'"
          class="toolbar mono"
          style="border-radius: 0; border-inline: 0; border-top: 0; padding: 4px 8px; font-size: 11px"
        >
          <span
            v-if="detail.summary.attempt_state !== 'completed'"
            class="pill"
            :class="detail.summary.attempt_state === 'failed' || detail.summary.attempt_state === 'dropped' ? 'err' : 'warn'"
          >
            {{ detail.summary.attempt_state.toUpperCase() }}{{ detail.summary.failure_stage ? ` · ${detail.summary.failure_stage}` : "" }}
          </span>
          <span v-if="detail.summary.truncated" class="pill warn">TRUNCATED</span>
          <span v-for="(tr, idx) in detail.summary.transforms" :key="idx" class="pill">{{ tr }}</span>
        </div>
        <div v-if="detail.summary.parent_exchange_id" class="toolbar" style="border-radius: 0; border-inline: 0; border-top: 0">
          <span class="muted">Derived from</span>
          <button type="button" class="btn mono" @click="emit('select', detail.summary.parent_exchange_id)">Exchange {{ detail.summary.parent_exchange_id.slice(0, 8) }}</button>
        </div>
        <pre v-if="reqTab === 'raw'" class="code-view">{{ detail.req_text }}</pre>
        <pre v-else-if="reqTab === 'original'" class="code-view">{{ detail.req_original_text }}</pre>
        <MessageInspectorPanel
          v-else-if="reqTab === 'inspector'"
          :client="client"
          :raw-base64="detail.req_raw_base64"
          :editable="false"
          @notify="(m) => emit('notify', m)"
        />
        <div v-else-if="reqTab === 'headers'" class="panel-body">
          <table class="grid">
            <thead>
              <tr><th>Header</th><th>Value</th></tr>
            </thead>
            <tbody>
              <tr v-for="(h, i) in detail.req_headers" :key="i">
                <td class="mono">{{ h.name }}</td>
                <td class="mono">{{ h.value }}</td>
              </tr>
            </tbody>
          </table>
        </div>
        <pre v-else class="code-view">{{ base64ToHexdump(detail.req_raw_base64) }}</pre>
      </div>

      <div class="panel">
        <div class="panel-head">
          <span>
            Response · {{ detail.summary.status_code ?? detail.summary.attempt_state.toUpperCase() }} · {{ detail.summary.duration_ms }}ms
          </span>
          <div class="tabs-row">
            <button type="button" class="tab-chip" :class="{ active: respTab === 'raw' }" @click="respTab = 'raw'">Final</button>
            <button
              v-if="detail.resp_original_raw_base64"
              type="button"
              class="tab-chip"
              :class="{ active: respTab === 'original' }"
              @click="respTab = 'original'"
            >
              Original
            </button>
            <button
              v-if="detail.interim_responses_text.length"
              type="button"
              class="tab-chip"
              :class="{ active: respTab === 'interim' }"
              @click="respTab = 'interim'"
            >
              1xx ({{ detail.interim_responses_text.length }})
            </button>
            <button type="button" class="tab-chip" :class="{ active: respTab === 'inspector' }" @click="respTab = 'inspector'">Inspector</button>
            <button type="button" class="tab-chip" :class="{ active: respTab === 'headers' }" @click="respTab = 'headers'">Headers</button>
            <button type="button" class="tab-chip" :class="{ active: respTab === 'hex' }" @click="respTab = 'hex'">Hex</button>
            <button
              v-if="isEventStream"
              type="button"
              class="tab-chip"
              :class="{ active: respTab === 'events' }"
              title="Server-sent events in this text/event-stream response, interpreted as a browser would"
              @click="showEvents"
            >
              Events
            </button>
            <button
              type="button"
              class="btn"
              title="Send response to Comparer Left (A)"
              @click="
                emit('send-to-comparer', 'left', {
                  label: `Resp #${detail.summary.sequence_num} (${detail.summary.status_code ?? detail.summary.attempt_state})`,
                  rawBase64: detail.resp_raw_base64,
                  rawText: detail.resp_text,
                })
              "
            >
              → Cmp A
            </button>
            <button
              type="button"
              class="btn"
              title="Send response to Comparer Right (B)"
              @click="
                emit('send-to-comparer', 'right', {
                  label: `Resp #${detail.summary.sequence_num} (${detail.summary.status_code ?? detail.summary.attempt_state})`,
                  rawBase64: detail.resp_raw_base64,
                  rawText: detail.resp_text,
                })
              "
            >
              → Cmp B
            </button>
            <button
              type="button"
              class="btn"
              title="Analyse the decoded response body: image metadata, archives, KeePass, strings (Alt+F view)"
              @click="emit('send-to-artifacts', { exchangeId: detail.summary.id, label: `#${detail.summary.sequence_num} ${detail.summary.path}` })"
            >
              Analyse body
            </button>
            <button type="button" class="btn" @click="exportArtifact">Artifact JSON</button>
            <button v-if="detail.resp_raw_base64 && !detail.summary.truncated" type="button" class="btn" @click="jwtKeyImportOpen = !jwtKeyImportOpen">Save RSA key…</button>
          </div>
        </div>
        <form v-if="jwtKeyImportOpen && detail.resp_raw_base64 && !detail.summary.truncated" class="toolbar" @submit.prevent="saveCapturedJwtKey">
          <label class="muted" for="captured-jwt-key-name">Captured RSA key</label>
          <input id="captured-jwt-key-name" v-model="jwtKeyName" class="input mono" aria-label="Captured JWT key name" placeholder="project-key-name" maxlength="64" />
          <button type="submit" class="btn" :disabled="savingJwtKey">{{ savingJwtKey ? "Saving…" : "Save as project key" }}</button>
          <span class="muted">Select a response with one RSA private PEM block. The saved value is redacted in the project workspace.</span>
        </form>
        <pre v-if="artifactPreview" class="code-view">{{ artifactPreview }}</pre>
        <pre v-else-if="respTab === 'raw'" class="code-view">{{ detail.resp_text || detail.summary.error_text || "(empty response)" }}</pre>
        <pre v-else-if="respTab === 'original'" class="code-view">{{ detail.resp_original_text }}</pre>
        <pre v-else-if="respTab === 'interim'" class="code-view">{{ detail.interim_responses_text.join("\n---\n") }}</pre>
        <div v-else-if="respTab === 'events'" class="panel-body mono" style="font-size: 12px">
          <p v-if="sseError" class="pill err">{{ sseError }}</p>
          <p v-else-if="!sseReport" class="muted">Loading events…</p>
          <template v-else>
            <div class="muted">
              {{ sseReport.events.length }} events<template v-for="(n, t) in sseReport.event_types" :key="t"> · {{ t }} ×{{ n }}</template>
              · {{ sseReport.comment_count }} comments · {{ sseReport.empty_blocks }} empty blocks
              <template v-if="sseReport.last_event_id"> · Last-Event-ID on reconnect: {{ sseReport.last_event_id }}</template>
              <template v-if="sseReport.reconnection_time_ms !== null"> · retry {{ sseReport.reconnection_time_ms }} ms</template>
            </div>
            <div v-for="w in sseReport.warnings" :key="w" class="pill warn">{{ w }}</div>
            <table class="grid">
              <thead><tr><th>#</th><th>Event</th><th>ID</th><th>Data</th></tr></thead>
              <tbody>
                <tr v-for="e in sseReport.events" :key="e.index">
                  <td style="text-align: right">{{ e.index }}</td>
                  <td>{{ e.event }}<span v-if="e.retry_ms !== null" class="muted"> retry {{ e.retry_ms }}</span></td>
                  <td>{{ e.id }}<span v-if="!e.id_in_block && e.id" class="muted" title="inherited from an earlier event"> ↑</span></td>
                  <td>
                    <pre style="margin: 0; white-space: pre-wrap; word-break: break-all">{{ e.data }}</pre>
                    <div v-for="(c, i) in e.comments" :key="i" class="muted">:{{ c }}</div>
                  </td>
                </tr>
              </tbody>
            </table>
            <div v-if="sseReport.discarded_tail" class="muted">
              {{ sseReport.discarded_tail.length }} bytes at the end did not form a complete event and were discarded, as a browser would.
            </div>
          </template>
        </div>
        <MessageInspectorPanel
          v-else-if="respTab === 'inspector'"
          :client="client"
          :raw-base64="detail.resp_raw_base64"
          :editable="false"
          @notify="(m) => emit('notify', m)"
        />
        <div v-else-if="respTab === 'headers'" class="panel-body">
          <table class="grid">
            <thead>
              <tr><th>Header</th><th>Value</th></tr>
            </thead>
            <tbody>
              <tr v-for="(h, i) in detail.resp_headers" :key="i">
                <td class="mono">{{ h.name }}</td>
                <td class="mono">{{ h.value }}</td>
              </tr>
            </tbody>
          </table>
        </div>
        <pre v-else class="code-view">{{ base64ToHexdump(detail.resp_raw_base64) }}</pre>
        <div class="toolbar" style="border-radius: 0; border-inline: 0; border-bottom: 0">
          <input v-model="tagsDraft" class="input mono" placeholder="tags (comma-separated)" style="width: 170px" />
          <input v-model="notesDraft" class="input" placeholder="Notes..." style="flex: 1" />
          <button type="button" class="btn" @click="saveAnnotation">Save</button>
        </div>
      </div>
    </section>

    <section v-else class="panel">
      <div class="empty-state">Select a request above to inspect exact raw outbound and inbound bytes.</div>
    </section>
  </div>
</template>

<style scoped>
.history-list:focus-visible { outline: 2px solid var(--accent, #ff8a3d); outline-offset: -2px; }
.history-list tr[data-exchange] { scroll-margin-top: 32px; }
</style>

<script setup lang="ts">
import { computed, ref, watch } from "vue";
import { base64ToHexdump, formatTime, SpidertronClient } from "../api";
import type { ExchangeDetail, ExchangeSummary, TaskRecord } from "../types";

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
  (e: "run-active-scan", exchangeId: string): void;
  (e: "notify", msg: string): void;
}>();

const filterHost = ref("");
const filterMethod = ref("");
const filterSearch = ref("");
const filterActor = ref("");
const filterSource = ref("");
const filterTask = ref("");
const filterRegex = ref(false);
const filterInScope = ref(false);
const filterWsOnly = ref(false);

const detail = ref<ExchangeDetail | null>(null);
const reqTab = ref<"raw" | "headers" | "hex">("raw");
const respTab = ref<"raw" | "headers" | "hex">("raw");
const notesDraft = ref("");
const tagsDraft = ref("");
const artifactPreview = ref("");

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

function applyFilters() {
  const q: Record<string, string> = {};
  if (filterHost.value.trim()) q.host = filterHost.value.trim();
  if (filterMethod.value) q.method = filterMethod.value;
  if (filterSearch.value.trim()) q.search = filterSearch.value.trim();
  if (filterActor.value.trim()) q.actor_name = filterActor.value.trim();
  if (filterSource.value) q.source = filterSource.value;
  if (filterTask.value) q.task_id = filterTask.value;
  if (filterRegex.value) q.is_regex = "true";
  if (filterInScope.value) q.in_scope_only = "true";
  if (filterWsOnly.value) q.websockets_only = "true";
  emit("refresh", q);
}

async function loadDetail(id: string | null) {
  artifactPreview.value = "";
  if (!id || !props.projectId) {
    detail.value = null;
    return;
  }
  try {
    const d = await props.client.get<ExchangeDetail>(
      `/api/projects/${props.projectId}/exchanges/${id}`
    );
    detail.value = d;
    notesDraft.value = d.summary.notes;
    tagsDraft.value = d.summary.tags.join(", ");
  } catch (err) {
    emit("notify", `Failed to load exchange: ${String(err)}`);
  }
}

watch(
  () => [props.selectedId, props.projectId] as const,
  ([id]) => loadDetail(id),
  { immediate: true }
);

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

  <div class="split-v">
    <section class="panel">
      <div class="panel-head">
        <span>HTTP / HTTPS / WS History ({{ exchanges.length }})</span>
        <span class="muted">Every outbound &amp; inbound request logged</span>
      </div>
      <div class="table-wrap">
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
              @click="emit('select', ex.id)"
            >
              <td class="mono muted">#{{ ex.sequence_num }}</td>
              <td class="mono muted">{{ formatTime(ex.created_at_ms) }}</td>
              <td class="mono">{{ ex.method }}</td>
              <td class="mono">{{ ex.scheme }}://{{ ex.host }}:{{ ex.port }}</td>
              <td class="mono">{{ ex.path }}{{ ex.query ? "?" + ex.query : "" }}</td>
              <td class="mono" :class="statusClass(ex.status_code)">
                {{ ex.status_code ?? (ex.error_text ? "ERR" : "-") }}
              </td>
              <td class="mono muted">{{ ex.req_len }} / {{ ex.resp_len }}</td>
              <td class="mono muted">{{ ex.duration_ms }}</td>
              <td class="mono">{{ ex.source }}{{ ex.is_websocket ? "·ws" : "" }}</td>
              <td class="mono">{{ ex.actor_name }}</td>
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
            Request #{{ detail.summary.sequence_num }} · {{ detail.summary.actor_name }} ({{ detail.summary.actor_kind }})
          </span>
          <div class="tabs-row">
            <button type="button" class="tab-chip" :class="{ active: reqTab === 'raw' }" @click="reqTab = 'raw'">Raw</button>
            <button type="button" class="tab-chip" :class="{ active: reqTab === 'headers' }" @click="reqTab = 'headers'">Headers</button>
            <button type="button" class="tab-chip" :class="{ active: reqTab === 'hex' }" @click="reqTab = 'hex'">Hex</button>
            <button type="button" class="btn btn-primary" @click="emit('send-to-replay', detail)">→ Replay</button>
            <button type="button" class="btn" @click="emit('send-to-automate', detail)">→ Automate</button>
            <button type="button" class="btn btn-mint" @click="emit('run-active-scan', detail.summary.id)">Active Scan</button>
          </div>
        </div>
        <pre v-if="reqTab === 'raw'" class="code-view">{{ detail.req_text }}</pre>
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
            Response · {{ detail.summary.status_code ?? "ERR" }} · {{ detail.summary.duration_ms }}ms
          </span>
          <div class="tabs-row">
            <button type="button" class="tab-chip" :class="{ active: respTab === 'raw' }" @click="respTab = 'raw'">Raw</button>
            <button type="button" class="tab-chip" :class="{ active: respTab === 'headers' }" @click="respTab = 'headers'">Headers</button>
            <button type="button" class="tab-chip" :class="{ active: respTab === 'hex' }" @click="respTab = 'hex'">Hex</button>
            <button type="button" class="btn" @click="exportArtifact">Artifact JSON</button>
          </div>
        </div>
        <pre v-if="artifactPreview" class="code-view">{{ artifactPreview }}</pre>
        <pre v-else-if="respTab === 'raw'" class="code-view">{{ detail.resp_text || detail.summary.error_text || "(empty response)" }}</pre>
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

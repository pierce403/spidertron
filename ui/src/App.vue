<script setup lang="ts">
import { onBeforeUnmount, onMounted, reactive, ref } from "vue";
import {
  hydrateFromTauriIfAvailable,
  loadConnectionSettings,
  saveConnectionSettings,
  SpidertronClient,
} from "./api";
import AutomateView from "./components/AutomateView.vue";
import ComparerView from "./components/ComparerView.vue";
import DecoderView from "./components/DecoderView.vue";
import HistoryView from "./components/HistoryView.vue";
import InterceptView from "./components/InterceptView.vue";
import ReplayView from "./components/ReplayView.vue";
import ScannerView from "./components/ScannerView.vue";
import ScopeView from "./components/ScopeView.vue";
import SiteMapView from "./components/SiteMapView.vue";
import TasksAuditView from "./components/TasksAuditView.vue";
import WebSocketsView from "./components/WebSocketsView.vue";
import type {
  ComparerSeed,
  ExchangeDetail,
  ExchangeSummary,
  FindingRecord,
  NodeEvent,
  NodeStatus,
  PendingInterceptView,
  Project,
  QuickScanJobRecord,
  ReplaySession,
  TaskRecord,
  UpdateStatusSnapshot,
} from "./types";

type NavView =
  | "sitemap"
  | "history"
  | "intercept"
  | "replay"
  | "websockets"
  | "automate"
  | "scanner"
  | "scope"
  | "decoder"
  | "comparer"
  | "tasks";

const settings = reactive(loadConnectionSettings());
const client = new SpidertronClient(settings);

const activeView = ref<NavView>("history");
const wsConnected = ref(false);
const status = ref<NodeStatus | null>(null);
const projects = ref<Project[]>([]);
const activeProjectId = ref("");
const tasks = ref<TaskRecord[]>([]);
const exchanges = ref<ExchangeSummary[]>([]);
const selectedExchangeId = ref<string | null>(null);
const interceptQueue = ref<PendingInterceptView[]>([]);
const replaySessions = ref<ReplaySession[]>([]);
const activeReplaySessionId = ref<string | null>(null);
const findings = ref<FindingRecord[]>([]);
const quickscanJobs = ref<QuickScanJobRecord[]>([]);
const sitemapRefreshTick = ref(0);
const automateDraft = ref<{ host: string; port: number; useTls: boolean; raw: string } | null>(null);
const comparerLeftSeed = ref<ComparerSeed | null>(null);
const comparerRightSeed = ref<ComparerSeed | null>(null);

const toastMsg = ref("");
let toastTimer: number | undefined;
let disconnectWs: (() => void) | null = null;
let lastHistoryQuery: Record<string, string> = {};
let historyRefetchTimer: number | undefined;

const newProjectDialog = ref<HTMLDialogElement | null>(null);
const newProjectName = ref("");
const newProjectDesc = ref("");
const connDialog = ref<HTMLDialogElement | null>(null);
const aboutDialog = ref<HTMLDialogElement | null>(null);
const updateInfo = ref<UpdateStatusSnapshot | null>(null);
const updateBusy = ref(false);
let updatePollTimer: number | undefined;

function notify(msg: string) {
  toastMsg.value = msg;
  if (toastTimer) window.clearTimeout(toastTimer);
  toastTimer = window.setTimeout(() => {
    toastMsg.value = "";
  }, 3200);
}

async function bootstrap() {
  const hydrated = await hydrateFromTauriIfAvailable({ ...settings });
  Object.assign(settings, hydrated);
  saveConnectionSettings(settings);

  if (disconnectWs) disconnectWs();
  disconnectWs = client.connectEvents(onNodeEvent, (ok) => {
    wsConnected.value = ok;
  });

  await refreshAll();
}

async function refreshAll() {
  try {
    const [st, projResp, upd] = await Promise.all([
      client.get<NodeStatus>("/api/status"),
      client.get<{ active_project_id: string; projects: Project[] }>("/api/projects"),
      client.get<UpdateStatusSnapshot>("/api/update").catch(() => null),
    ]);
    status.value = st;
    projects.value = projResp.projects;
    activeProjectId.value = projResp.active_project_id;
    settings.taskId = st.active_task_id ?? "";
    if (upd) updateInfo.value = upd;
    await refreshProjectData();
  } catch (err) {
    notify(`Node connection error (${settings.apiUrl}): ${String(err)}`);
  }
}

async function refreshUpdateStatus() {
  try {
    updateInfo.value = await client.get<UpdateStatusSnapshot>("/api/update");
  } catch {
    // Non-fatal while polling or disconnected
  }
}

function openAboutDialog() {
  refreshUpdateStatus();
  aboutDialog.value?.showModal();
}

async function runUpdateCheck() {
  updateBusy.value = true;
  try {
    updateInfo.value = await client.post<UpdateStatusSnapshot>("/api/update/check", {});
    notify(updateInfo.value.message);
  } catch (err) {
    notify(`Update check failed: ${String(err)}`);
  } finally {
    updateBusy.value = false;
  }
}

async function runUpdateApply() {
  updateBusy.value = true;
  if (updatePollTimer) window.clearInterval(updatePollTimer);
  updatePollTimer = window.setInterval(() => {
    refreshUpdateStatus();
  }, 350);
  try {
    updateInfo.value = await client.post<UpdateStatusSnapshot>("/api/update/apply", {});
    notify(updateInfo.value.message);
  } catch (err) {
    notify(`Update install failed: ${String(err)}`);
  } finally {
    if (updatePollTimer) {
      window.clearInterval(updatePollTimer);
      updatePollTimer = undefined;
    }
    updateBusy.value = false;
  }
}

function formatBytes(n: number): string {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KiB`;
  return `${(n / (1024 * 1024)).toFixed(2)} MiB`;
}

async function refreshProjectData() {
  const pid = activeProjectId.value;
  if (!pid) return;
  const [exList, taskList, qList, repList, findList, qsList] = await Promise.all([
    fetchExchanges(lastHistoryQuery),
    client.get<TaskRecord[]>(`/api/projects/${pid}/tasks`),
    client.get<PendingInterceptView[]>(`/api/projects/${pid}/intercept`),
    client.get<ReplaySession[]>(`/api/projects/${pid}/replay`),
    client.get<FindingRecord[]>(`/api/projects/${pid}/findings`),
    client.get<QuickScanJobRecord[]>(`/api/projects/${pid}/quickscan`),
  ]);
  exchanges.value = exList;
  tasks.value = taskList;
  interceptQueue.value = qList;
  replaySessions.value = repList;
  if (!activeReplaySessionId.value && repList.length) {
    activeReplaySessionId.value = repList[0].id;
  }
  findings.value = findList;
  quickscanJobs.value = qsList;
}

async function fetchExchanges(query: Record<string, string>): Promise<ExchangeSummary[]> {
  lastHistoryQuery = query;
  const qs = new URLSearchParams(query);
  return client.get<ExchangeSummary[]>(
    `/api/projects/${activeProjectId.value}/exchanges?${qs.toString()}`
  );
}

async function refreshHistory(query: Record<string, string>) {
  try {
    exchanges.value = await fetchExchanges(query);
  } catch (err) {
    notify(`History query error: ${String(err)}`);
  }
}

function matchesActiveHistoryFilter(ex: ExchangeSummary, q: Record<string, string>): boolean {
  if (q.in_scope_only === "true" && !ex.in_scope) return false;
  if (q.websockets_only === "true" && !ex.is_websocket) return false;
  if (q.host && !ex.host.toLowerCase().includes(q.host.toLowerCase())) return false;
  if (q.method && ex.method.toUpperCase() !== q.method.toUpperCase()) return false;
  if (q.source && ex.source.toLowerCase() !== q.source.toLowerCase()) return false;
  if (q.actor_name && ex.actor_name.toLowerCase() !== q.actor_name.toLowerCase()) return false;
  if (q.task_id && ex.task_id !== q.task_id) return false;
  return true;
}

function onNodeEvent(ev: NodeEvent) {
  if (ev.type === "exchange_recorded") {
    const ex = ev.data as ExchangeSummary;
    if (ex.project_id === activeProjectId.value) {
      sitemapRefreshTick.value += 1;
      if (lastHistoryQuery.search || lastHistoryQuery.httpql) {
        // Raw body/header & HTTPQL queries must be evaluated identically against stored bytes on the server.
        if (historyRefetchTimer) window.clearTimeout(historyRefetchTimer);
        historyRefetchTimer = window.setTimeout(() => {
          refreshHistory(lastHistoryQuery).catch(() => {});
        }, 250);
      } else if (matchesActiveHistoryFilter(ex, lastHistoryQuery)) {
        exchanges.value = [ex, ...exchanges.value.filter((x) => x.id !== ex.id)].slice(0, 1000);
      }
    }
  } else if (ev.type === "intercept_queued") {
    const item = ev.data as PendingInterceptView;
    if (item.project_id === activeProjectId.value) {
      interceptQueue.value = [...interceptQueue.value, item];
    }
  } else if (ev.type === "intercept_resolved") {
    const { id } = ev.data as { id: string };
    interceptQueue.value = interceptQueue.value.filter((i) => i.id !== id);
  } else if (ev.type === "intercept_state_changed") {
    const { enabled } = ev.data as { enabled: boolean };
    if (status.value) status.value.intercept_enabled = enabled;
  } else if (ev.type === "finding_recorded") {
    const f = ev.data as FindingRecord;
    if (f.project_id === activeProjectId.value) {
      findings.value = [f, ...findings.value];
      sitemapRefreshTick.value += 1;
    }
  } else if (ev.type === "quick_scan_updated") {
    const job = ev.data as QuickScanJobRecord;
    if (job.project_id === activeProjectId.value) {
      quickscanJobs.value = [job, ...quickscanJobs.value.filter((j) => j.id !== job.id)].slice(0, 30);
      sitemapRefreshTick.value += 1;
    }
  } else if (ev.type === "resync_required") {
    notify("Event stream cursor lagged — refreshing workbench state");
    void refreshAll();
  }
}

async function switchProject(pid: string) {
  await client.post("/api/projects/active", { project_id: pid });
  activeProjectId.value = pid;
  selectedExchangeId.value = null;
  activeReplaySessionId.value = null;
  await refreshAll();
  notify("Switched project workspace");
}

async function createProject() {
  if (!newProjectName.value.trim()) return;
  try {
    const created = await client.post<Project>("/api/projects", {
      name: newProjectName.value.trim(),
      description: newProjectDesc.value.trim(),
      activate: true,
    });
    newProjectName.value = "";
    newProjectDesc.value = "";
    newProjectDialog.value?.close();
    activeProjectId.value = created.id;
    await refreshAll();
    notify(`Created & activated project '${created.name}'`);
  } catch (err) {
    notify(`Create project failed: ${String(err)}`);
  }
}

async function setActiveTask(taskId: string | null) {
  settings.taskId = taskId ?? "";
  saveConnectionSettings(settings);
  await client.post("/api/tasks/active", {
    task_id: taskId,
    default_actor_name: settings.actorName,
  });
  if (status.value) status.value.active_task_id = taskId;
}

function updateActorSettings() {
  saveConnectionSettings(settings);
  client.post("/api/tasks/active", {
    task_id: settings.taskId || null,
    default_actor_name: settings.actorName,
  });
}

async function toggleInterceptConfig(cfg: {
  enabled: boolean;
  intercept_responses: boolean;
  scope_only: boolean;
}) {
  const res = await client.post<{
    enabled: boolean;
    intercept_responses: boolean;
    scope_only: boolean;
  }>("/api/intercept/config", cfg);
  if (status.value) {
    status.value.intercept_enabled = res.enabled;
    status.value.intercept_responses = res.intercept_responses;
    status.value.intercept_scope_only = res.scope_only;
  }
  notify(`Intercept ${res.enabled ? "ON" : "OFF"}`);
}

async function exportCaCert() {
  try {
    const pem = await client.downloadCaPem();
    const blob = new Blob([pem], { type: "application/x-pem-file" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = "spidertron-ca.pem";
    a.click();
    URL.revokeObjectURL(url);
    notify("Downloaded spidertron-ca.pem");
  } catch (err) {
    notify(`CA export failed: ${String(err)}`);
  }
}

async function sendExchangeToReplay(detail: ExchangeDetail) {
  const created = await client.post<ReplaySession>(
    `/api/projects/${activeProjectId.value}/replay`,
    {
      name: `#${detail.summary.sequence_num} ${detail.summary.method} ${detail.summary.path}`.slice(0, 32),
      target_host: detail.summary.host,
      target_port: detail.summary.port,
      use_tls: detail.summary.scheme === "https",
      raw_request_base64: detail.req_raw_base64,
      auto_content_length: true,
      source_exchange_id: detail.summary.id,
    }
  );
  replaySessions.value = [created, ...replaySessions.value];
  activeReplaySessionId.value = created.id;
  activeView.value = "replay";
  notify("Opened exchange in Replay");
}

function sendExchangeToAutomate(detail: ExchangeDetail) {
  automateDraft.value = {
    host: detail.summary.host,
    port: detail.summary.port,
    useTls: detail.summary.scheme === "https",
    raw: detail.req_text,
  };
  activeView.value = "automate";
  notify("Loaded exchange into Automate — wrap payload targets in §markers§");
}

function sendToComparer(slot: "left" | "right", seed: ComparerSeed) {
  if (slot === "left") {
    comparerLeftSeed.value = seed;
    notify(`Loaded '${seed.label}' into Comparer Left (A)`);
  } else {
    comparerRightSeed.value = seed;
    notify(`Loaded '${seed.label}' into Comparer Right (B)`);
  }
  if (comparerLeftSeed.value && comparerRightSeed.value) {
    activeView.value = "comparer";
  }
}

async function runActiveScan(exchangeId: string) {
  try {
    const res = await client.post<{ probes_sent: number; findings: FindingRecord[] }>(
      `/api/projects/${activeProjectId.value}/scan/active`,
      { exchange_id: exchangeId }
    );
    notify(`Active scan complete: ${res.probes_sent} probes, ${res.findings.length} finding(s)`);
    findings.value = await client.get<FindingRecord[]>(
      `/api/projects/${activeProjectId.value}/findings`
    );
  } catch (err) {
    notify(`Active scan blocked/failed: ${String(err)}`);
  }
}

function openExchangeFromChild(eid: string) {
  selectedExchangeId.value = eid;
  activeView.value = "history";
}

function saveConnection() {
  saveConnectionSettings(settings);
  connDialog.value?.close();
  bootstrap();
}

function onGlobalKeydown(e: KeyboardEvent) {
  if (!e.altKey) return;
  const map: Record<string, NavView> = {
    "0": "sitemap",
    "1": "history",
    "2": "intercept",
    "3": "replay",
    "4": "websockets",
    "5": "automate",
    "6": "scanner",
    "7": "scope",
    "8": "decoder",
    "c": "comparer",
    "C": "comparer",
    "9": "tasks",
  };
  if (map[e.key]) {
    e.preventDefault();
    activeView.value = map[e.key];
  }
}

onMounted(() => {
  window.addEventListener("keydown", onGlobalKeydown);
  bootstrap();
});

onBeforeUnmount(() => {
  window.removeEventListener("keydown", onGlobalKeydown);
  if (disconnectWs) disconnectWs();
  if (updatePollTimer) window.clearInterval(updatePollTimer);
  if (historyRefetchTimer) window.clearTimeout(historyRefetchTimer);
});
</script>

<template>
  <div class="app-shell">
    <header class="topbar">
      <span class="brand-mark">
        <img class="brand-icon" src="/spidertron.svg" alt="" width="24" height="24" aria-hidden="true" />
        SPIDERTRON
      </span>
      <span class="pill" :class="wsConnected ? 'ok' : 'err'">
        {{ wsConnected ? "NODE LIVE" : "DISCONNECTED" }}
      </span>
      <span v-if="status" class="pill mono">proxy {{ status.proxy_addr }}</span>
      <span v-if="status" class="pill mono">{{ status.node_id }}</span>

      <select
        class="select"
        aria-label="Active Project"
        :value="activeProjectId"
        @change="switchProject(($event.target as HTMLSelectElement).value)"
      >
        <option v-for="p in projects" :key="p.id" :value="p.id">Project: {{ p.name }}</option>
      </select>
      <button type="button" class="btn" @click="newProjectDialog?.showModal()">+ Project</button>

      <select
        class="select"
        aria-label="Active Task"
        :value="settings.taskId"
        style="max-width: 170px"
        @change="setActiveTask(($event.target as HTMLSelectElement).value || null)"
      >
        <option value="">No Active Task</option>
        <option v-for="t in tasks" :key="t.id" :value="t.id">Task: {{ t.title }}</option>
      </select>

      <input
        v-model="settings.actorName"
        class="input mono"
        aria-label="Operator / Agent Actor Name"
        style="width: 105px"
        placeholder="actor"
        @change="updateActorSettings"
      />
      <select
        v-model="settings.actorKind"
        class="select"
        aria-label="Actor Kind"
        @change="updateActorSettings"
      >
        <option value="human">human</option>
        <option value="agent">agent</option>
      </select>

      <div class="spacer"></div>

      <button
        v-if="status"
        type="button"
        class="btn"
        :class="status.intercept_enabled ? 'btn-primary' : ''"
        @click="
          toggleInterceptConfig({
            enabled: !status.intercept_enabled,
            intercept_responses: status.intercept_responses,
            scope_only: status.intercept_scope_only,
          })
        "
      >
        Intercept: {{ status.intercept_enabled ? "ON" : "OFF" }}
        <span v-if="interceptQueue.length" class="badge-count hot">{{ interceptQueue.length }}</span>
      </button>
      <button type="button" class="btn" @click="exportCaCert">CA PEM</button>
      <button type="button" class="btn" @click="connDialog?.showModal()">Node</button>
    </header>

    <div class="workspace">
      <nav class="sidebar" aria-label="Workspace">
        <button type="button" class="nav-btn" :class="{ active: activeView === 'sitemap' }" @click="activeView = 'sitemap'">
          <span>0. Site Map</span>
          <span
            v-if="quickscanJobs.some((j) => j.status === 'running')"
            class="badge-count hot"
          >
            SCAN
          </span>
        </button>
        <button type="button" class="nav-btn" :class="{ active: activeView === 'history' }" @click="activeView = 'history'">
          <span>1. HTTP History</span>
          <span class="badge-count">{{ exchanges.length }}</span>
        </button>
        <button type="button" class="nav-btn" :class="{ active: activeView === 'intercept' }" @click="activeView = 'intercept'">
          <span>2. Intercept</span>
          <span class="badge-count" :class="{ hot: interceptQueue.length > 0 }">{{ interceptQueue.length }}</span>
        </button>
        <button type="button" class="nav-btn" :class="{ active: activeView === 'replay' }" @click="activeView = 'replay'">
          <span>3. Replay</span>
          <span class="badge-count">{{ replaySessions.length }}</span>
        </button>
        <button type="button" class="nav-btn" :class="{ active: activeView === 'websockets' }" @click="activeView = 'websockets'">
          <span>4. WebSockets</span>
        </button>
        <button type="button" class="nav-btn" :class="{ active: activeView === 'automate' }" @click="activeView = 'automate'">
          <span>5. Automate</span>
        </button>
        <button type="button" class="nav-btn" :class="{ active: activeView === 'scanner' }" @click="activeView = 'scanner'">
          <span>6. Findings</span>
          <span class="badge-count" :class="{ hot: findings.length > 0 }">{{ findings.length }}</span>
        </button>
        <button type="button" class="nav-btn" :class="{ active: activeView === 'scope' }" @click="activeView = 'scope'">
          <span>7. Scope &amp; Rewrite</span>
        </button>
        <button type="button" class="nav-btn" :class="{ active: activeView === 'decoder' }" @click="activeView = 'decoder'">
          <span>8. Decoder</span>
        </button>
        <button type="button" class="nav-btn" :class="{ active: activeView === 'comparer' }" @click="activeView = 'comparer'">
          <span>C. Comparer</span>
        </button>
        <button type="button" class="nav-btn" :class="{ active: activeView === 'tasks' }" @click="activeView = 'tasks'">
          <span>9. Tasks &amp; Audit</span>
          <span class="badge-count">{{ tasks.length }}</span>
        </button>

        <div class="spacer"></div>
        <button
          v-if="status"
          type="button"
          class="btn mono"
          style="justify-content: center; font-size: 11px"
          :class="
            updateInfo?.phase === 'installed_restart_required' ||
            updateInfo?.phase === 'update_available'
              ? 'btn-primary'
              : ''
          "
          :title="`About & Updates · Commit ${status.build_revision} · Compiled ${status.build_compiled_utc}`"
          @click="openAboutDialog"
        >
          <span v-if="updateInfo?.phase === 'installed_restart_required'">
            RESTART · v{{ updateInfo.installed_version }}
          </span>
          <span v-else-if="updateInfo?.phase === 'update_available'">
            UPDATE · v{{ updateInfo.latest_version }}
          </span>
          <span v-else>
            v{{ status.version }} · {{ status.build_revision.slice(0, 7) }}
          </span>
        </button>
        <div v-if="status" class="pill mono" style="justify-content: center">
          DB: {{ status.storage_backend }} · {{ status.peer_layer.mode }}
        </div>
      </nav>

      <main class="main-pane">
        <SiteMapView
          v-if="activeView === 'sitemap'"
          :client="client"
          :project-id="activeProjectId"
          :findings="findings"
          :quickscan-jobs="quickscanJobs"
          :refresh-tick="sitemapRefreshTick"
          @open-exchange="openExchangeFromChild"
          @open-findings="activeView = 'scanner'"
          @send-to-replay="sendExchangeToReplay"
          @send-to-automate="sendExchangeToAutomate"
          @run-active-scan="runActiveScan"
          @refresh-all="refreshProjectData"
          @notify="notify"
        />

        <HistoryView
          v-else-if="activeView === 'history'"
          :client="client"
          :project-id="activeProjectId"
          :exchanges="exchanges"
          :tasks="tasks"
          :selected-id="selectedExchangeId"
          @select="(id) => (selectedExchangeId = id)"
          @refresh="refreshHistory"
          @send-to-replay="sendExchangeToReplay"
          @send-to-automate="sendExchangeToAutomate"
          @send-to-comparer="sendToComparer"
          @run-active-scan="runActiveScan"
          @notify="notify"
        />

        <InterceptView
          v-else-if="activeView === 'intercept'"
          :client="client"
          :project-id="activeProjectId"
          :enabled="status?.intercept_enabled ?? false"
          :intercept-responses="status?.intercept_responses ?? false"
          :scope-only="status?.intercept_scope_only ?? false"
          :queue="interceptQueue"
          @toggle-config="toggleInterceptConfig"
          @refresh="refreshProjectData"
          @notify="notify"
        />

        <ReplayView
          v-else-if="activeView === 'replay'"
          :client="client"
          :project-id="activeProjectId"
          :sessions="replaySessions"
          :active-session-id="activeReplaySessionId"
          @select-session="(id) => (activeReplaySessionId = id)"
          @refresh-sessions="refreshProjectData"
          @send-to-comparer="sendToComparer"
          @notify="notify"
        />

        <WebSocketsView
          v-else-if="activeView === 'websockets'"
          :client="client"
          :project-id="activeProjectId"
          :exchanges="exchanges"
          @notify="notify"
        />

        <AutomateView
          v-else-if="activeView === 'automate'"
          :client="client"
          :project-id="activeProjectId"
          :initial-template="automateDraft"
          @open-exchange="openExchangeFromChild"
          @notify="notify"
        />

        <ScannerView
          v-else-if="activeView === 'scanner'"
          :client="client"
          :project-id="activeProjectId"
          :findings="findings"
          @open-exchange="openExchangeFromChild"
          @refresh="refreshProjectData"
          @notify="notify"
        />

        <ScopeView
          v-else-if="activeView === 'scope'"
          :client="client"
          :project-id="activeProjectId"
          @notify="notify"
        />

        <DecoderView
          v-else-if="activeView === 'decoder'"
          :client="client"
          @notify="notify"
        />

        <ComparerView
          v-else-if="activeView === 'comparer'"
          :client="client"
          :project-id="activeProjectId"
          :exchanges="exchanges"
          :left-seed="comparerLeftSeed"
          :right-seed="comparerRightSeed"
          @notify="notify"
        />

        <TasksAuditView
          v-else-if="activeView === 'tasks'"
          :client="client"
          :project-id="activeProjectId"
          :tasks="tasks"
          :active-task-id="status?.active_task_id ?? null"
          @refresh-tasks="refreshProjectData"
          @activate-task="setActiveTask"
          @notify="notify"
        />
      </main>
    </div>

    <div v-if="toastMsg" class="toast" role="status" aria-live="polite">{{ toastMsg }}</div>

    <dialog ref="newProjectDialog" class="modal">
      <form class="form-grid" @submit.prevent="createProject">
        <h2 style="margin: 0 0 6px; font-size: 16px">Create Isolated Project</h2>
        <input v-model="newProjectName" class="input" placeholder="Project name (e.g. acme-api-2026)" required />
        <input v-model="newProjectDesc" class="input" placeholder="Description / target notes" />
        <div class="form-row" style="justify-content: flex-end">
          <button type="button" class="btn" @click="newProjectDialog?.close()">Cancel</button>
          <button type="submit" class="btn btn-primary">Create &amp; Switch</button>
        </div>
      </form>
    </dialog>

    <dialog ref="connDialog" class="modal">
      <form class="form-grid" @submit.prevent="saveConnection">
        <h2 style="margin: 0 0 6px; font-size: 16px">Spidertron Node Connection</h2>
        <label class="form-grid">
          <span class="muted">Control API URL</span>
          <input v-model="settings.apiUrl" class="input mono" required />
        </label>
        <label class="form-grid">
          <span class="muted">Bearer Token (optional if --no-auth)</span>
          <input v-model="settings.token" class="input mono" type="password" />
        </label>
        <div class="form-row" style="justify-content: flex-end">
          <button type="button" class="btn" @click="connDialog?.close()">Cancel</button>
          <button type="submit" class="btn btn-primary">Reconnect</button>
        </div>
      </form>
    </dialog>

    <dialog ref="aboutDialog" class="modal">
      <div class="form-grid" style="min-width: 360px">
        <h2 style="margin: 0 0 6px; font-size: 16px">About Spidertron &amp; Updates</h2>
        <div v-if="status" class="mono" style="font-size: 12px; line-height: 1.6">
          <div>Version: <strong>v{{ status.version }}</strong></div>
          <div>Commit:  {{ status.build_revision }}</div>
          <div>Built:   {{ status.build_compiled_utc }}</div>
          <div>Node ID: {{ status.node_id }}</div>
          <div v-if="updateInfo">
            Auto-update: <strong>{{ updateInfo.auto_update_enabled ? "enabled" : "disabled" }}</strong>
          </div>
        </div>
        <div
          v-if="updateInfo"
          class="pill mono"
          :class="
            updateInfo.phase === 'installed_restart_required' || updateInfo.phase === 'up_to_date'
              ? 'ok'
              : updateInfo.phase === 'error'
                ? 'err'
                : ''
          "
          style="white-space: normal; line-height: 1.4; padding: 8px 10px"
        >
          <div>{{ updateInfo.message }}</div>
          <div v-if="updateInfo.phase === 'downloading'" style="margin-top: 4px">
            Downloaded {{ formatBytes(updateInfo.received_bytes) }}
            <span v-if="updateInfo.total_bytes">
              / {{ formatBytes(updateInfo.total_bytes) }}
              ({{ Math.round((updateInfo.received_bytes / Math.max(1, updateInfo.total_bytes)) * 100) }}%)
            </span>
          </div>
        </div>
        <div class="form-row" style="justify-content: flex-end; gap: 8px">
          <button type="button" class="btn" :disabled="updateBusy" @click="runUpdateCheck">
            {{ updateBusy ? "Working..." : "Check for Updates" }}
          </button>
          <button type="button" class="btn btn-primary" :disabled="updateBusy" @click="runUpdateApply">
            Install Update
          </button>
          <button type="button" class="btn" @click="aboutDialog?.close()">Close</button>
        </div>
      </div>
    </dialog>
  </div>
</template>

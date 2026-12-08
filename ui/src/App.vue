<script setup lang="ts">
import { computed, nextTick, onBeforeUnmount, onMounted, reactive, ref, watch } from "vue";
import {
  desktopNodeConnection,
  hydrateFromTauriIfAvailable,
  isTauriDesktop,
  openEmbeddedBrowser,
  loadConnectionSettings,
  saveConnectionSettings,
  SpidertronClient,
  triggerDesktopRestart,
} from "./api";
import AutomateView from "./components/AutomateView.vue";
import ComparerView from "./components/ComparerView.vue";
import DecoderView from "./components/DecoderView.vue";
import ArtifactView from "./components/ArtifactView.vue";
import BuildersView from "./components/BuildersView.vue";
import BrowserSessionsView from "./components/BrowserSessionsView.vue";
import HistoryView from "./components/HistoryView.vue";
import InterceptView from "./components/InterceptView.vue";
import ReplayView from "./components/ReplayView.vue";
import ScannerView from "./components/ScannerView.vue";
import ScopeView from "./components/ScopeView.vue";
import SiteMapView from "./components/SiteMapView.vue";
import TasksAuditView from "./components/TasksAuditView.vue";
import AgentsView from "./components/AgentsView.vue";
import WebSocketsView from "./components/WebSocketsView.vue";
import { createCoalescedRefresh } from "./coalescedRefresh";
import type {
  ComparerSeed,
  ArtifactSeed,
  RawReplaySeed,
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
  PairingPolicy,
  PairingRequestView,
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
  | "artifacts"
  | "builders"
  | "browser"
  | "comparer"
  | "tasks"
  | "agents";

const settings = reactive(loadConnectionSettings());
const client = new SpidertronClient(settings);

const PREFS_KEY = "spidertron.workbench.prefs.v1";
const VALID_VIEWS: NavView[] = [
  "sitemap",
  "history",
  "intercept",
  "replay",
  "websockets",
  "automate",
  "scanner",
  "scope",
  "decoder",
  "artifacts",
  "builders",
  "browser",
  "comparer",
  "tasks",
  "agents",
];

function loadWorkbenchPrefs(): { view: NavView; compactSidebar: boolean } {
  try {
    const raw = localStorage.getItem(PREFS_KEY);
    if (raw) {
      const p = JSON.parse(raw);
      const view = VALID_VIEWS.includes(p.view) ? (p.view as NavView) : "history";
      return { view, compactSidebar: Boolean(p.compactSidebar) };
    }
  } catch {
    // ignore corrupted storage
  }
  return { view: "history", compactSidebar: false };
}

const initialPrefs = loadWorkbenchPrefs();
const activeView = ref<NavView>(initialPrefs.view);
const compactSidebar = ref(initialPrefs.compactSidebar);
const navHistory = ref<NavView[]>([initialPrefs.view]);
const navHistoryIdx = ref(0);
let navigatingHistory = false;

watch([activeView, compactSidebar], ([v, compact]) => {
  try {
    localStorage.setItem(PREFS_KEY, JSON.stringify({ view: v, compactSidebar: compact }));
  } catch {
    // storage disabled
  }
});

watch(activeView, (next) => {
  if (navigatingHistory) return;
  const cur = navHistory.value[navHistoryIdx.value];
  if (cur !== next) {
    navHistory.value = [...navHistory.value.slice(0, navHistoryIdx.value + 1), next].slice(-30);
    navHistoryIdx.value = navHistory.value.length - 1;
  }
});

function navigateBack() {
  if (navHistoryIdx.value <= 0) return;
  navigatingHistory = true;
  navHistoryIdx.value -= 1;
  activeView.value = navHistory.value[navHistoryIdx.value];
  navigatingHistory = false;
}

function navigateForward() {
  if (navHistoryIdx.value >= navHistory.value.length - 1) return;
  navigatingHistory = true;
  navHistoryIdx.value += 1;
  activeView.value = navHistory.value[navHistoryIdx.value];
  navigatingHistory = false;
}

// Operational context counters (PAR-27: visible scope/sessions/pools context)
const scopeCount = ref(0);
const sessionsCount = ref(0);
const poolsCount = ref(0);

// Command Palette state (Ctrl+K / Cmd+K)
interface PaletteCommand {
  id: string;
  category: string;
  label: string;
  shortcut?: string;
  run: () => unknown;
}
const paletteDialog = ref<HTMLDialogElement | null>(null);
const paletteInput = ref<HTMLInputElement | null>(null);
const paletteQuery = ref("");
const paletteIdx = ref(0);

const wsConnected = ref(false);
const status = ref<NodeStatus | null>(null);
const projects = ref<Project[]>([]);
const activeProjectId = ref("");
const siteMapReportId = ref("");
const tasks = ref<TaskRecord[]>([]);
const exchanges = ref<ExchangeSummary[]>([]);
const selectedExchangeId = ref<string | null>(null);
const interceptQueue = ref<PendingInterceptView[]>([]);
const replaySessions = ref<ReplaySession[]>([]);
const activeReplaySessionId = ref<string | null>(null);
const findings = ref<FindingRecord[]>([]);
const findingsProjectId = ref<string | null>(null);
const findingsReport = ref<QuickScanJobRecord | null>(null);
function openProjectFindings() {
  findingsReport.value = null;
  activeView.value = "scanner";
}
function openReportFindings(job: QuickScanJobRecord) {
  if (job.project_id !== activeProjectId.value) return;
  findingsReport.value = job;
  activeView.value = "scanner";
}
watch(activeView, view => {
  if (view !== "scanner") findingsReport.value = null;
});
const showAllReports = ref(false);
watch(activeProjectId, () => {
  showAllReports.value = false;
  siteMapReportId.value = "";
  findingsProjectId.value = null;
  findingsReport.value = null;
});
const quickscanJobs = ref<QuickScanJobRecord[]>([]);
function selectSiteMapReport(job: QuickScanJobRecord) {
  if (job.project_id !== activeProjectId.value) return;
  // Older jobs may no longer be in the desktop's recent-event window.
  const cached = quickscanJobs.value.find(stored => stored.id === job.id && stored.project_id === job.project_id);
  if (!cached) {
    quickscanJobs.value = [...quickscanJobs.value, job];
  } else if (cached.status === "running" && job.status !== "running") {
    quickscanJobs.value = quickscanJobs.value.map(stored => stored === cached ? job : stored);
  }
  siteMapReportId.value = job.id;
}

const selectedFindingsReport = computed(() => {
  const selected = findingsReport.value;
  if (!selected || selected.project_id !== activeProjectId.value) return null;
  return quickscanJobs.value.find(job => job.id === selected.id && job.project_id === selected.project_id) ?? selected;
});
let projectRefreshVersion = 0;
const sitemapRefreshTick = ref(0);
const automateDraft = ref<{ host: string; port: number; useTls: boolean; raw: string } | null>(null);
const comparerLeftSeed = ref<ComparerSeed | null>(null);
const artifactSeed = ref<ArtifactSeed | null>(null);
const comparerRightSeed = ref<ComparerSeed | null>(null);

const toastMsg = ref("");
let toastTimer: number | undefined;

// Agent pairing: requests stay on screen until the operator decides them.
const pairingRequests = ref<PairingRequestView[]>([]);
const pairingPolicy = ref<PairingPolicy | null>(null);
const pairingTick = ref(0);
const pendingPairings = computed(() => pairingRequests.value.filter((r) => r.status === "pending"));

async function loadPairing() {
  try {
    const overview = await client.get<{ policy: PairingPolicy; requests: PairingRequestView[] }>("/api/pairing");
    // A node without pairing answers with something else; treat that as nothing to show.
    pairingPolicy.value = overview?.policy ?? null;
    pairingRequests.value = Array.isArray(overview?.requests) ? overview.requests : [];
  } catch {
    // A credential that is not an unrestricted admin cannot see pairing; show nothing.
    pairingPolicy.value = null;
    pairingRequests.value = [];
  }
}

function onPairingUpdated(view: PairingRequestView) {
  const known = pairingRequests.value.some((r) => r.id === view.id);
  pairingRequests.value = [view, ...pairingRequests.value.filter((r) => r.id !== view.id)]
    .sort((a, b) => b.created_at_ms - a.created_at_ms);
  pairingTick.value += 1;
  if (!known && view.status === "pending") {
    notify(`Agent '${view.agent_name}' is asking to pair`);
  } else if (view.decided_by === "policy" && !view.collected && view.status !== "expired") {
    notify(`Agent '${view.agent_name}' was ${view.status} by the pairing policy`);
  }
}

async function approvePairing(id: string, role = "") {
  try {
    onPairingUpdated(await client.post<PairingRequestView>(`/api/pairing/requests/${id}/approve`, role ? { role } : {}));
  } catch (err) {
    notify(`Approve failed: ${String(err)}`);
    void loadPairing();
  }
}

async function rejectPairing(id: string) {
  try {
    onPairingUpdated(await client.post<PairingRequestView>(`/api/pairing/requests/${id}/reject`));
  } catch (err) {
    notify(`Reject failed: ${String(err)}`);
    void loadPairing();
  }
}

async function setPairingPolicy(policy: PairingPolicy) {
  try {
    pairingPolicy.value = await client.put<PairingPolicy>("/api/pairing/policy", policy);
    notify(`New pairing requests: ${policy.mode.replace("_", " ")}`);
  } catch (err) {
    notify(`Pairing policy not saved: ${String(err)}`);
  }
}
let disconnectWs: (() => void) | null = null;
let lastHistoryQuery: Record<string, string> = {};
let historyQueryVersion = 0;
let disposed = false;
const historyRefresh = createCoalescedRefresh(loadHistory, 250, (err) => {
  notify(`History query error: ${String(err)}`);
});

const newProjectDialog = ref<HTMLDialogElement | null>(null);
const newProjectName = ref("");
const newProjectDesc = ref("");
const connDialog = ref<HTMLDialogElement | null>(null);
const aboutDialog = ref<HTMLDialogElement | null>(null);
const updateInfo = ref<UpdateStatusSnapshot | null>(null);
const updateBusy = ref(false);
const restarting = ref(false);
let updatePollTimer: number | undefined;

function notify(msg: string) {
  toastMsg.value = msg;
  if (toastTimer) window.clearTimeout(toastTimer);
  toastTimer = window.setTimeout(() => {
    toastMsg.value = "";
  }, 3200);
}

// What the Node dialog shows as this connection's actual addresses. In the desktop they come
// from the embedded node (`get_node_connection`); in a browser, from the URL in use and
// the node's reported proxy address.
const connectedApiUrl = ref("");
const desktopProxyAddr = ref("");
const nodeProxyAddr = computed(() => desktopProxyAddr.value || status.value?.proxy_addr || "");
const showNodeToken = ref(false);

async function copyText(text: string, what: string) {
  try {
    await navigator.clipboard.writeText(text);
    notify(`Copied ${what}`);
  } catch {
    notify(`Could not reach the clipboard; select ${what} and copy it by hand`);
  }
}

function openAgentsFromNodeDialog() {
  connDialog.value?.close();
  activeView.value = "agents";
}

async function bootstrap() {
  historyQueryVersion += 1;
  historyRefresh.cancel();
  const hydrated = await hydrateFromTauriIfAvailable({ ...settings });
  Object.assign(settings, hydrated);
  saveConnectionSettings(settings);
  connectedApiUrl.value = settings.apiUrl;
  desktopProxyAddr.value = desktopNodeConnection()?.proxyAddr ?? "";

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
    if (activeProjectId.value !== projResp.active_project_id) {
      historyQueryVersion += 1;
      historyRefresh.cancel();
      activeProjectId.value = projResp.active_project_id;
    }
    settings.taskId = st.active_task_id ?? "";
    if (upd) updateInfo.value = upd;
    void loadPairing();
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

// A scan job keeps its tasks current on the node; reread them at most twice a second.
let taskRefreshTimer: number | undefined;
function pidOf(job: QuickScanJobRecord): string {
  return job.project_id;
}
function scheduleTaskRefresh(pid: string) {
  if (taskRefreshTimer !== undefined) return;
  taskRefreshTimer = window.setTimeout(async () => {
    taskRefreshTimer = undefined;
    try {
      const list = await client.get<TaskRecord[]>(`/api/projects/${pid}/tasks`);
      if (activeProjectId.value === pid) tasks.value = list;
    } catch {
      // The next job update tries again.
    }
  }, 500);
}

async function openBrowser() {
  if (!isTauriDesktop()) {
    notify(`The embedded browser needs the desktop app. Point another browser at the proxy${status.value?.proxy_addr ? ` ${status.value.proxy_addr}` : ""} instead.`);
    return;
  }
  try {
    await openEmbeddedBrowser();
  } catch (e) {
    notify(`Could not open the browser: ${e instanceof Error ? e.message : String(e)}`);
  }
}

async function runRestart() {
  if (restarting.value) return;
  restarting.value = true;
  try {
    if (isTauriDesktop()) {
      notify("Restarting Spidertron to load the updated build...");
      await triggerDesktopRestart();
      return;
    }

    // Standalone browser UI connected to headless spidertrond
    notify("Restarting spidertrond...");
    await client.post<{ restarting: boolean; message: string }>("/api/update/restart", {});

    const deadline = Date.now() + 20_000;
    await new Promise((r) => window.setTimeout(r, 700));
    while (Date.now() < deadline) {
      try {
        const nextStatus = await client.get<NodeStatus>("/api/status");
        status.value = nextStatus;
        aboutDialog.value?.close();
        restarting.value = false;
        await bootstrap();
        notify(`Spidertron restarted on v${nextStatus.version}`);
        return;
      } catch {
        await new Promise((r) => window.setTimeout(r, 500));
      }
    }
    restarting.value = false;
    notify("Restart requested; reload the page once spidertrond comes back online.");
  } catch (err) {
    restarting.value = false;
    notify(`Restart failed: ${String(err)}`);
  }
}

function onSidebarVersionClick() {
  if (updateInfo.value?.phase === "installed_restart_required") {
    void runRestart();
  } else {
    openAboutDialog();
  }
}

function formatBytes(n: number): string {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KiB`;
  return `${(n / (1024 * 1024)).toFixed(2)} MiB`;
}

async function toggleReportList() {
  const pid = activeProjectId.value;
  const all = !showAllReports.value;
  showAllReports.value = all;
  try {
    await refreshProjectData();
  } catch (error) {
    if (pid === activeProjectId.value && showAllReports.value === all) {
      showAllReports.value = !all;
      notify(`Could not load saved reports: ${String(error)}`);
    }
  }
}

async function refreshProjectData() {
  const pid = activeProjectId.value;
  if (!pid) return;
  const refreshVersion = ++projectRefreshVersion;
  const findingsAtStart = findings.value;
  const jobsAtStart = new Map(quickscanJobs.value.map(job => [job.id, job]));
  const [, taskList, qList, repList, findList, qsList, scopes, sessWs, pools] = await Promise.all([
    historyRefresh.flush(),
    client.get<TaskRecord[]>(`/api/projects/${pid}/tasks`),
    client.get<PendingInterceptView[]>(`/api/projects/${pid}/intercept`),
    client.get<ReplaySession[]>(`/api/projects/${pid}/replay`),
    client.get<FindingRecord[]>(`/api/projects/${pid}/findings`),
    client.get<QuickScanJobRecord[]>(`/api/projects/${pid}/quickscan${showAllReports.value ? "" : "?recent=30"}`),
    client.get<unknown[]>(`/api/projects/${pid}/scope`).catch(() => []),
    client.get<{ sessions?: unknown[] }>(`/api/projects/${pid}/sessions/workspace`).catch(() => ({ sessions: [] })),
    client.get<unknown[]>(`/api/projects/${pid}/pools`).catch(() => []),
  ]);
  if (disposed || activeProjectId.value !== pid) return;
  tasks.value = taskList;
  interceptQueue.value = qList;
  replaySessions.value = repList;
  if (!activeReplaySessionId.value && repList.length) {
    activeReplaySessionId.value = repList[0].id;
  }
  if (refreshVersion === projectRefreshVersion) {
    if (findings.value === findingsAtStart) {
      findings.value = findList;
    } else {
      const known = new Set([...findingsAtStart, ...findList].map(finding => finding.id));
      const arrived = findings.value.filter(finding => finding.project_id === pid && !known.has(finding.id));
      findings.value = [...arrived, ...findList];
    }
    findingsProjectId.value = pid;
    const snapshot = new Map(qsList.map(job => [job.id, job]));
    // A job may finish over WebSocket while the other project requests are still loading.
    const updates = quickscanJobs.value.filter(job => {
      if (job.project_id !== pid || jobsAtStart.get(job.id) === job) return false;
      const stored = snapshot.get(job.id);
      return !stored || job.status !== "running" || stored.status === "running";
    });
    for (const job of updates) snapshot.delete(job.id);
    const merged = [...updates, ...snapshot.values()];
    const selected = quickscanJobs.value.find(job => job.id === siteMapReportId.value && job.project_id === pid);
    if (selected && !merged.some(job => job.id === selected.id)) merged.push(selected);
    quickscanJobs.value = merged;
  }
  scopeCount.value = Array.isArray(scopes) ? scopes.length : 0;
  sessionsCount.value = Array.isArray(sessWs?.sessions) ? sessWs.sessions.length : 0;
  poolsCount.value = Array.isArray(pools) ? pools.length : 0;
}

async function fetchExchanges(query: Record<string, string>, projectId: string): Promise<ExchangeSummary[]> {
  const qs = new URLSearchParams(query);
  return client.get<ExchangeSummary[]>(
    `/api/projects/${projectId}/exchanges?${qs.toString()}`
  );
}

async function refreshHistory(query: Record<string, string>) {
  lastHistoryQuery = { ...query };
  historyQueryVersion += 1;
  await historyRefresh.flush();
}

async function loadHistory() {
  const projectId = activeProjectId.value;
  const version = historyQueryVersion;
  if (!projectId) return;
  const isCurrent = () => !disposed && projectId === activeProjectId.value && version === historyQueryVersion;
  try {
    const list = await fetchExchanges(lastHistoryQuery, projectId);
    if (isCurrent()) exchanges.value = list;
  } catch (err) {
    if (isCurrent()) notify(`History query error: ${String(err)}`);
  }
}

function matchesActiveHistoryFilter(ex: ExchangeSummary, q: Record<string, string>): boolean {
  if (q.in_scope_only === "true" && !ex.in_scope) return false;
  if (q.websockets_only === "true" && !ex.is_websocket) return false;
  if (q.host && !ex.host.toLowerCase().includes(q.host.toLowerCase())) return false;
  if (q.method && ex.method.toUpperCase() !== q.method.toUpperCase()) return false;
  if (q.source && ex.source.toLowerCase() !== q.source.toLowerCase()) return false;
  if (q.actor_name && ex.actor_name.toLowerCase() !== q.actor_name.toLowerCase()) return false;
  if (q.attribution_basis && (ex.attribution_basis ?? "unknown") !== q.attribution_basis) return false;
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
        historyRefresh.schedule();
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
    if (f.project_id === activeProjectId.value && !findings.value.some(saved => saved.id === f.id && saved.project_id === f.project_id)) {
      findings.value = [f, ...findings.value];
      sitemapRefreshTick.value += 1;
    }
  } else if (ev.type === "quick_scan_updated") {
    const job = ev.data as QuickScanJobRecord;
    if (job.project_id === activeProjectId.value) {
      const ordered = [job, ...quickscanJobs.value.filter(existing => existing.id !== job.id)];
      quickscanJobs.value = ordered.filter((entry, index) => showAllReports.value || index < 30 || entry.status === "running" || entry.id === siteMapReportId.value);
      sitemapRefreshTick.value += 1;
      scheduleTaskRefresh(pidOf(job));
    }
  } else if (ev.type === "update_status_changed") {
    updateInfo.value = ev.data as UpdateStatusSnapshot;
  } else if (ev.type === "pairing_updated") {
    onPairingUpdated(ev.data as PairingRequestView);
  } else if (ev.type === "resync_required") {
    notify("Event stream cursor lagged — refreshing workbench state");
    void refreshAll();
  }
}

async function switchProject(pid: string) {
  await client.post("/api/projects/active", { project_id: pid });
  historyQueryVersion += 1;
  historyRefresh.cancel();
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
    historyQueryVersion += 1;
    historyRefresh.cancel();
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
  // The actor name only names this desktop's own Control API calls (an operator claim).
  // Proxy traffic without a credential is recorded as "unattributed" by the node.
  await client.post("/api/tasks/active", { task_id: taskId });
  if (status.value) status.value.active_task_id = taskId;
}

function updateActorSettings() {
  saveConnectionSettings(settings);
  client.post("/api/tasks/active", { task_id: settings.taskId || null });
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

/** Open a built raw request in a new Replay session (nothing is sent until Send). */
async function openRawInReplay(seed: RawReplaySeed) {
  try {
    const created = await client.post<ReplaySession>(`/api/projects/${activeProjectId.value}/replay`, {
      name: seed.name,
      target_host: seed.host,
      target_port: seed.port,
      use_tls: seed.useTls,
      raw_request_base64: seed.rawBase64,
      auto_content_length: true,
    });
    replaySessions.value = [created, ...replaySessions.value];
    activeReplaySessionId.value = created.id;
    activeView.value = "replay";
    notify("Opened the built request in Replay");
  } catch (err) {
    notify(`Could not open Replay: ${err}`);
  }
}

function sendToArtifacts(seed: ArtifactSeed) {
  artifactSeed.value = { ...seed };
  activeView.value = "artifacts";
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

async function runActiveScan(exchangeId: string, allowStateChanging: boolean) {
  try {
    const res = await client.post<{ probes_sent: number; findings: FindingRecord[] }>(
      `/api/projects/${activeProjectId.value}/scan/active`,
      { exchange_id: exchangeId, allow_state_changing: allowStateChanging }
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

async function openJwtReplayResult(eid: string) {
  const projectId = activeProjectId.value;
  await refreshHistory({});
  if (projectId !== activeProjectId.value) return;
  selectedExchangeId.value = eid;
  activeView.value = "history";
  notify("JWT replay recorded and opened in History");
}

function saveConnection() {
  saveConnectionSettings(settings);
  connDialog.value?.close();
  bootstrap();
}

function downloadTextFile(filename: string, content: string, mime: string) {
  const blob = new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
}

async function exportProjectArchive(redact: boolean) {
  try {
    const res = await client.post<{ archive: unknown; content_sha256: string }>(
      `/api/projects/${activeProjectId.value}/archive/export`,
      { redact }
    );
    downloadTextFile(
      `spidertron-archive${redact ? "-redacted" : ""}.json`,
      JSON.stringify(res.archive, null, 2),
      "application/json"
    );
    notify(`Exported archive (${res.content_sha256.slice(0, 12)}…)`);
  } catch (err) {
    notify(`Archive export failed: ${String(err)}`);
  }
}

async function exportInterchange(kind: "har" | "burp-xml") {
  try {
    const res = await client.get<{ content: string; exchanges_count: number }>(
      `/api/projects/${activeProjectId.value}/export/${kind}`
    );
    const ext = kind === "har" ? "har" : "xml";
    const mime = kind === "har" ? "application/json" : "application/xml";
    downloadTextFile(`spidertron-traffic.${ext}`, res.content, mime);
    notify(`Exported ${res.exchanges_count} exchange(s) as ${kind.toUpperCase()}`);
  } catch (err) {
    notify(`Export ${kind} failed: ${String(err)}`);
  }
}

const paletteCommands = computed<PaletteCommand[]>(() => [
  { id: "nav-sitemap", category: "View", label: "Go to Site Map & Quickscan", shortcut: "Alt+0", run: () => (activeView.value = "sitemap") },
  { id: "nav-history", category: "View", label: "Go to HTTP History (HTTPQL)", shortcut: "Alt+1", run: () => (activeView.value = "history") },
  { id: "nav-intercept", category: "View", label: "Go to Live Intercept", shortcut: "Alt+2", run: () => (activeView.value = "intercept") },
  { id: "nav-replay", category: "View", label: "Go to Replay (Repeater)", shortcut: "Alt+3", run: () => (activeView.value = "replay") },
  { id: "nav-ws", category: "View", label: "Go to WebSockets", shortcut: "Alt+4", run: () => (activeView.value = "websockets") },
  { id: "nav-automate", category: "View", label: "Go to Automate / Fuzzer", shortcut: "Alt+5", run: () => (activeView.value = "automate") },
  { id: "nav-scanner", category: "View", label: "Go to Findings & Reports", shortcut: "Alt+6", run: openProjectFindings },
  { id: "nav-scope", category: "View", label: "Go to Scope, Rewrite & Routing", shortcut: "Alt+7", run: () => (activeView.value = "scope") },
  { id: "nav-decoder", category: "View", label: "Go to Decoder & Inspector", shortcut: "Alt+8", run: () => (activeView.value = "decoder") },
  { id: "nav-artifacts", category: "View", label: "Go to Artifact Analysis (files, images, archives, KeePass)", shortcut: "Alt+F", run: () => (activeView.value = "artifacts") },
  { id: "nav-browser", category: "View", label: "Go to Browser Sessions (headless, project-bound)", shortcut: "Alt+W", run: () => (activeView.value = "browser") },
  { id: "nav-builders", category: "View", label: "Go to Upload Builders (multipart, ZIP, tar)", shortcut: "Alt+U", run: () => (activeView.value = "builders") },
  { id: "nav-comparer", category: "View", label: "Go to Comparer", shortcut: "Alt+C", run: () => (activeView.value = "comparer") },
  { id: "nav-tasks", category: "View", label: "Go to Tasks & Audit Ledger", shortcut: "Alt+9", run: () => (activeView.value = "tasks") },
  { id: "nav-agents", category: "View", label: "Go to Agents & Pairing", shortcut: "Alt+A", run: () => (activeView.value = "agents") },
  {
    id: "act-intercept",
    category: "Action",
    label: status.value?.intercept_enabled ? "Turn Intercept OFF" : "Turn Intercept ON",
    run: () => {
      if (!status.value) return;
      return toggleInterceptConfig({
        enabled: !status.value.intercept_enabled,
        intercept_responses: status.value.intercept_responses,
        scope_only: status.value.intercept_scope_only,
      });
    },
  },
  { id: "act-refresh", category: "Action", label: "Refresh Workbench State", run: () => refreshAll() },
  { id: "act-new-proj", category: "Project", label: "Create Isolated Project...", run: () => newProjectDialog.value?.showModal() },
  { id: "act-export-arch", category: "Export", label: "Export Versioned Project Archive (Full)", run: () => exportProjectArchive(false) },
  { id: "act-export-arch-red", category: "Export", label: "Export Redacted Project Archive", run: () => exportProjectArchive(true) },
  { id: "act-export-har", category: "Export", label: "Export Traffic as HAR 1.2", run: () => exportInterchange("har") },
  { id: "act-export-burp", category: "Export", label: "Export Traffic as Burp XML", run: () => exportInterchange("burp-xml") },
  { id: "act-ca", category: "System", label: "Download Local Root CA (PEM)", run: () => exportCaCert() },
  { id: "act-sidebar", category: "Layout", label: compactSidebar.value ? "Expand Sidebar Labels" : "Compact Sidebar", run: () => (compactSidebar.value = !compactSidebar.value) },
  { id: "act-browser", category: "Action", label: "Open Embedded Browser (traffic logged through the proxy)", shortcut: "Alt+B", run: () => void openBrowser() },
  { id: "act-back", category: "Navigation", label: "Navigate Back", shortcut: "Alt+←", run: () => navigateBack() },
  { id: "act-fwd", category: "Navigation", label: "Navigate Forward", shortcut: "Alt+→", run: () => navigateForward() },
  { id: "act-node", category: "System", label: "Configure Node Connection...", run: () => connDialog.value?.showModal() },
  { id: "act-about", category: "System", label: "About Spidertron & Updates", run: () => openAboutDialog() },
]);

const filteredPalette = computed(() => {
  const q = paletteQuery.value.trim().toLowerCase();
  if (!q) return paletteCommands.value;
  return paletteCommands.value.filter(
    (c) => c.label.toLowerCase().includes(q) || c.category.toLowerCase().includes(q)
  );
});

watch(paletteQuery, () => {
  paletteIdx.value = 0;
});

function openPalette() {
  paletteQuery.value = "";
  paletteIdx.value = 0;
  paletteDialog.value?.showModal();
  void nextTick(() => paletteInput.value?.focus());
}

function runPaletteCommand(cmd: PaletteCommand | undefined) {
  if (!cmd) return;
  paletteDialog.value?.close();
  void cmd.run();
}

function onPaletteKeydown(e: KeyboardEvent) {
  const list = filteredPalette.value;
  if (e.key === "ArrowDown") {
    e.preventDefault();
    if (list.length) paletteIdx.value = (paletteIdx.value + 1) % list.length;
  } else if (e.key === "ArrowUp") {
    e.preventDefault();
    if (list.length) paletteIdx.value = (paletteIdx.value - 1 + list.length) % list.length;
  } else if (e.key === "Enter") {
    e.preventDefault();
    runPaletteCommand(list[paletteIdx.value]);
  }
}

function onGlobalKeydown(e: KeyboardEvent) {
  if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") {
    e.preventDefault();
    if (paletteDialog.value?.open) {
      paletteDialog.value.close();
    } else {
      openPalette();
    }
    return;
  }
  if (!e.altKey) return;
  if (e.key === "ArrowLeft") {
    e.preventDefault();
    navigateBack();
    return;
  }
  if (e.key === "ArrowRight") {
    e.preventDefault();
    navigateForward();
    return;
  }
  if (e.key === "b" || e.key === "B") {
    e.preventDefault();
    void openBrowser();
    return;
  }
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
    "f": "artifacts",
    "F": "artifacts",
    "u": "builders",
    "U": "builders",
    "w": "browser",
    "W": "browser",
    "c": "comparer",
    "C": "comparer",
    "9": "tasks",
    "a": "agents",
    "A": "agents",
  };
  if (map[e.key]) {
    e.preventDefault();
    if (map[e.key] === "scanner") openProjectFindings();
    else activeView.value = map[e.key];
  }
}

onMounted(() => {
  window.addEventListener("keydown", onGlobalKeydown);
  bootstrap();
});

onBeforeUnmount(() => {
  disposed = true;
  historyRefresh.dispose();
  window.removeEventListener("keydown", onGlobalKeydown);
  if (disconnectWs) disconnectWs();
  if (updatePollTimer) window.clearInterval(updatePollTimer);
});
</script>

<template>
  <div class="app-shell">
    <a class="skip-link" href="#main-workspace">Skip to main workspace</a>
    <header class="topbar">
      <span class="brand-mark">
        <img class="brand-icon" src="/spidertron.svg" alt="" width="24" height="24" aria-hidden="true" />
        SPIDERTRON
      </span>
      <span class="pill" :class="wsConnected ? 'ok' : 'err'" role="status">
        {{ wsConnected ? "● NODE LIVE" : "✕ DISCONNECTED" }}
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
        title="Names your own Control API requests (recorded as an operator claim). Proxy traffic without a credential is recorded as 'unattributed'."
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
        :aria-pressed="status.intercept_enabled"
        @click="
          toggleInterceptConfig({
            enabled: !status.intercept_enabled,
            intercept_responses: status.intercept_responses,
            scope_only: status.intercept_scope_only,
          })
        "
      >
        {{ status.intercept_enabled ? "● Intercept: ON" : "○ Intercept: OFF" }}
        <span v-if="interceptQueue.length" class="badge-count hot">{{ interceptQueue.length }}</span>
      </button>
      <button type="button" class="btn mono" title="Command Palette (Ctrl+K)" @click="openPalette">
        ⌘K
      </button>
      <button type="button" class="btn" @click="exportCaCert">CA PEM</button>
      <button type="button" class="btn" @click="connDialog?.showModal()">Node</button>
    </header>

    <div class="workspace" :class="{ 'sidebar-compact': compactSidebar }">
      <nav class="sidebar" aria-label="Workspace">
        <button type="button" class="nav-btn" :class="{ active: activeView === 'sitemap' }" :aria-current="activeView === 'sitemap' ? 'page' : undefined" title="0. Site Map (Alt+0)" @click="activeView = 'sitemap'">
          <span>0<span class="nav-label">. Site Map</span></span>
          <span
            v-if="quickscanJobs.some((j) => j.status === 'running')"
            class="badge-count hot"
          >
            SCAN
          </span>
        </button>
        <button type="button" class="nav-btn" :class="{ active: activeView === 'history' }" :aria-current="activeView === 'history' ? 'page' : undefined" title="1. HTTP History (Alt+1)" @click="activeView = 'history'">
          <span>1<span class="nav-label">. HTTP History</span></span>
          <span class="badge-count">{{ exchanges.length }}</span>
        </button>
        <button type="button" class="nav-btn" :class="{ active: activeView === 'intercept' }" :aria-current="activeView === 'intercept' ? 'page' : undefined" title="2. Intercept (Alt+2)" @click="activeView = 'intercept'">
          <span>2<span class="nav-label">. Intercept</span></span>
          <span class="badge-count" :class="{ hot: interceptQueue.length > 0 }">{{ interceptQueue.length }}</span>
        </button>
        <button type="button" class="nav-btn" :class="{ active: activeView === 'replay' }" :aria-current="activeView === 'replay' ? 'page' : undefined" title="3. Replay (Alt+3)" @click="activeView = 'replay'">
          <span>3<span class="nav-label">. Replay</span></span>
          <span class="badge-count">{{ replaySessions.length }}</span>
        </button>
        <button type="button" class="nav-btn" :class="{ active: activeView === 'websockets' }" :aria-current="activeView === 'websockets' ? 'page' : undefined" title="4. WebSockets (Alt+4)" @click="activeView = 'websockets'">
          <span>4<span class="nav-label">. WebSockets</span></span>
        </button>
        <button type="button" class="nav-btn" :class="{ active: activeView === 'automate' }" :aria-current="activeView === 'automate' ? 'page' : undefined" title="5. Automate (Alt+5)" @click="activeView = 'automate'">
          <span>5<span class="nav-label">. Automate</span></span>
        </button>
        <button type="button" class="nav-btn" :class="{ active: activeView === 'scanner' }" :aria-current="activeView === 'scanner' ? 'page' : undefined" title="6. Findings (Alt+6)" @click="openProjectFindings">
          <span>6<span class="nav-label">. Findings</span></span>
          <span class="badge-count" :class="{ hot: findings.length > 0 }">{{ findings.length }}</span>
        </button>
        <button type="button" class="nav-btn" :class="{ active: activeView === 'scope' }" :aria-current="activeView === 'scope' ? 'page' : undefined" title="7. Scope & Rewrite (Alt+7)" @click="activeView = 'scope'">
          <span>7<span class="nav-label">. Scope &amp; Rewrite</span></span>
        </button>
        <button type="button" class="nav-btn" :class="{ active: activeView === 'decoder' }" :aria-current="activeView === 'decoder' ? 'page' : undefined" title="8. Decoder (Alt+8)" @click="activeView = 'decoder'">
          <span>8<span class="nav-label">. Decoder</span></span>
        </button>
        <button type="button" class="nav-btn" :class="{ active: activeView === 'artifacts' }" :aria-current="activeView === 'artifacts' ? 'page' : undefined" title="F. Artifact analysis (Alt+F)" @click="activeView = 'artifacts'">
          <span>F<span class="nav-label">. Artifacts</span></span>
        </button>
        <button type="button" class="nav-btn" :class="{ active: activeView === 'builders' }" :aria-current="activeView === 'builders' ? 'page' : undefined" title="U. Upload builders (Alt+U)" @click="activeView = 'builders'">
          <span>U<span class="nav-label">. Builders</span></span>
        </button>
        <button type="button" class="nav-btn" :class="{ active: activeView === 'browser' }" :aria-current="activeView === 'browser' ? 'page' : undefined" title="W. Browser sessions (Alt+W)" @click="activeView = 'browser'">
          <span>W<span class="nav-label">. Browser Sessions</span></span>
        </button>
        <button type="button" class="nav-btn" :class="{ active: activeView === 'comparer' }" :aria-current="activeView === 'comparer' ? 'page' : undefined" title="C. Comparer (Alt+C)" @click="activeView = 'comparer'">
          <span>C<span class="nav-label">. Comparer</span></span>
        </button>
        <button type="button" class="nav-btn" :class="{ active: activeView === 'tasks' }" :aria-current="activeView === 'tasks' ? 'page' : undefined" title="9. Tasks & Audit (Alt+9)" @click="activeView = 'tasks'">
          <span>9<span class="nav-label">. Tasks &amp; Audit</span></span>
          <span class="badge-count">{{ tasks.length }}</span>
        </button>
        <button type="button" class="nav-btn" :class="{ active: activeView === 'agents' }" :aria-current="activeView === 'agents' ? 'page' : undefined" title="A. Agents & Pairing (Alt+A)" @click="activeView = 'agents'">
          <span>A<span class="nav-label">. Agents</span></span>
          <span v-if="pendingPairings.length" class="badge-count hot">{{ pendingPairings.length }}</span>
        </button>
        <button type="button" class="nav-btn" title="Open a browser window whose traffic is logged through the proxy (Alt+B)" @click="openBrowser">
          <span>B<span class="nav-label">. Open Browser</span></span>
        </button>

        <div class="spacer"></div>
        <div v-if="!compactSidebar" class="ops-context" aria-label="Operational Context">
          <div class="pill mono" :class="scopeCount > 0 ? 'ok' : 'warn'" style="justify-content: space-between">
            <span>Scope</span>
            <span>{{ scopeCount > 0 ? `${scopeCount} rule(s)` : "OPEN" }}</span>
          </div>
          <div class="pill mono" style="justify-content: space-between">
            <span>Sessions / Pools</span>
            <span>{{ sessionsCount }} / {{ poolsCount }}</span>
          </div>
        </div>
        <button
          type="button"
          class="btn mono"
          style="justify-content: center; font-size: 11px"
          :title="compactSidebar ? 'Expand sidebar' : 'Compact sidebar'"
          @click="compactSidebar = !compactSidebar"
        >
          {{ compactSidebar ? "»" : "« Compact" }}
        </button>
        <button
          v-if="status"
          type="button"
          class="btn mono"
          style="justify-content: center; font-size: 11px"
          :disabled="restarting"
          :class="
            updateInfo?.phase === 'installed_restart_required' ||
            updateInfo?.phase === 'update_available'
              ? 'btn-primary'
              : ''
          "
          :title="
            updateInfo?.phase === 'installed_restart_required'
              ? `Restart Spidertron now to launch v${updateInfo.installed_version}`
              : `About & Updates · Commit ${status.build_revision} · Compiled ${status.build_compiled_utc}`
          "
          @click="onSidebarVersionClick"
        >
          <span v-if="restarting">RESTARTING...</span>
          <span v-else-if="updateInfo?.phase === 'installed_restart_required'">
            ↻ RESTART · v{{ updateInfo.installed_version }}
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

      <main id="main-workspace" class="main-pane" tabindex="-1">
        <SiteMapView
          v-if="activeView === 'sitemap'"
          :client="client"
          :project-id="activeProjectId"
          :project-findings="findingsProjectId === activeProjectId ? findings : null"
          v-model:report-job-id="siteMapReportId"
          :quickscan-jobs="quickscanJobs"
          :all-reports="showAllReports"
          @toggle-report-list="toggleReportList"
          :refresh-tick="sitemapRefreshTick"
          @open-exchange="openExchangeFromChild"
          @select-report="selectSiteMapReport"
          @open-findings="openReportFindings"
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
          @send-to-artifacts="sendToArtifacts"
          @jwt-replayed="openJwtReplayResult"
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
          :findings="findingsProjectId === activeProjectId ? findings : []"
          :report="selectedFindingsReport"
          @clear-report="findingsReport = null"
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

        <BuildersView
          v-else-if="activeView === 'builders'"
          :client="client"
          @notify="notify"
          @open-in-replay="openRawInReplay"
        />

        <BrowserSessionsView
          v-else-if="activeView === 'browser'"
          :client="client"
          :project-id="activeProjectId"
          @notify="notify"
          @open-exchange="openExchangeFromChild"
        />

        <ArtifactView
          v-else-if="activeView === 'artifacts'"
          :client="client"
          :project-id="activeProjectId"
          :seed="artifactSeed"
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
          :jobs="quickscanJobs"
          :active-task-id="status?.active_task_id ?? null"
          @refresh-tasks="refreshProjectData"
          @activate-task="setActiveTask"
          @notify="notify"
        />

        <AgentsView
          v-else-if="activeView === 'agents'"
          :client="client"
          :requests="pairingRequests"
          :policy="pairingPolicy"
          :refresh-tick="pairingTick"
          @approve="approvePairing"
          @reject="rejectPairing"
          @set-policy="setPairingPolicy"
          @notify="notify"
        />
      </main>
    </div>

    <div v-if="pendingPairings.length && activeView !== 'agents'" class="pairing-alerts" role="alert" aria-label="Agents asking to pair">
      <div v-for="r in pendingPairings.slice(0, 3)" :key="r.id" class="pairing-alert">
        <div>
          <strong>{{ r.agent_name }}</strong>
          {{ r.existing_token_id ? "asks for more projects" : "is asking to pair" }}
          <span class="muted">({{ r.requested_role }}<template v-if="r.remote_addr">, from {{ r.remote_addr }}</template>)</span>
        </div>
        <div>
          Projects:
          <strong>{{ (r.project_ids ?? []).map((id) => projects.find((p) => p.id === id)?.name ?? id.slice(0, 8)).join(", ") || "-" }}</strong>
        </div>
        <div class="mono pairing-code">{{ r.pairing_code }}</div>
        <div class="muted">Approve only if the agent shows you the same code.</div>
        <div class="pairing-alert-actions">
          <button type="button" class="btn btn-mint" @click="approvePairing(r.id)">Approve</button>
          <button type="button" class="btn btn-danger" @click="rejectPairing(r.id)">Reject</button>
          <button type="button" class="btn" @click="activeView = 'agents'">Details</button>
        </div>
      </div>
      <button v-if="pendingPairings.length > 3" type="button" class="btn" @click="activeView = 'agents'">
        {{ pendingPairings.length - 3 }} more waiting
      </button>
    </div>

    <div v-if="toastMsg" class="toast" role="status" aria-live="polite">{{ toastMsg }}</div>

    <dialog ref="paletteDialog" class="modal palette-modal" aria-label="Command Palette">
      <div class="palette-head">
        <span class="pill mono">⌘K</span>
        <input
          ref="paletteInput"
          v-model="paletteQuery"
          class="palette-input"
          placeholder="Type a view, export, or workbench action..."
          aria-label="Filter workbench commands"
          @keydown="onPaletteKeydown"
        />
        <button type="button" class="btn" @click="paletteDialog?.close()">Esc</button>
      </div>
      <div class="palette-list" role="listbox" aria-label="Matching commands">
        <button
          v-for="(cmd, idx) in filteredPalette"
          :key="cmd.id"
          type="button"
          class="palette-item"
          :class="{ selected: idx === paletteIdx }"
          role="option"
          :aria-selected="idx === paletteIdx"
          @mouseenter="paletteIdx = idx"
          @click="runPaletteCommand(cmd)"
        >
          <span>
            <span class="palette-cat">[{{ cmd.category }}]</span>
            {{ cmd.label }}
          </span>
          <span v-if="cmd.shortcut" class="palette-kbd">{{ cmd.shortcut }}</span>
        </button>
        <div v-if="!filteredPalette.length" class="muted" style="padding: 12px; text-align: center">
          No matching commands
        </div>
      </div>
    </dialog>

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

    <dialog ref="connDialog" class="modal" @close="showNodeToken = false">
      <form class="form-grid" @submit.prevent="saveConnection">
        <h2 style="margin: 0 0 6px; font-size: 16px">Spidertron Node Connection</h2>
        <div class="form-grid" aria-label="Addresses of the connected node">
          <span class="muted">Connected node</span>
          <div class="form-row">
            <span class="muted" style="min-width: 92px">Control API</span>
            <code class="mono" style="flex: 1; overflow-wrap: anywhere">{{ connectedApiUrl || "-" }}</code>
            <button type="button" class="btn" :disabled="!connectedApiUrl" @click="copyText(connectedApiUrl, 'the Control API URL')">Copy</button>
          </div>
          <div class="form-row">
            <span class="muted" style="min-width: 92px">Proxy</span>
            <code class="mono" style="flex: 1; overflow-wrap: anywhere">{{ nodeProxyAddr || "-" }}</code>
            <button type="button" class="btn" :disabled="!nodeProxyAddr" @click="copyText(nodeProxyAddr, 'the proxy address')">Copy</button>
          </div>
          <span class="muted">The <code>spidertron</code> CLI finds this node without --api-url when it is the only one running (<code>spidertron nodes</code>).</span>
        </div>
        <label class="form-grid">
          <span class="muted">Control API URL</span>
          <input v-model="settings.apiUrl" class="input mono" required />
        </label>
        <div class="form-grid">
          <label class="muted" for="node-bearer-token">Bearer Token (optional if --no-auth)</label>
          <div class="form-row">
            <input
              id="node-bearer-token"
              v-model="settings.token"
              class="input mono"
              style="flex: 1"
              :type="showNodeToken ? 'text' : 'password'"
              autocomplete="off"
              spellcheck="false"
            />
            <button type="button" class="btn" :aria-pressed="showNodeToken" @click="showNodeToken = !showNodeToken">
              {{ showNodeToken ? "Hide" : "Reveal" }}
            </button>
            <button type="button" class="btn" :disabled="!settings.token" @click="copyText(settings.token, 'the bearer token')">Copy</button>
          </div>
          <span class="muted">
            This is the node's broad administrative credential: whoever holds it can do anything in every project.
            Give an agent its own scoped, revocable credential instead, in the
            <button type="button" class="btn" @click="openAgentsFromNodeDialog">Agents view</button>.
          </span>
        </div>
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
          <button
            type="button"
            class="btn"
            :disabled="updateBusy || restarting"
            @click="runUpdateCheck"
          >
            {{ updateBusy ? "Working..." : "Check for Updates" }}
          </button>
          <button
            v-if="updateInfo?.phase === 'installed_restart_required'"
            type="button"
            class="btn btn-primary"
            :disabled="restarting"
            @click="runRestart"
          >
            {{ restarting ? "Restarting..." : "Restart Now" }}
          </button>
          <button
            v-else
            type="button"
            class="btn btn-primary"
            :disabled="updateBusy || restarting"
            @click="runUpdateApply"
          >
            Install Update
          </button>
          <button type="button" class="btn" :disabled="restarting" @click="aboutDialog?.close()">
            Close
          </button>
        </div>
      </div>
    </dialog>
  </div>
</template>

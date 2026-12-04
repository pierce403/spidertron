<script setup lang="ts">
import { computed, nextTick, onBeforeUnmount, onMounted, ref, shallowRef, watch } from "vue";
import { base64ToHexdump, formatTime, SpidertronClient } from "../api";
import SiteMapTreeRows from "./SiteMapTreeRows.vue";
import CrawlDepthPages from "./CrawlDepthPages.vue";
import NodeReportHistory from "./NodeReportHistory.vue";
import ScanOwaspEvidence from "./ScanOwaspEvidence.vue";
import EnforcedCspEvidence from "./EnforcedCspEvidence.vue";
import { createCoalescedRefresh } from "../coalescedRefresh";
import type {
  ExchangeDetail,
  ExchangeSummary,
  FindingRecord,
  QuickScanJobRecord,
  SiteMapNode,
  SiteMapTree,
} from "../types";

interface FlatTreeRow {
  node: SiteMapNode;
  depth: number;
  hasChildren: boolean;
  isExpanded: boolean;
}

const props = defineProps<{
  client: SpidertronClient;
  projectId: string;
  projectFindings: FindingRecord[] | null;
  quickscanJobs: QuickScanJobRecord[];
  allReports?: boolean;
  refreshTick: number;
}>();

const emit = defineEmits<{
  (e: "open-exchange", exchangeId: string): void;
  (e: "select-report", job: QuickScanJobRecord): void;
  (e: "open-findings", job: QuickScanJobRecord): void;
  (e: "send-to-replay", detail: ExchangeDetail): void;
  (e: "send-to-automate", detail: ExchangeDetail): void;
  (e: "run-active-scan", exchangeId: string, allowStateChanging: boolean): void;
  (e: "refresh-all"): void;
  (e: "toggle-report-list"): void;
  (e: "notify", msg: string): void;
}>();

const quickTarget = ref("");
const quickMaxPages = ref(40);
const quickMaxAuditRequests = ref(5000);
const quickMaxAuditItems = ref(5000);
const quickMaxDepth = ref(3);
const quickMode = ref<"crawl" | "crawl_and_audit">("crawl_and_audit");
const quickEngine = ref<"static" | "browser">("static");
const quickAllowStateChanging = ref(false);
const auditPostForms = ref(false);
const quickAuditLevel = ref<"passive" | "basic_active" | "extended_active" | "intrusive_active">("passive");
const quickRequestsPerSecond = ref(2);
const quickSubdomains = ref(false);
const quickBusy = ref(false);
const auditBusy = ref(false);
const nodeMenu = ref<{ node: SiteMapNode; row: HTMLElement; x: number; y: number } | null>(null);
const menuElement = ref<HTMLElement | null>(null);

const reportSelector = ref<HTMLSelectElement | null>(null);
const reportJobId = defineModel<string>("reportJobId", { default: "" });
const projectJobs = computed(() =>
  props.quickscanJobs.filter(job => job.project_id === props.projectId)
);
const displayedJob = computed(() =>
  projectJobs.value.find(job => job.id === reportJobId.value) ?? projectJobs.value[0]
);
watch(projectJobs, jobs => {
  if (reportJobId.value && !jobs.some(job => job.id === reportJobId.value)) {
    reportJobId.value = "";
  }
});

const bodyInspectionLabels = {
  complete: "Response body inspected",
  empty: "No response body",
  prefix_only: "Only the saved body prefix was inspected",
  decode_failed: "Body skipped because decoding failed",
  unsupported_encoding: "Body skipped because the encoding is unsupported",
};

const pageHeaderLabels = {
  missing_csp: "Content Security Policy header",
  missing_clickjacking_protection: "Frame protection",
  missing_x_content_type_options: "MIME sniffing protection",
} as const;

const headerOutcomeLabels: Record<string, string> = {
  ...pageHeaderLabels,
  empty_csp: "Empty enforced CSP",
  csp_allows_unsafe_inline_script: "CSP permits arbitrary inline scripts",
};

async function showSavedReport(job: QuickScanJobRecord) {
  emit("select-report", job);
  await nextTick();
  reportSelector.value?.focus();
}

function reportLabel(job: QuickScanJobRecord): string {
  const operation = job.operation === "selected_audit" ? "Selected audit"
    : job.mode === "crawl_and_audit" ? "Crawl + audit" : "Crawl";
  return [new Date(job.created_at_ms).toLocaleString(), operation, job.seed_url,
    job.status, job.id.slice(0, 8)].join(" · ");
}

async function startQuickscan(targetOverride?: string) {
  const target = (targetOverride ?? quickTarget.value).trim();
  if (!target || !props.projectId) return;
  quickBusy.value = true;
  try {
    const job = await props.client.post<QuickScanJobRecord>(
      `/api/projects/${props.projectId}/quickscan`,
      {
        target,
        include_subdomains: quickSubdomains.value,
        max_pages: quickMaxPages.value,
        max_audit_requests: quickMaxAuditRequests.value,
        max_depth: quickMaxDepth.value,
        mode: quickMode.value,
        engine: quickEngine.value,
        allow_state_changing: quickAllowStateChanging.value,
        audit_level: quickAuditLevel.value,
        requests_per_second: quickRequestsPerSecond.value,
      }
    );
    quickTarget.value = target;
    emit(
      "notify",
      `Quickscan started on ${job.seed_url}${job.scope_added ? " (+ added to project scope)" : ""}`
    );
    emit("refresh-all");
    await loadTree();
  } catch (err) {
    emit("notify", `Quickscan failed: ${String(err)}`);
  } finally {
    quickBusy.value = false;
  }
}

async function startSelectedCrawl(node: SiteMapNode, mode: "crawl" | "crawl_and_audit") {
  if (!props.projectId || quickBusy.value) return;
  dismissNodeMenu();
  quickBusy.value = true;
  try {
    const job = await props.client.post<QuickScanJobRecord>(
      `/api/projects/${props.projectId}/sitemap/crawl`,
      {
        node_id: node.id, mode,
        engine: quickEngine.value,
        max_pages: quickMaxPages.value,
        max_depth: quickMaxDepth.value,
        max_audit_requests: quickMaxAuditRequests.value,
        audit_level: quickAuditLevel.value,
        requests_per_second: quickRequestsPerSecond.value,
      }
    );
    emit("notify", `Started ${mode === "crawl" ? "crawl" : "crawl + audit"} on ${node.id} (${job.max_pages} page limit)`);
    emit("refresh-all");
  } catch (err) {
    emit("notify", `Branch crawl failed: ${String(err)}`);
  } finally {
    quickBusy.value = false;
  }
}

async function cancelQuickscan(jobId: string) {
  if (!props.projectId) return;
  try {
    await props.client.post(`/api/projects/${props.projectId}/quickscan/${jobId}/cancel`, {});
    emit("notify", "Cancelling Quickscan...");
  } catch (err) {
    emit("notify", `Cancel failed: ${String(err)}`);
  }
}

function openNodeMenu(node: SiteMapNode, event: MouseEvent | KeyboardEvent) {
  const row = event.currentTarget;
  if (!(row instanceof HTMLElement)) return;
  row.focus({ preventScroll: true });
  const rect = row.getBoundingClientRect();
  const usePointer = event instanceof MouseEvent && (event.clientX !== 0 || event.clientY !== 0);
  const x = usePointer ? event.clientX : rect.left + 24;
  const y = usePointer ? event.clientY : rect.bottom;
  nodeMenu.value = {
    node, row,
    x: Math.max(8, Math.min(x, window.innerWidth - 250)),
    y: Math.max(8, Math.min(y, window.innerHeight - 275)),
  };
  void selectNode(node);
  void nextTick(() => menuElement.value?.querySelector<HTMLButtonElement>("button:enabled")?.focus());
}

function dismissNodeMenu() {
  nodeMenu.value?.row.focus();
  nodeMenu.value = null;
}

function closeNodeMenu(event: Event) {
  if (event.target instanceof Element && event.target.closest(".sitemap-context-menu")) return;
  nodeMenu.value = null;
}

function onMenuFocusOut(event: FocusEvent) {
  if (event.relatedTarget instanceof Node && !menuElement.value?.contains(event.relatedTarget)) {
    nodeMenu.value = null;
  }
}

function onMenuKeydown(event: KeyboardEvent) {
  const menu = menuElement.value;
  if (!menu) return;
  if (event.key === "Escape") {
    event.preventDefault();
    dismissNodeMenu();
    return;
  }
  const items = Array.from(menu.querySelectorAll<HTMLButtonElement>("button:enabled"));
  const index = items.indexOf(document.activeElement as HTMLButtonElement);
  if (index < 0) return;
  let next: number;
  switch (event.key) {
    case "Home": next = 0; break;
    case "End": next = items.length - 1; break;
    case "ArrowDown": next = (index + 1) % items.length; break;
    case "ArrowUp": next = (index + items.length - 1) % items.length; break;
    default: return;
  }
  event.preventDefault();
  items[next].focus();
}

async function startSelectedAudit(node: SiteMapNode, auditLevel: "passive" | "basic_active" | "extended_active" | "intrusive_active") {
  if (!props.projectId || auditBusy.value) return;
  dismissNodeMenu();
  auditBusy.value = true;
  try {
    const job = await props.client.post<QuickScanJobRecord>(
      `/api/projects/${props.projectId}/sitemap/audit`,
      {
        node_id: node.id,
        audit_level: auditLevel,
        max_audit_items: quickMaxAuditItems.value,
        max_audit_requests: quickMaxAuditRequests.value,
        requests_per_second: quickRequestsPerSecond.value,
        allow_state_changing: auditPostForms.value,
      }
    );
    emit("notify", `Started ${auditLevel.replace("_", " ")} audit on ${node.id} (${job.audit_items_total} recorded items)`);
    emit("refresh-all");
  } catch (err) {
    emit("notify", `Selected audit failed: ${String(err)}`);
  } finally {
    auditBusy.value = false;
  }
}

const hostFilter = ref("");
const inScopeOnly = ref(false);
const loadingTree = ref(false);
const tree = shallowRef<SiteMapTree>({
  total_hosts: 0,
  total_nodes: 0,
  total_exchanges: 0,
  total_findings: 0,
  roots: [],
});

const expandedIds = ref<Set<string>>(new Set());
const hasInitializedExpansion = ref(false);
const selectedNodeId = ref<string | null>(null);
const selectedNode = ref<SiteMapNode | null>(null);

const rightTab = ref<"exchanges" | "findings" | "reports">("exchanges");
const nodeExchanges = ref<ExchangeSummary[]>([]);
const nodeFindings = ref<FindingRecord[]>([]);
const hasMoreFindings = ref(false);
const loadingFindings = ref(false);
let findingsLoadVersion = 0;
const selectedExchangeId = ref<string | null>(null);
const exchangeDetail = ref<ExchangeDetail | null>(null);
const reqTab = ref<"raw" | "hex">("raw");
const respTab = ref<"raw" | "hex" | "findings">("raw");
const responseFindings = computed(() => {
  const exchange = exchangeDetail.value?.summary;
  if (!exchange || exchange.project_id !== props.projectId || !props.projectFindings) return null;
  return props.projectFindings.filter(f => f.project_id === exchange.project_id && f.exchange_id === exchange.id);
});
const responseInspections = computed(() => {
  const exchange = exchangeDetail.value?.summary;
  const job = displayedJob.value;
  if (!exchange || !job || exchange.project_id !== job.project_id) return [];
  return (job.passive_check_coverage ?? []).flatMap(row =>
    (row.recent_responses ?? [])
      .filter(sample => sample.exchange_id === exchange.id)
      .map(sample => ({ check: row.check_id, sample }))
  );
});
const artifactJson = ref("");

let treeLoadVersion = 0;
let exchangesLoadVersion = 0;
let detailLoadVersion = 0;
let disposed = false;
const treeRefresh = createCoalescedRefresh(refreshTree, 350, (err) => {
  emit("notify", `Site Map load failed: ${String(err)}`);
});

function collectAllExpandable(nodes: SiteMapNode[], out: Set<string>) {
  for (const n of nodes) {
    if (n.children.length > 0) {
      out.add(n.id);
      collectAllExpandable(n.children, out);
    }
  }
}

function findNodeById(nodes: SiteMapNode[], id: string | null): SiteMapNode | null {
  if (!id) return null;
  for (const n of nodes) {
    if (n.id === id) return n;
    const found = findNodeById(n.children, id);
    if (found) return found;
  }
  return null;
}

const flatRows = computed<FlatTreeRow[]>(() => {
  const rows: FlatTreeRow[] = [];
  const exp = expandedIds.value;
  function walk(nodes: SiteMapNode[], depth: number) {
    for (const node of nodes) {
      const hasChildren = node.children.length > 0;
      const isExpanded = hasChildren && exp.has(node.id);
      rows.push({ node, depth, hasChildren, isExpanded });
      if (isExpanded) {
        walk(node.children, depth + 1);
      }
    }
  }
  walk(tree.value.roots, 0);
  return rows;
});

function statusClass(code: number | null): string {
  if (!code) return "muted";
  if (code < 300) return "status-2xx";
  if (code < 400) return "status-3xx";
  if (code < 500) return "status-4xx";
  return "status-5xx";
}

function sevClass(sev: string | null): string {
  if (!sev) return "";
  if (sev === "critical" || sev === "high") return "sev-high";
  if (sev === "medium") return "sev-medium";
  return "sev-low";
}

function toggleExpand(id: string) {
  const next = new Set(expandedIds.value);
  if (next.has(id)) {
    next.delete(id);
  } else {
    next.add(id);
  }
  expandedIds.value = next;
}

function expandAll() {
  const next = new Set<string>();
  collectAllExpandable(tree.value.roots, next);
  expandedIds.value = next;
}

function collapseAll() {
  hasInitializedExpansion.value = true;
  expandedIds.value = new Set();
}

function loadTree() {
  treeLoadVersion += 1;
  return treeRefresh.flush();
}

async function refreshTree() {
  const projectId = props.projectId;
  const version = treeLoadVersion;
  const host = hostFilter.value.trim();
  const scoped = inScopeOnly.value;
  const isCurrent = () => !disposed && projectId === props.projectId && version === treeLoadVersion
    && host === hostFilter.value.trim() && scoped === inScopeOnly.value;
  if (!projectId) return;
  loadingTree.value = true;
  try {
    const qs = new URLSearchParams();
    if (host) qs.set("host", host);
    if (scoped) qs.set("in_scope_only", "true");
    const suffix = qs.toString() ? `?${qs.toString()}` : "";
    const data = await props.client.get<SiteMapTree>(
      `/api/projects/${projectId}/sitemap${suffix}`
    );
    if (!isCurrent()) return;
    tree.value = data;

    if (!hasInitializedExpansion.value && data.roots.some(root => root.children.length > 0)) {
      const next = new Set<string>();
      for (const r of data.roots) {
        if (r.children.length > 0) next.add(r.id);
      }
      expandedIds.value = next;
      hasInitializedExpansion.value = true;
    }

    const existing = findNodeById(data.roots, selectedNodeId.value);
    if (existing) {
      selectedNode.value = existing;
      await Promise.all([loadNodeExchanges(existing), loadNodeFindings(existing)]);
    } else if (data.roots.length > 0) {
      await selectNode(data.roots[0]);
    } else {
      selectedNodeId.value = null;
      selectedNode.value = null;
      nodeExchanges.value = [];
      nodeFindings.value = [];
      hasMoreFindings.value = false;
      findingsLoadVersion += 1;
      selectedExchangeId.value = null;
      exchangeDetail.value = null;
    }
  } catch (err) {
    if (isCurrent()) emit("notify", `Site Map load failed: ${String(err)}`);
  } finally {
    if (version === treeLoadVersion && !disposed) loadingTree.value = false;
  }
}

async function selectNode(node: SiteMapNode) {
  if (selectedNodeId.value !== node.id) {
    detailLoadVersion += 1;
    selectedExchangeId.value = null;
    exchangeDetail.value = null;
  }
  selectedNodeId.value = node.id;
  selectedNode.value = node;
  artifactJson.value = "";
  await Promise.all([loadNodeExchanges(node), loadNodeFindings(node)]);
}

async function loadNodeFindings(node: SiteMapNode, append = false) {
  if (!props.projectId || (append && (loadingFindings.value || !hasMoreFindings.value))) return;
  const version = ++findingsLoadVersion;
  const projectId = props.projectId;
  if (!append) {
    nodeFindings.value = [];
    hasMoreFindings.value = false;
  }
  loadingFindings.value = true;
  try {
    const qs = new URLSearchParams({
      scheme: node.scheme,
      host_exact: node.host,
      port: String(node.port),
      path_prefix: node.path,
      limit: "101",
    });
    const last = append ? nodeFindings.value.at(-1) : undefined;
    if (last) {
      qs.set("before_created_at_ms", String(last.created_at_ms));
      qs.set("before_id", last.id);
    }
    const page = await props.client.get<FindingRecord[]>(
      `/api/projects/${projectId}/findings?${qs.toString()}`
    );
    if (version !== findingsLoadVersion || selectedNodeId.value !== node.id || props.projectId !== projectId) return;
    nodeFindings.value = append ? [...nodeFindings.value, ...page.slice(0, 100)] : page.slice(0, 100);
    hasMoreFindings.value = page.length > 100;
  } catch (err) {
    if (version === findingsLoadVersion) emit("notify", `Failed to load node findings: ${String(err)}`);
  } finally {
    if (version === findingsLoadVersion) loadingFindings.value = false;
  }
}

async function loadNodeExchanges(node: SiteMapNode) {
  if (!props.projectId) return;
  const version = ++exchangesLoadVersion;
  const projectId = props.projectId;
  const isCurrent = () => !disposed && version === exchangesLoadVersion
    && selectedNodeId.value === node.id && props.projectId === projectId;
  try {
    const qs = new URLSearchParams({
      scheme: node.scheme,
      host_exact: node.host,
      port: String(node.port),
      path_prefix: node.path,
      limit: "250",
    });
    const list = await props.client.get<ExchangeSummary[]>(
      `/api/projects/${projectId}/exchanges?${qs.toString()}`
    );
    if (!isCurrent()) return;
    nodeExchanges.value = list;
    if (list.length > 0) {
      const stillPresent = list.find((x) => x.id === selectedExchangeId.value);
      const targetId = stillPresent ? stillPresent.id : list[0].id;
      await selectExchange(targetId);
    } else {
      selectedExchangeId.value = null;
      exchangeDetail.value = null;
    }
  } catch (err) {
    if (isCurrent()) emit("notify", `Failed to load node exchanges: ${String(err)}`);
  }
}

async function selectExchange(eid: string) {
  const version = ++detailLoadVersion;
  if (exchangeDetail.value?.summary.id !== eid) exchangeDetail.value = null;
  selectedExchangeId.value = eid;
  artifactJson.value = "";
  const projectId = props.projectId;
  try {
    const detail = await props.client.get<ExchangeDetail>(
      `/api/projects/${projectId}/exchanges/${eid}`
    );
    if (disposed || version !== detailLoadVersion || selectedExchangeId.value !== eid || props.projectId !== projectId) return;
    exchangeDetail.value = detail;
    if (!nodeExchanges.value.some((exchange) => exchange.id === eid)) {
      nodeExchanges.value = [detail.summary, ...nodeExchanges.value].slice(0, 250);
    }
  } catch (err) {
    if (!disposed && version === detailLoadVersion && props.projectId === projectId) {
      emit("notify", `Failed to load exchange detail: ${String(err)}`);
    }
  }
}

async function addHostToScope(node: SiteMapNode) {
  try {
    await props.client.post(`/api/projects/${props.projectId}/scope`, {
      rule_type: "include",
      host_pattern: node.host,
      enabled: true,
    });
    emit("notify", `Added ${node.host} to project scope`);
    await loadTree();
  } catch (err) {
    emit("notify", `Failed to add scope rule: ${String(err)}`);
  }
}

async function exportGraphArtifact() {
  if (!props.projectId) return;
  try {
    const qs = new URLSearchParams();
    if (hostFilter.value.trim()) qs.set("host", hostFilter.value.trim());
    if (inScopeOnly.value) qs.set("in_scope_only", "true");
    const suffix = qs.toString() ? `?${qs.toString()}` : "";
    const env = await props.client.get<Record<string, unknown>>(
      `/api/projects/${props.projectId}/sitemap/artifact${suffix}`
    );
    artifactJson.value = JSON.stringify(env, null, 2);
    emit("notify", "Generated endpoint_graph ScanArtifactEnvelope");
  } catch (err) {
    emit("notify", `Export failed: ${String(err)}`);
  }
}

watch(
  () => props.projectId,
  () => {
    treeRefresh.cancel();
    findingsLoadVersion += 1;
    exchangesLoadVersion += 1;
    detailLoadVersion += 1;
    hasInitializedExpansion.value = false;
    expandedIds.value = new Set();
    selectedNodeId.value = null;
    selectedNode.value = null;
    selectedExchangeId.value = null;
    exchangeDetail.value = null;
    nodeExchanges.value = [];
    nodeFindings.value = [];
    loadTree();
  },
  { immediate: true }
);

watch(
  () => props.refreshTick,
  () => treeRefresh.schedule()
);

onBeforeUnmount(() => {
  disposed = true;
  findingsLoadVersion += 1;
  treeRefresh.dispose();
  window.removeEventListener("pointerdown", closeNodeMenu);
});

onMounted(() => {
  window.addEventListener("pointerdown", closeNodeMenu);
});
</script>

<template>
  <form class="toolbar" @submit.prevent="startQuickscan()">
    <span class="mono" style="font-weight: 700; color: var(--amber)">QUICKSCAN</span>
    <input
      v-model="quickTarget"
      class="input mono"
      placeholder="Domain or URL (e.g. example.com or http://127.0.0.1:8080)"
      style="flex: 1; min-width: 240px"
      required
    />
    <label class="check-label" title="Maximum pages to crawl">
      Pages
      <input
        v-model.number="quickMaxPages"
        class="input mono"
        type="number"
        min="1"
        max="5000"
        style="width: 72px"
      />
    </label>
    <label class="check-label" title="Maximum link crawl depth">
      Depth
      <input
        v-model.number="quickMaxDepth"
        class="input mono"
        type="number"
        min="0"
        max="8"
        style="width: 54px"
      />
    </label>
    <label class="check-label">
      Mode
      <select v-model="quickMode" class="select">
        <option value="crawl">Crawl</option>
        <option value="crawl_and_audit">Crawl + audit</option>
      </select>
    </label>
    <label class="check-label">
      Engine
      <select v-model="quickEngine" class="select">
        <option value="static">Static</option>
        <option value="browser">Browser JS</option>
      </select>
    </label>
    <label v-if="quickEngine === 'browser'" class="check-label" title="Run eligible rendered POST form submit handlers and allow their state-changing traffic through the scoped browser request gate; plain forms send one URL-encoded baseline request">
      <input v-model="quickAllowStateChanging" type="checkbox" /> Browser state changes + POST forms
    </label>
    <label class="check-label" title="Permit active probes of recorded URL-encoded POST forms and bounded JSON string values in selected Site Map audits">
      <input v-model="auditPostForms" type="checkbox" /> Audit POST inputs
    </label>
    <label v-if="quickMode === 'crawl_and_audit'" class="check-label">
      Audit
      <select v-model="quickAuditLevel" class="select">
        <option value="passive">Passive</option>
        <option value="basic_active">Basic active</option>
        <option value="extended_active">Extended active (bounded server-side checks)</option>
        <option value="intrusive_active">Intrusive active (+ timing, Host and forwarded Host probes)</option>
      </select>
    </label>
    <label class="check-label" title="Maximum active audit requests for Quickscan or a selected Site Map audit; partial coverage is reported if reached">
      Audit req max
      <input v-model.number="quickMaxAuditRequests" class="input mono" type="number" min="1" max="5000" step="1" required style="width: 76px" />
    </label>
    <label class="check-label" title="Maximum distinct recorded exchanges to audit when selecting a Site Map branch; partial coverage is reported if reached">
      Selected items max
      <input v-model.number="quickMaxAuditItems" class="input mono" type="number" min="1" max="5000" step="1" required style="width: 76px" />
    </label>
    <label class="check-label" title="Maximum requests per second across this job">
      Req/s
      <input v-model.number="quickRequestsPerSecond" class="input mono" type="number" min="0.1" max="100" step="0.1" required style="width: 64px" />
    </label>
    <label class="check-label" title="Also include *.domain in project scope">
      <input v-model="quickSubdomains" type="checkbox" /> Subdomains
    </label>
    <button type="submit" class="btn btn-primary" :disabled="quickBusy || !quickTarget.trim()">
      {{ quickBusy ? "Starting..." : "Quickscan" }}
    </button>
  </form>

  <div
    v-if="displayedJob"
    class="toolbar mono"
    style="padding: 6px 10px; font-size: 11.5px; gap: 8px"
  >
    <label>
      Job report
      <select ref="reportSelector" v-model="reportJobId" class="input" style="max-width: min(38rem, 65vw)">
        <option value="">Follow latest update</option>
        <option v-for="job in projectJobs" :key="job.id" :value="job.id">{{ reportLabel(job) }}</option>
      </select>
    </label>
    <button v-if="allReports || projectJobs.length >= 30" class="btn" type="button"
      @click="emit('toggle-report-list')">{{ allReports ? 'Show recent reports' : 'Show all reports' }}</button>
    <button
      v-if="displayedJob && displayedJob.status === 'running'"
      type="button"
      class="btn btn-danger"
      @click="cancelQuickscan(displayedJob.id)"
    >
      Cancel job
    </button>
    <span
      class="pill"
      :class="
        displayedJob.status === 'running'
          ? 'warn'
          : displayedJob.status === 'completed'
            ? 'ok'
            : 'err'
      "
    >
      {{ displayedJob.status.toUpperCase() }}
    </span>
    <span style="font-weight: 700">{{ displayedJob.seed_url }}</span>
    <span v-if="displayedJob.operation === 'selected_audit'" class="muted">
      selected {{ displayedJob.audit_level.replace('_', ' ') }} audit ·
      items {{ displayedJob.audit_items_done }}/{{ displayedJob.audit_items_total }} (cap {{ displayedJob.max_audit_items }}) ·
      skipped {{ displayedJob.audit_items_skipped }} ·
      <span v-if="displayedJob.selected_records_without_status" title="In-scope records examined during selection, including repeated requests">
        records without HTTP status {{ displayedJob.selected_records_without_status }} ·
      </span>
      <span v-if="displayedJob.selected_records_without_response_bytes">
        status recorded without response bytes {{ displayedJob.selected_records_without_response_bytes }} ·
      </span>
      findings {{ displayedJob.findings_count }} ·
      passive submissions {{ displayedJob.passive_responses_submitted }} ·
      passive checks {{ displayedJob.passive_check_coverage.map((row) => `${row.check_id.replace('passive.', '')}: ${row.responses_inspected} responses, ${row.findings_created} findings`).join('; ') || 'none' }} ·
      active audit requests {{ displayedJob.audit_requests_sent }}/{{ displayedJob.max_audit_requests }}
      <span v-if="displayedJob.audit_checks_skipped" :title="displayedJob.audit_skip_reasons.join('; ')"> · checks skipped {{ displayedJob.audit_checks_skipped }}</span>
    </span>
    <span v-else class="muted">
      {{ displayedJob.engine === 'browser' ? 'browser JS' : 'static' }} ·
      {{ displayedJob.mode === 'crawl' ? 'crawl' : `crawl + ${displayedJob.audit_level} audit` }} ·
      pages {{ displayedJob.pages_crawled }}/{{ displayedJob.max_pages }} ·
      <span v-if="displayedJob.pages_by_depth?.length">depth {{ displayedJob.depth_reached }}/{{ displayedJob.max_depth }} ·</span>
      <span v-else>depth limit {{ displayedJob.max_depth }} ·</span>
      urls {{ displayedJob.urls_discovered }} ·
      <template v-if="displayedJob.engine === 'browser'">browser requests {{ displayedJob.browser_requests_sent }} sent / {{ displayedJob.browser_requests_blocked }} blocked · {{ displayedJob.browser_tabs_activated }} tabs · {{ displayedJob.browser_get_forms_submitted }} GET forms submitted · {{ displayedJob.browser_forms_attempted }} POST forms attempted · {{ displayedJob.browser_coverage.states.length }} states ·</template>
      findings {{ displayedJob.findings_count }} ·
      passive submissions {{ displayedJob.passive_responses_submitted }} ·
      passive checks {{ displayedJob.passive_check_coverage.map((row) => `${row.check_id.replace('passive.', '')}: ${row.responses_inspected} responses, ${row.findings_created} findings`).join('; ') || 'none' }} ·
      active audit requests {{ displayedJob.audit_requests_sent }}/{{ displayedJob.max_audit_requests }}
      <span v-if="displayedJob.audit_checks_skipped" :title="displayedJob.audit_skip_reasons.join('; ')"> · checks skipped {{ displayedJob.audit_checks_skipped }}</span>
    </span>
    <span class="muted job-rate">
      <template v-if="displayedJob.operation === 'selected_audit' && displayedJob.audit_level === 'passive'">Stored responses only</template>
      <template v-else-if="displayedJob.requests_per_second != null">Job rate limit {{ displayedJob.requests_per_second }} req/s</template>
      <template v-else>No job rate limit recorded</template>
    </span>
    <span v-if="displayedJob.scope_added" class="pill ok">+ Scope</span>
    <span
      v-if="displayedJob.status === 'running' && displayedJob.current_url"
      class="muted"
      style="overflow: hidden; text-overflow: ellipsis; max-width: 340px"
    >
      → {{ displayedJob.current_url }}
    </span>
    <span v-if="displayedJob.error_text" style="color: var(--rose)">
      {{ displayedJob.error_text }}
    </span>
    <span class="spacer"></span>
    <button
      v-if="displayedJob.findings_count > 0 || displayedJob.status !== 'running'"
      type="button"
      class="btn"
      @click="emit('open-findings', displayedJob)"
    >
      <template v-if="displayedJob.mode === 'crawl' && displayedJob.operation !== 'selected_audit'">Open crawl report</template>
      <template v-else>View Findings ({{ displayedJob.findings_count }})</template>
    </button>
  </div>

  <details
    v-if="displayedJob && displayedJob.operation !== 'selected_audit'"
    :key="`depth:${displayedJob.id}`"
    class="mono crawl-depth-report"
    style="padding: 4px 10px; font-size: 11.5px"
  >
    <summary>Pages by crawl depth</summary>
    <p v-if="displayedJob.branch_start_url_count !== undefined">
      Branch starting URLs supplied: {{ displayedJob.branch_start_url_count }}. Starting URLs are at depth 0, including previously recorded pages.
    </p>
    <p v-if="displayedJob.metadata_responses" class="crawl-capture-counts">
      Captured responses · navigation pages {{ displayedJob.pages_by_depth.reduce((total, count) => total + count, 0) }}
      · <span title="Captured responses for robots files, sitemaps, API descriptions, and source maps">discovery metadata {{ displayedJob.metadata_responses.discovery }}</span>
      · <span title="Captured responses for other metadata requests, including well-known configuration paths">other metadata {{ displayedJob.metadata_responses.other }}</span>
    </p>
    <p v-if="displayedJob.metadata_responses_missing !== undefined">
      Metadata attempts without a captured response: {{ displayedJob.metadata_responses_missing }}
    </p>
    <p v-if="displayedJob.navigation_responses_missing !== undefined">
      Navigation attempts without a captured response: {{ displayedJob.navigation_responses_missing }}
    </p>
    <table v-if="displayedJob.pages_by_depth?.length" class="grid">
      <thead><tr><th scope="col">Navigation depth</th><th scope="col">Pages captured</th>
        <th v-if="displayedJob.http_status_counts_by_depth?.length" scope="col">HTTP responses by status</th>
        <th v-if="displayedJob.page_samples_by_depth?.length || displayedJob.indexed_pages_by_depth?.length" scope="col">Saved requests</th>
      </tr></thead>
      <tbody>
        <tr v-for="(count, depth) in displayedJob.pages_by_depth" :key="depth">
          <td>{{ depth }}</td><td>{{ count }}</td>
          <td v-if="displayedJob.http_status_counts_by_depth?.length">
            {{ Object.entries(displayedJob.http_status_counts_by_depth[depth] ?? {})
              .map(([status, total]) => `${status === 'unavailable' ? 'No parsed status' : status} × ${total}`).join(', ') || '—' }}
          </td>
          <td v-if="displayedJob.page_samples_by_depth?.length || displayedJob.indexed_pages_by_depth?.length">
            <button v-for="sample in displayedJob.page_samples_by_depth?.[depth]" :key="sample.exchange_id"
              class="btn" type="button" :aria-label="`Open request #${sample.sequence_num} at depth ${depth} in History`"
              @click="emit('open-exchange', sample.exchange_id)">#{{ sample.sequence_num }}</button>
            <CrawlDepthPages
              v-if="displayedJob.status !== 'running' && (displayedJob.indexed_pages_by_depth?.[depth] ?? 0) > 0"
              :client="client" :project="projectId" :job="displayedJob.id" :depth="depth"
              :indexed="displayedJob.indexed_pages_by_depth![depth]" @open-exchange="emit('open-exchange', $event)"
            />
            <small v-if="displayedJob.indexed_pages_by_depth && displayedJob.indexed_pages_by_depth[depth] < count">
              {{ displayedJob.indexed_pages_by_depth[depth] }} of {{ count }} captures indexed
            </small>
            <small v-else-if="displayedJob.status === 'running' && displayedJob.indexed_pages_by_depth && count > (displayedJob.page_samples_by_depth?.[depth]?.length ?? 0)">
              Showing the first {{ displayedJob.page_samples_by_depth?.[depth]?.length ?? 0 }} requests. The full list opens when the crawl stops.
            </small>
            <small v-else-if="!displayedJob.indexed_pages_by_depth && count > (displayedJob.page_samples_by_depth?.[depth]?.length ?? 0)">
              This report retained {{ displayedJob.page_samples_by_depth?.[depth]?.length ?? 0 }} of {{ count }} requests.
            </small>
          </td>
        </tr>
      </tbody>
    </table>
    <p v-else-if="displayedJob.metadata_responses">
      {{ displayedJob.metadata_responses.discovery || displayedJob.metadata_responses.other
        ? "Only metadata responses have been captured. No navigation depth has been observed."
        : "No navigation page response has been captured." }}
    </p>
    <p v-else>No page depth counts recorded.</p>
  </details>

  <details v-if="displayedJob?.security_metadata_samples?.length && displayedJob.metadata_responses"
    :key="`metadata:${displayedJob.id}`" class="mono security-metadata-evidence" style="padding: 4px 10px; font-size: 11.5px">
    <summary>Security metadata responses ({{ displayedJob.security_metadata_samples.length }} of {{ displayedJob.metadata_responses.other }} captured)</summary>
    <ul>
      <li v-for="sample in displayedJob.security_metadata_samples" :key="sample.exchange_id">
        <button type="button" class="btn" @click="emit('open-exchange', sample.exchange_id)"
          :aria-label="`Open saved response for ${sample.path} in History`">{{ sample.path }}</button>
        {{ sample.status_code == null ? 'No parsed status' : `HTTP ${sample.status_code}` }}
      </li>
    </ul>
  </details>

  <ScanOwaspEvidence
    v-if="displayedJob && displayedJob.status !== 'running'"
    :key="`owasp:${projectId}:${displayedJob.id}`"
    :client="client" :project-id="projectId" :job-id="displayedJob.id"
  />

  <details v-if="displayedJob?.passive_check_coverage?.length" :key="displayedJob.id" class="mono passive-evidence">
    <summary>Passive audit evidence</summary>
    <section v-for="row in displayedJob.passive_check_coverage" :key="row.check_id">
      <strong>{{ row.check_id }}</strong> · {{ row.responses_inspected }} responses inspected · {{ row.findings_created }} findings created
      <span v-if="row.bodies_incomplete"> · responses with incomplete body inspection {{ row.bodies_incomplete }}</span>
      <span v-if="row.signals_detected != null"> · {{ row.signals_detected }} signals</span>
      <span v-if="row.findings_suppressed != null"> · {{ row.findings_suppressed }} duplicates suppressed</span>
      <span v-if="row.storage_errors"> · {{ row.storage_errors }} storage errors</span>
      <table v-if="row.header_check_totals" class="grid header-outcome-totals">
        <caption>Header checks across all inspected responses</caption>
        <thead><tr><th scope="col">Check</th><th scope="col">Signal</th><th scope="col">No signal</th><th scope="col">Not applicable</th></tr></thead>
        <tbody><tr v-for="(totals, rule) in row.header_check_totals" :key="rule">
          <th scope="row">{{ headerOutcomeLabels[rule] ?? rule }}</th>
          <td>{{ totals.signal }}</td><td>{{ totals.no_signal }}</td><td>{{ totals.not_applicable }}</td>
        </tr></tbody>
      </table>
      <p v-if="row.responses_omitted">{{ row.responses_omitted }} older response samples omitted.</p>
      <ul v-if="row.recent_responses?.length">
        <li v-for="(sample, index) in row.recent_responses" :key="index">
          <button type="button" class="btn" :title="sample.exchange_id" @click="emit('open-exchange', sample.exchange_id)">
            Inspect {{ sample.exchange_id.slice(0, 10) }}
          </button>
          {{ sample.signals_detected }} signals · {{ sample.findings_created }} findings · {{ sample.findings_suppressed }} duplicates
          <span v-if="sample.body_inspection"> · {{ bodyInspectionLabels[sample.body_inspection] }}</span>
          <span v-if="sample.storage_errors"> · {{ sample.storage_errors }} storage errors</span>
          <EnforcedCspEvidence v-if="sample.enforced_csp_checks" :checks="sample.enforced_csp_checks" />
          <details v-if="sample.page_header_checks" class="page-header-checks">
            <summary>Page header checks</summary>
            <ul>
              <li v-for="(label, rule) in pageHeaderLabels" :key="rule">
                {{ label }} · {{ sample.page_header_checks[rule] == null ? 'Not applicable' : sample.page_header_checks[rule] ? 'Signal detected' : 'No signal' }}
                <span v-if="rule === 'missing_csp' && sample.report_only_csp_present">
                  · {{ sample.page_header_checks.missing_csp ? 'Report-only header only' : 'Enforced and report-only headers present' }}
                </span>
              </li>
            </ul>
          </details>
        </li>
      </ul>
      <p v-else-if="row.responses_inspected">Individual response samples unavailable for this job.</p>
    </section>
  </details>

  <details
    v-if="displayedJob?.audit_check_coverage?.length"
    class="mono"
    style="padding: 4px 10px; font-size: 11.5px"
  >
    <summary>Active check coverage: {{ displayedJob.audit_check_coverage.length }} check runs</summary>
    <div v-for="(check, index) in displayedJob.audit_check_coverage" :key="`${check.baseline_exchange_id}:${check.insertion_point}:${check.check_id}:${index}`">
      {{ check.status }} · {{ check.check_id }} · {{ check.insertion_point }} · baseline {{ check.baseline_exchange_id.slice(0, 10) }} · {{ check.probe_exchange_ids.length }} probes · {{ check.finding_ids.length }} findings
      <span v-if="check.reason"> · {{ check.reason }}</span>
    </div>
  </details>

  <details
    v-if="displayedJob?.engine === 'browser' && displayedJob.browser_coverage.states.length"
    class="mono"
    style="padding: 4px 10px; font-size: 11.5px"
  >
    <summary>Browser coverage: {{ displayedJob.browser_coverage.states.length }} states, {{ displayedJob.browser_coverage.transitions.length }} transitions</summary>
    <div v-for="state in displayedJob.browser_coverage.states" :key="state.id">
      {{ state.id.slice(0, 10) }} · depth {{ state.depth }} · {{ state.observations }} views · {{ state.url_samples.join(', ') }}
      <span v-if="state.selected_tabs.length"> · tabs {{ state.selected_tabs.join(', ') }}</span>
    </div>
    <div v-for="edge in displayedJob.browser_coverage.transitions" :key="`${edge.from_state_id}:${edge.to_state_id}:${edge.action}`">
      {{ edge.from_state_id.slice(0, 10) }} → {{ edge.to_state_id.slice(0, 10) }} · {{ edge.action }} · {{ edge.observations }} times
    </div>
    <div v-if="displayedJob.browser_coverage.truncated">Coverage graph limit reached</div>
  </details>

  <form class="toolbar" @submit.prevent="loadTree">
    <input
      v-model="hostFilter"
      class="input mono"
      placeholder="Filter host..."
      style="width: 190px"
    />
    <label class="check-label">
      <input v-model="inScopeOnly" type="checkbox" @change="loadTree" /> In-Scope Only
    </label>
    <button type="submit" class="btn btn-primary" :disabled="loadingTree">
      {{ loadingTree ? "Loading..." : "Refresh" }}
    </button>
    <button type="button" class="btn" @click="expandAll">Expand All</button>
    <button type="button" class="btn" @click="collapseAll">Collapse All</button>
    <button type="button" class="btn" @click="exportGraphArtifact">Export Graph JSON</button>

    <div class="spacer"></div>
    <span class="pill mono">{{ tree.total_hosts }} hosts</span>
    <span class="pill mono">{{ tree.total_nodes }} nodes</span>
    <span class="pill mono">{{ tree.total_exchanges }} reqs</span>
    <span class="pill mono" :class="tree.total_findings > 0 ? 'warn' : ''">
      {{ tree.total_findings }} findings
    </span>
  </form>

  <div class="sitemap-split">
    <section class="panel">
      <div class="panel-head">
        <span>Target Site Map</span>
        <span class="muted">Host → Directory → Endpoint · Right-click to audit</span>
      </div>
      <SiteMapTreeRows :rows="flatRows">
        <template #default="{ row }">
          <div
            class="tree-row"
            :class="{ selected: selectedNodeId === row.node.id }"
            role="treeitem"
            :aria-level="row.depth + 1"
            :aria-selected="row.node.id === selectedNodeId"
            @keydown.enter.self.prevent="selectNode(row.node)"
            tabindex="0"
            aria-haspopup="menu"
            :aria-expanded="row.hasChildren ? row.isExpanded : undefined"
            :style="{ paddingLeft: `${8 + row.depth * 16}px` }"
            @click="selectNode(row.node)"
            @contextmenu.prevent.stop="openNodeMenu(row.node, $event)"
            @keydown.shift.f10.prevent="openNodeMenu(row.node, $event)"
          >
            <button
              v-if="row.hasChildren"
              type="button"
              class="tree-toggle"
              :aria-label="row.isExpanded ? 'Collapse' : 'Expand'"
              @click.stop="toggleExpand(row.node.id)"
            >
              {{ row.isExpanded ? "▾" : "▸" }}
            </button>
            <span v-else class="tree-toggle" aria-hidden="true">·</span>

            <span
              class="tree-label"
              :class="{
                'tree-host': row.node.kind === 'host',
                'tree-dir': row.node.kind === 'directory',
              }"
              :title="row.node.id"
            >
              {{ row.node.label }}
            </span>

            <span v-if="row.node.has_params" class="tree-tag" title="Query parameters observed">?</span>
            <span v-if="row.node.has_websockets" class="tree-tag" title="WebSocket upgrade">WS</span>
            <span v-if="row.node.kind === 'host' && row.node.in_scope" class="tree-tag scope">SCOPE</span>

            <span class="spacer"></span>

            <span
              v-if="row.node.latest_status_code"
              class="mono"
              style="font-size: 11px"
              :class="statusClass(row.node.latest_status_code)"
            >
              {{ row.node.latest_status_code }}
            </span>
            <span class="tree-tag" :title="`${row.node.subtree_exchange_count} exchange(s) in subtree`">
              {{ row.node.subtree_exchange_count }}
            </span>
            <span
              v-if="row.node.subtree_finding_count > 0"
              class="tree-tag"
              :class="sevClass(row.node.subtree_max_severity)"
              :title="`${row.node.subtree_finding_count} active finding(s)`"
            >
              !{{ row.node.subtree_finding_count }}
            </span>
            <button
              type="button"
              class="btn"
              style="padding: 1px 6px; font-size: 10.5px"
              :disabled="quickBusy"
              :title="`Crawl this Site Map branch, up to depth ${quickMaxDepth}`"
              @click.stop="startSelectedCrawl(row.node, quickMode)"
            >
              Scan
            </button>
            <button
              v-if="row.node.kind === 'host' && !row.node.in_scope"
              type="button"
              class="btn"
              style="padding: 1px 6px; font-size: 10.5px"
              title="Add host to project include scope"
              @click.stop="addHostToScope(row.node)"
            >
              + Scope
            </button>
          </div>

        </template>
        <template #empty>
          <div class="empty-state">
            {{
              inScopeOnly
                ? "No in-scope hosts discovered yet. Uncheck In-Scope Only or add a scope rule."
                : "Site Map is empty. Proxy traffic through spidertrond or replay requests to populate hosts and endpoints."
            }}
          </div>
        </template>
      </SiteMapTreeRows>
      <div
        v-if="nodeMenu"
        class="sitemap-context-menu"
        ref="menuElement"
        role="menu"
        @keydown="onMenuKeydown"
        @focusout="onMenuFocusOut"
        :aria-label="`Actions for ${nodeMenu.node.label}`"
        :style="{ left: `${nodeMenu.x}px`, top: `${nodeMenu.y}px` }"
      >
        <div class="sitemap-context-title mono">{{ nodeMenu.node.kind }} · {{ nodeMenu.node.label }}</div>
        <button type="button" role="menuitem" :disabled="auditBusy" @click="startSelectedAudit(nodeMenu.node, 'passive')">Audit passive</button>
        <button type="button" role="menuitem" :disabled="auditBusy" @click="startSelectedAudit(nodeMenu.node, 'basic_active')">Audit basic active</button>
        <button type="button" role="menuitem" :disabled="auditBusy" @click="startSelectedAudit(nodeMenu.node, 'extended_active')">Audit extended active</button>
        <button type="button" role="menuitem" :disabled="auditBusy" @click="startSelectedAudit(nodeMenu.node, 'intrusive_active')">Audit intrusive active</button>
        <button type="button" role="menuitem" :disabled="quickBusy" @click="startSelectedCrawl(nodeMenu.node, 'crawl')">Crawl branch</button>
        <button type="button" role="menuitem" :disabled="quickBusy" @click="startSelectedCrawl(nodeMenu.node, 'crawl_and_audit')">Crawl + audit branch</button>
        <button type="button" role="menuitem" @click="rightTab = 'reports'; dismissNodeMenu()">View saved reports</button>
      </div>
    </section>

    <div class="sitemap-right">
      <section class="panel">
        <div class="panel-head">
          <span class="mono" style="overflow: hidden; text-overflow: ellipsis">
            {{ selectedNode ? `${selectedNode.scheme}://${selectedNode.host}:${selectedNode.port}${selectedNode.path}` : "Select a Site Map node" }}
          </span>
          <div class="tabs-row">
            <button
              type="button"
              class="tab-chip"
              :class="{ active: rightTab === 'exchanges' }"
              @click="rightTab = 'exchanges'"
            >
              Exchanges ({{ nodeExchanges.length }})
            </button>
            <button
              type="button"
              class="tab-chip"
              :class="{ active: rightTab === 'findings' }"
              @click="rightTab = 'findings'"
            >
              Findings ({{ nodeFindings.length }}{{ hasMoreFindings ? "+" : "" }})
            </button>
            <button type="button" class="tab-chip" :class="{ active: rightTab === 'reports' }"
                    :disabled="!selectedNode" @click="rightTab = 'reports'">Reports</button>
          </div>
        </div>

        <div v-if="rightTab === 'exchanges'" class="table-wrap">
          <table class="grid">
            <thead>
              <tr>
                <th>#</th>
                <th>Method</th>
                <th>Path</th>
                <th>Status</th>
                <th>Type</th>
                <th>Bytes</th>
                <th>Source</th>
                <th>Actor</th>
              </tr>
            </thead>
            <tbody>
              <tr
                v-for="ex in nodeExchanges"
                :key="ex.id"
                :class="{ selected: selectedExchangeId === ex.id }"
                @click="selectExchange(ex.id)"
              >
                <td class="mono muted">#{{ ex.sequence_num }}</td>
                <td class="mono">{{ ex.method }}</td>
                <td class="mono">{{ ex.path }}{{ ex.query ? "?" + ex.query : "" }}</td>
                <td class="mono" :class="statusClass(ex.status_code)">
                  {{ ex.status_code ?? (ex.error_text ? "ERR" : "-") }}
                </td>
                <td class="mono muted">{{ ex.content_type.split(";")[0] || "-" }}</td>
                <td class="mono muted">{{ ex.resp_len }}</td>
                <td class="mono">{{ ex.source }}</td>
                <td class="mono">{{ ex.actor_name }}</td>
              </tr>
              <tr v-if="!nodeExchanges.length">
                <td colspan="8" class="empty-state">No exchanges under this node yet.</td>
              </tr>
            </tbody>
          </table>
        </div>

        <NodeReportHistory
          v-else-if="rightTab === 'reports' && selectedNode"
          :key="`${projectId}:${selectedNode.id}`" :project-id="projectId" :node-id="selectedNode.id"
          :client="client" @open-report="showSavedReport"
        />

        <div v-else-if="rightTab === 'findings'" class="table-wrap">
          <table class="grid">
            <thead>
              <tr>
                <th>Sev</th>
                <th>Title</th>
                <th>Rule</th>
                <th>Evidence</th>
                <th>Time</th>
                <th>Action</th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="f in nodeFindings" :key="f.id">
                <td class="mono" :class="sevClass(f.severity)">{{ f.severity.toUpperCase() }}</td>
                <td><strong>{{ f.title }}</strong><div class="muted">{{ f.description }}</div></td>
                <td class="mono muted">{{ f.rule_id }}</td>
                <td class="mono">{{ f.evidence }}</td>
                <td class="mono muted">{{ formatTime(f.created_at_ms) }}</td>
                <td>
                  <button
                    v-if="f.exchange_id"
                    type="button"
                    class="btn"
                    @click="selectExchange(f.exchange_id); rightTab = 'exchanges'"
                  >
                    Inspect
                  </button>
                </td>
              </tr>
              <tr v-if="!nodeFindings.length">
                <td colspan="6" class="empty-state">{{ loadingFindings ? "Loading findings…" : "No findings recorded under this node." }}</td>
              </tr>
            </tbody>
          </table>
          <button v-if="hasMoreFindings" type="button" class="btn" :disabled="loadingFindings" @click="selectedNode && loadNodeFindings(selectedNode, true)">
            {{ loadingFindings ? "Loading…" : "Load more findings" }}
          </button>
        </div>
      </section>

      <section v-if="artifactJson" class="panel">
        <div class="panel-head">
          <span>endpoint_graph ScanArtifactEnvelope</span>
          <button type="button" class="btn" @click="artifactJson = ''">Close</button>
        </div>
        <pre class="code-view">{{ artifactJson }}</pre>
      </section>

      <section v-else-if="exchangeDetail" class="split-h">
        <div class="panel">
          <div class="panel-head">
            <span>Request #{{ exchangeDetail.summary.sequence_num }}</span>
            <div class="tabs-row">
              <button type="button" class="tab-chip" :class="{ active: reqTab === 'raw' }" @click="reqTab = 'raw'">Raw</button>
              <button type="button" class="tab-chip" :class="{ active: reqTab === 'hex' }" @click="reqTab = 'hex'">Hex</button>
              <button type="button" class="btn btn-primary" @click="emit('send-to-replay', exchangeDetail)">→ Replay</button>
              <button type="button" class="btn" @click="emit('send-to-automate', exchangeDetail)">→ Automate</button>
              <button type="button" class="btn btn-mint" @click="emit('run-active-scan', exchangeDetail.summary.id, auditPostForms && exchangeDetail.summary.method === 'POST')">Active Scan</button>
            </div>
          </div>
          <pre v-if="reqTab === 'raw'" class="code-view">{{ exchangeDetail.req_text }}</pre>
          <pre v-else class="code-view">{{ base64ToHexdump(exchangeDetail.req_raw_base64) }}</pre>
        </div>

        <div class="panel">
          <div class="panel-head">
            <span>Response · {{ exchangeDetail.summary.status_code ?? "ERR" }} · {{ exchangeDetail.summary.duration_ms }}ms</span>
            <div class="tabs-row">
              <button type="button" class="tab-chip" :class="{ active: respTab === 'raw' }" @click="respTab = 'raw'">Raw</button>
              <button type="button" class="tab-chip" :class="{ active: respTab === 'hex' }" @click="respTab = 'hex'">Hex</button>
              <button type="button" class="tab-chip" :class="{ active: respTab === 'findings' }" @click="respTab = 'findings'">Findings<span v-if="responseFindings"> ({{ responseFindings.length }})</span></button>
              <button type="button" class="btn" @click="emit('open-exchange', exchangeDetail.summary.id)">History</button>
            </div>
          </div>
          <pre v-if="respTab === 'raw'" class="code-view">{{ exchangeDetail.resp_text || exchangeDetail.summary.error_text || "(empty response)" }}</pre>
          <pre v-else-if="respTab === 'hex'" class="code-view">{{ base64ToHexdump(exchangeDetail.resp_raw_base64) }}</pre>
          <div v-else class="response-findings" aria-label="Findings linked to this exchange">
            <p v-if="!responseFindings">Project findings are unavailable.</p>
            <p v-else-if="!responseFindings.length">No stored findings are linked to this exchange.</p>
            <details v-for="f in responseFindings" :key="f.id">
              <summary>{{ f.title }} · {{ f.severity }} · {{ f.status }}</summary>
              <p><code>{{ f.rule_id }}</code> · {{ f.confidence }} confidence</p>
              <p v-if="f.description">{{ f.description }}</p>
              <p v-if="f.evidence"><strong>Evidence</strong><br>{{ f.evidence }}</p>
              <p v-if="f.remediation"><strong>Remediation</strong><br>{{ f.remediation }}</p>
            </details>
            <section v-if="displayedJob" aria-label="Passive checks for this response">
              <h4>Passive checks in report {{ displayedJob.id.slice(0, 8) }}</h4>
              <ul v-if="responseInspections.length">
                <li v-for="({ check, sample }, index) in responseInspections" :key="index">
                  {{ check }} · Signals {{ sample.signals_detected }} · Findings created {{ sample.findings_created }}
                  <span v-if="sample.body_inspection"> · {{ bodyInspectionLabels[sample.body_inspection] }}</span>
                  <span v-if="sample.findings_suppressed"> · Duplicates suppressed {{ sample.findings_suppressed }}</span>
                  <span v-if="sample.storage_errors"> · {{ sample.storage_errors }} storage errors</span>
                  <EnforcedCspEvidence v-if="sample.enforced_csp_checks" :checks="sample.enforced_csp_checks" />
                </li>
              </ul>
              <p v-else>No passive check sample for this response in this report.</p>
            </section>
          </div>
        </div>
      </section>

      <section v-else class="panel">
        <div class="empty-state">Select a node and exchange to inspect raw wire bytes.</div>
      </section>
    </div>
  </div>
</template>

<style scoped>
.crawl-depth-report table.grid td { vertical-align: top; }
.response-findings {
  overflow: auto;
  overflow-wrap: anywhere;
  padding: 0.5rem;
}
.response-findings details { margin-bottom: 0.5rem; }
.response-findings summary { cursor: pointer; }
.response-findings p { white-space: pre-wrap; }

.sitemap-context-menu {
  position: fixed;
  z-index: 1000;
  display: flex;
  flex-direction: column;
  min-width: 230px;
  padding: 5px;
  border: 1px solid var(--line-strong);
  border-radius: 7px;
  background: var(--bg-raised);
  box-shadow: 0 12px 32px rgba(0, 0, 0, 0.35);
}

.sitemap-context-title {
  max-width: 230px;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
  padding: 5px 7px;
  color: var(--muted);
  font-size: 11px;
}

.sitemap-context-menu button {
  border: 0;
  border-radius: 4px;
  background: transparent;
  color: var(--ink);
  cursor: pointer;
  padding: 7px;
  text-align: left;
  font-size: 12px;
}

.sitemap-context-menu button:hover:not(:disabled),
.sitemap-context-menu button:focus-visible {
  background: var(--bg-hover);
  outline: 1px solid var(--amber);
}

.sitemap-context-menu button:disabled {
  opacity: 0.5;
  cursor: not-allowed;
}
</style>

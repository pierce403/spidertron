<script setup lang="ts">
import { computed, onBeforeUnmount, ref, watch } from "vue";
import CrawlDepthReport from "./CrawlDepthReport.vue";
import { formatTime, SpidertronClient } from "../api";
import type { FindingRecord, QuickScanJobRecord } from "../types";

const props = defineProps<{
  client: SpidertronClient;
  projectId: string;
  findings: FindingRecord[];
  report?: QuickScanJobRecord | null;
}>();

const emit = defineEmits<{
  (e: "open-exchange", exchangeId: string): void;
  (e: "refresh"): void;
  (e: "clear-report"): void;
  (e: "notify", msg: string): void;
}>();

const reportIds = computed(() => {
  if (!props.report) return null;
  const ids = new Set<string>();
  if (props.report.project_id === props.projectId) {
    for (const row of props.report.passive_check_coverage ?? []) {
      for (const id of row.finding_ids ?? []) ids.add(id);
    }
    for (const row of props.report.audit_check_coverage ?? []) {
      for (const id of row.finding_ids ?? []) ids.add(id);
    }
  }
  return ids;
});
const exportDisabled = computed(() => Boolean(props.report && (
  props.report.project_id !== props.projectId || (props.report.findings_count > 0 && !reportIds.value?.size)
)));
const visibleFindings = computed(() => props.findings.filter(finding =>
  finding.project_id === props.projectId && (!reportIds.value || reportIds.value.has(finding.id))
));

// Sorting and filtering apply to the table only; exports keep covering the whole set.
type SortKey = "severity" | "title" | "category" | "rule_id" | "actor_name" | "status" | "created_at_ms";
const SEVERITY_RANK: Record<string, number> = { critical: 5, high: 4, medium: 3, low: 2, info: 1, informational: 1 };
const filterText = ref("");
const filterSeverity = ref("");
const filterStatus = ref("");
const filterCategory = ref("");
const sortKey = ref<SortKey>("created_at_ms");
const sortDescending = ref(true);
const distinct = (pick: (f: FindingRecord) => string) =>
  computed(() => [...new Set(visibleFindings.value.map(pick))].filter(Boolean).sort());
const severityChoices = computed(() =>
  [...new Set(visibleFindings.value.map(f => f.severity.toLowerCase()))]
    .sort((a, b) => (SEVERITY_RANK[b] ?? 0) - (SEVERITY_RANK[a] ?? 0)));
const statusChoices = distinct(f => f.status);
const categoryChoices = distinct(f => f.category);
const filtersActive = computed(() => Boolean(filterText.value.trim() || filterSeverity.value || filterStatus.value || filterCategory.value));
function clearFilters() {
  filterText.value = "";
  filterSeverity.value = "";
  filterStatus.value = "";
  filterCategory.value = "";
}
function sortBy(key: SortKey) {
  if (sortKey.value === key) {
    sortDescending.value = !sortDescending.value;
  } else {
    sortKey.value = key;
    sortDescending.value = key === "severity" || key === "created_at_ms";
  }
}
const sortMark = (key: SortKey) => (sortKey.value === key ? (sortDescending.value ? " ▼" : " ▲") : "");
const ariaSort = (key: SortKey) => (sortKey.value === key ? (sortDescending.value ? "descending" : "ascending") : "none");
const shownFindings = computed(() => {
  const words = filterText.value.toLowerCase().split(/\s+/).filter(Boolean);
  const rows = visibleFindings.value.filter(f => {
    if (filterSeverity.value && f.severity.toLowerCase() !== filterSeverity.value) return false;
    if (filterStatus.value && f.status !== filterStatus.value) return false;
    if (filterCategory.value && f.category !== filterCategory.value) return false;
    if (!words.length) return true;
    const text = `${f.title} ${f.description} ${f.rule_id} ${f.category} ${f.evidence} ${f.actor_name}`.toLowerCase();
    return words.every(word => text.includes(word));
  });
  const key = sortKey.value;
  const direction = sortDescending.value ? -1 : 1;
  return rows.sort((a, b) => {
    let order: number;
    if (key === "severity") {
      order = (SEVERITY_RANK[a.severity.toLowerCase()] ?? 0) - (SEVERITY_RANK[b.severity.toLowerCase()] ?? 0);
    } else if (key === "created_at_ms") {
      order = a.created_at_ms - b.created_at_ms;
    } else {
      order = a[key].localeCompare(b[key]);
    }
    // Newest first among equals, whichever way the column is sorted.
    return order * direction || b.created_at_ms - a.created_at_ms;
  });
});

const redactExport = ref(true);
type OastStatus = {
  running: boolean;
  listen_addr: string | null;
  public_base_url: string | null;
  supported_protocols: string[];
};
type OastToken = {
  token: string;
  label: string;
  callback_url: string;
  check_id: string | null;
  source_exchange_id: string | null;
  expires_at_ms: number;
};
type OastInteraction = {
  id: string;
  token: string | null;
  method: string;
  path: string;
  correlation_status: string;
  is_duplicate: boolean;
  received_at_ms: number;
  confirmation_note: string;
};
const showOast = ref(false);
const oastStatus = ref<OastStatus | null>(null);
const oastTokens = ref<OastToken[]>([]);
const oastInteractions = ref<OastInteraction[]>([]);
const oastBind = ref("127.0.0.1:0");
const oastPublicUrl = ref("");
const oastLabel = ref("manual-test");
const oastBusy = ref(false);
const oastError = ref("");
let oastTimer: number | undefined;

async function refreshOast(silent = false) {
  if (!props.projectId || !showOast.value) return;
  const projectId = props.projectId;
  try {
    const pid = encodeURIComponent(projectId);
    const [status, tokens, interactions] = await Promise.all([
      props.client.get<OastStatus>("/api/oast/status"),
      props.client.get<OastToken[]>(`/api/projects/${pid}/oast/tokens`),
      props.client.get<OastInteraction[]>(`/api/projects/${pid}/oast/interactions`),
    ]);
    if (projectId !== props.projectId || !showOast.value) return;
    oastStatus.value = status;
    oastTokens.value = tokens.slice(-100).reverse();
    oastInteractions.value = interactions.slice(-100).reverse();
    if (!silent) oastError.value = "";
  } catch (error) {
    if (!silent) oastError.value = String(error);
  }
}

async function setOastRunning(running: boolean) {
  oastBusy.value = true;
  oastError.value = "";
  try {
    if (running) {
      await props.client.post("/api/oast/start", {
        listen_addr: oastBind.value.trim() || "127.0.0.1:0",
        public_base_url: oastPublicUrl.value.trim() || null,
      });
    } else {
      await props.client.post("/api/oast/stop", {});
    }
    await refreshOast();
    emit("notify", running ? "HTTP callback listener started" : "HTTP callback listener stopped");
  } catch (error) {
    oastError.value = String(error);
  } finally {
    oastBusy.value = false;
  }
}

async function generateOastToken() {
  if (!props.projectId) return;
  oastBusy.value = true;
  oastError.value = "";
  try {
    await props.client.post(`/api/projects/${encodeURIComponent(props.projectId)}/oast/tokens`, {
      label: oastLabel.value.trim() || "manual-test",
    });
    await refreshOast();
    emit("notify", "HTTP callback URL created");
  } catch (error) {
    oastError.value = String(error);
  } finally {
    oastBusy.value = false;
  }
}

watch([showOast, () => props.projectId], ([visible]) => {
  if (oastTimer !== undefined) window.clearInterval(oastTimer);
  oastTimer = undefined;
  oastStatus.value = null;
  oastTokens.value = [];
  oastInteractions.value = [];
  if (visible && props.projectId) {
    void refreshOast();
    oastTimer = window.setInterval(() => void refreshOast(true), 3000);
  }
});
onBeforeUnmount(() => {
  if (oastTimer !== undefined) window.clearInterval(oastTimer);
});

function sevClass(sev: string): string {
  if (sev === "high" || sev === "critical") return "sev-high";
  if (sev === "medium") return "sev-medium";
  return "sev-low";
}

async function setStatus(fid: string, status: string) {
  await props.client.patch(`/api/projects/${props.projectId}/findings/${fid}`, { status });
  emit("notify", `Updated finding status -> ${status}`);
  emit("refresh");
}

async function addManualFinding() {
  const title = window.prompt("Manual finding title:");
  if (!title?.trim()) return;
  const severity = window.prompt("Severity (critical, high, medium, low, info):", "medium") || "medium";
  const evidence = window.prompt("Evidence summary:", "") || "";
  try {
    await props.client.post(`/api/projects/${props.projectId}/findings`, {
      title: title.trim(),
      severity: severity.trim(),
      evidence,
      category: "manual",
      confidence: "confirmed",
    });
    emit("notify", `Created manual finding '${title.trim()}'`);
    emit("refresh");
  } catch (err) {
    emit("notify", `Failed to create finding: ${String(err)}`);
  }
}

async function exportReport(format: "html" | "sarif" | "json" | "csv") {
  const ids = reportIds.value;
  if (exportDisabled.value) return;
  const job = props.report && ids?.size === props.report.findings_count ? props.report : null;
  const project = `/api/projects/${encodeURIComponent(props.projectId)}`;
  const endpoint = job ? `${project}/quickscan/${encodeURIComponent(job.id)}/reports/export` : `${project}/reports/export`;
  try {
    const res = await props.client.post<{
      filename: string;
      content_type: string;
      content: string;
      findings_count: number;
      redactions_applied: number;
    }>(endpoint, {
      format,
      redact: redactExport.value,
      ...(ids && !job && { finding_ids: [...ids] }),
    });
    const blob = new Blob([res.content], { type: res.content_type });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = res.filename;
    a.click();
    URL.revokeObjectURL(url);
    emit(
      "notify",
      `Exported ${format.toUpperCase()} (${res.findings_count} findings, ${res.redactions_applied} redactions)`
    );
  } catch (err) {
    emit("notify", `Report export failed: ${String(err)}`);
  }
}
</script>

<template>
  <section class="panel" style="flex: 1">
    <div class="panel-head">
      <span>{{ showOast ? "HTTP OAST Receiver" : report ? `Findings from report ${report.id.slice(0, 8)} (${visibleFindings.length})` : `Passive, Active & Manual Findings (${visibleFindings.length})` }}</span>
      <div class="tabs-row">
        <button type="button" class="btn" :aria-pressed="showOast" @click="showOast = !showOast">{{ showOast ? "Findings" : "HTTP OAST" }}</button>
        <template v-if="!showOast">
        <button v-if="report" type="button" class="btn" @click="emit('clear-report')">All project findings</button>
        <button type="button" v-if="!report" class="btn btn-primary" @click="addManualFinding">+ Manual Finding</button>
        <label class="check-label"><input v-model="redactExport" type="checkbox" /> Redact Secrets</label>
        <button type="button" class="btn" :disabled="exportDisabled" @click="exportReport('html')">HTML</button>
        <button type="button" class="btn" :disabled="exportDisabled" @click="exportReport('sarif')">SARIF</button>
        <button type="button" class="btn" :disabled="exportDisabled" @click="exportReport('json')">JSON</button>
        <button type="button" class="btn" :disabled="exportDisabled" @click="exportReport('csv')">CSV</button>
        <button type="button" class="btn" @click="emit('refresh')">Refresh</button>
        </template>
        <button v-else type="button" class="btn" @click="refreshOast()">Refresh</button>
      </div>
    </div>
    <p v-if="!showOast && report?.status" class="muted">
      Scan status {{ report.status }}
      <template v-if="report.mode === 'crawl' && report.operation !== 'selected_audit'"> · Crawl only</template>
    </p>
    <p v-if="!showOast && report?.error_text && report.project_id === projectId && report.operation !== 'selected_audit'"
       class="muted saved-report-stop">Stop reason · {{ report.error_text }}</p>
    <CrawlDepthReport
      v-if="!showOast && report && report.project_id === projectId && report.operation !== 'selected_audit'"
      :key="report.id" class="saved-report-depth" :client="client" :project-id="projectId" :job="report" expanded
      @open-exchange="emit('open-exchange', $event)"
    />
    <p v-if="!showOast && report && reportIds && reportIds.size < report.findings_count" class="muted" role="status">
      Linked findings in this report · {{ reportIds.size }} of {{ report.findings_count }}
    </p>
    <div v-if="showOast" class="table-wrap" style="padding: 12px; overflow: auto">
      <div class="tabs-row" style="flex-wrap: wrap; margin-bottom: 12px">
        <span class="pill">HTTP receiver: {{ oastStatus?.running ? "running" : "stopped" }}</span>
        <span v-if="oastStatus?.running" class="mono muted">{{ oastStatus.listen_addr }} · {{ oastStatus.public_base_url }}</span>
      </div>
      <div class="tabs-row" style="flex-wrap: wrap; margin-bottom: 8px">
        <label>Listen address <input v-model="oastBind" class="input mono" :disabled="oastStatus?.running || oastBusy" aria-label="OAST listen address" /></label>
        <label>Public callback base URL <input v-model="oastPublicUrl" class="input mono" :disabled="oastStatus?.running || oastBusy" placeholder="Optional for local targets" aria-label="OAST public callback base URL" /></label>
        <button v-if="!oastStatus?.running" type="button" class="btn btn-primary" :disabled="oastBusy || !oastStatus" @click="setOastRunning(true)">Start receiver</button>
        <button v-else type="button" class="btn" :disabled="oastBusy" @click="setOastRunning(false)">Stop receiver</button>
      </div>
      <p class="muted">The receiver is shared across projects; callback records are project-isolated. Extended URL-fetch audits need a running receiver. For a remote target, set a callback URL it can reach.</p>
      <p v-if="oastError" role="alert" class="sev-high">{{ oastError }}</p>
      <div class="tabs-row" style="flex-wrap: wrap; margin: 16px 0 8px">
        <strong>Recent callback URLs ({{ oastTokens.length }})</strong>
        <input v-model="oastLabel" class="input" aria-label="New callback label" />
        <button type="button" class="btn" :disabled="oastBusy || !oastStatus?.running" @click="generateOastToken">New test URL</button>
      </div>
      <table class="grid">
        <thead><tr><th>Label</th><th>URL</th><th>Check</th><th>Expires</th></tr></thead>
        <tbody>
          <tr v-for="token in oastTokens" :key="token.token">
            <td>{{ token.label }}</td><td class="mono">{{ token.callback_url }}</td>
            <td class="mono muted">{{ token.check_id ?? "manual" }}</td>
            <td class="mono muted">{{ formatTime(token.expires_at_ms) }}</td>
          </tr>
          <tr v-if="!oastTokens.length"><td colspan="4" class="empty-state">No callback URLs in this project.</td></tr>
        </tbody>
      </table>
      <div class="tabs-row" style="margin: 16px 0 8px"><strong>Recent HTTP interactions ({{ oastInteractions.length }})</strong></div>
      <table class="grid">
        <thead><tr><th>Time</th><th>Method</th><th>Path</th><th>Correlation</th><th>Note</th></tr></thead>
        <tbody>
          <tr v-for="interaction in oastInteractions" :key="interaction.id">
            <td class="mono muted">{{ formatTime(interaction.received_at_ms) }}</td>
            <td class="mono">{{ interaction.method }}</td><td class="mono">{{ interaction.path }}</td>
            <td>{{ interaction.correlation_status }}{{ interaction.is_duplicate ? " · duplicate" : "" }}</td>
            <td class="muted">{{ interaction.confirmation_note }}</td>
          </tr>
          <tr v-if="!oastInteractions.length"><td colspan="5" class="empty-state">No HTTP callbacks recorded for this project.</td></tr>
        </tbody>
      </table>
    </div>
    <form v-if="!showOast" class="toolbar" style="border-radius: 0; border-inline: 0; flex-wrap: wrap" role="search" aria-label="Filter findings" @submit.prevent>
      <input v-model="filterText" class="input" type="search" placeholder="Filter by title, rule, evidence, actor…" aria-label="Filter text" style="flex: 1; min-width: 200px" />
      <select v-model="filterSeverity" class="select" aria-label="Severity">
        <option value="">Any severity</option>
        <option v-for="value in severityChoices" :key="value" :value="value">{{ value }}</option>
      </select>
      <select v-model="filterStatus" class="select" aria-label="Status">
        <option value="">Any status</option>
        <option v-for="value in statusChoices" :key="value" :value="value">{{ value }}</option>
      </select>
      <select v-model="filterCategory" class="select" aria-label="Category" style="max-width: 200px">
        <option value="">Any category</option>
        <option v-for="value in categoryChoices" :key="value" :value="value">{{ value }}</option>
      </select>
      <button type="button" class="btn" :disabled="!filtersActive" @click="clearFilters">Clear</button>
      <span class="muted" role="status">{{ filtersActive ? `${shownFindings.length} of ${visibleFindings.length} shown` : `${visibleFindings.length} findings` }}</span>
    </form>
    <div v-if="!showOast" class="table-wrap">
      <table class="grid">
        <thead>
          <tr>
            <th :aria-sort="ariaSort('severity')"><button type="button" class="sort-head" @click="sortBy('severity')">Sev{{ sortMark('severity') }}</button></th>
            <th :aria-sort="ariaSort('title')"><button type="button" class="sort-head" @click="sortBy('title')">Title{{ sortMark('title') }}</button></th>
            <th :aria-sort="ariaSort('category')"><button type="button" class="sort-head" @click="sortBy('category')">Category{{ sortMark('category') }}</button></th>
            <th :aria-sort="ariaSort('rule_id')"><button type="button" class="sort-head" @click="sortBy('rule_id')">Rule{{ sortMark('rule_id') }}</button></th>
            <th>Evidence</th>
            <th :aria-sort="ariaSort('actor_name')"><button type="button" class="sort-head" @click="sortBy('actor_name')">Actor{{ sortMark('actor_name') }}</button></th>
            <th :aria-sort="ariaSort('status')"><button type="button" class="sort-head" @click="sortBy('status')">Status{{ sortMark('status') }}</button></th>
            <th :aria-sort="ariaSort('created_at_ms')"><button type="button" class="sort-head" @click="sortBy('created_at_ms')">Time{{ sortMark('created_at_ms') }}</button></th>
            <th>Source</th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="f in shownFindings" :key="f.id">
            <td class="mono" :class="sevClass(f.severity)">{{ f.severity.toUpperCase() }}</td>
            <td><strong>{{ f.title }}</strong><div class="muted">{{ f.description }}</div></td>
            <td class="mono">{{ f.category }}</td>
            <td class="mono muted">{{ f.rule_id }}</td>
            <td class="mono">{{ f.evidence }}</td>
            <td class="mono">{{ f.actor_name }}</td>
            <td>
              <select
                class="select"
                :value="f.status"
                @change="setStatus(f.id, ($event.target as HTMLSelectElement).value)"
              >
                <option value="open">open</option>
                <option value="confirmed">confirmed</option>
                <option value="false_positive">false_positive</option>
                <option value="fixed">fixed</option>
              </select>
            </td>
            <td class="mono muted">{{ formatTime(f.created_at_ms) }}</td>
            <td>
              <button
                v-if="f.exchange_id"
                type="button"
                class="btn"
                @click="emit('open-exchange', f.exchange_id)"
              >
                Exchange
              </button>
            </td>
          </tr>
          <tr v-if="visibleFindings.length && !shownFindings.length">
            <td colspan="9" class="empty-state">No finding matches these filters.</td>
          </tr>
          <tr v-if="!visibleFindings.length">
            <td colspan="9" class="empty-state">
              <template v-if="report">{{ report.findings_count === 0 ? "This report created no findings." : "No linked findings are available in this project." }}</template>
              <template v-else>No findings yet. Passive checks run automatically on captured traffic; trigger Active Scan from HTTP History for in-scope targets.</template>
            </td>
          </tr>
        </tbody>
      </table>
    </div>
  </section>
</template>

<style scoped>
.saved-report-depth { max-height: 45vh; overflow: auto; }
.sort-head { all: unset; cursor: pointer; font: inherit; color: inherit; white-space: nowrap; }
.sort-head:hover { text-decoration: underline; }
.sort-head:focus-visible { outline: 2px solid currentColor; outline-offset: 2px; }
</style>

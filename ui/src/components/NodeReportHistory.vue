<script setup lang="ts">
import { onBeforeUnmount, onMounted, ref } from "vue";
import type { SpidertronClient } from "../api";
import type { QuickScanJobRecord } from "../types";

type ReportSummary = Pick<QuickScanJobRecord, "id" | "created_at_ms" | "operation" | "engine" | "mode" | "audit_level" | "status" | "findings_count"> & { branch_crawl: boolean };
const props = defineProps<{ client: SpidertronClient; projectId: string; nodeId: string }>();
const emit = defineEmits<{ (e: "open-report", job: QuickScanJobRecord): void }>();
const rows = ref<ReportSummary[]>([]);
const loading = ref(true);
const error = ref("");
const opening = ref("");
let generation = 0;

async function refresh() {
  const request = ++generation;
  opening.value = "";
  loading.value = true;
  error.value = "";
  try {
    const query = new URLSearchParams({ node_id: props.nodeId });
    const result = await props.client.get<ReportSummary[]>(`/api/projects/${props.projectId}/sitemap/reports?${query}`);
    if (request === generation) rows.value = result;
  } catch (cause) {
    if (request === generation) error.value = String(cause);
  } finally {
    if (request === generation) loading.value = false;
  }
}

async function openReport(id: string) {
  const request = ++generation;
  opening.value = id;
  error.value = "";
  try {
    const job = await props.client.get<QuickScanJobRecord>(`/api/projects/${props.projectId}/quickscan/${encodeURIComponent(id)}`);
    if (request === generation && job.project_id === props.projectId && job.id === id) emit("open-report", job);
  } catch (cause) {
    if (request === generation) error.value = String(cause);
  } finally {
    if (request === generation) opening.value = "";
  }
}

onMounted(refresh);
onBeforeUnmount(() => { ++generation; });
</script>

<template>
  <section class="table-wrap node-report-history" aria-label="Saved reports for this node">
    <div class="toolbar">
      <span>Reports started here</span><span class="spacer"></span>
      <button class="btn" type="button" :disabled="loading" @click="refresh">Refresh reports</button>
    </div>
    <p v-if="error" role="alert">{{ error }}</p>
    <p v-if="loading" role="status">Loading reports…</p>
    <table v-else-if="rows.length" class="grid">
      <thead><tr><th>Started</th><th>Operation</th><th>Audit level</th><th>Status</th><th>Findings</th><th>Report</th></tr></thead>
      <tbody>
        <tr v-for="row in rows" :key="row.id" :data-job-id="row.id">
          <td>{{ new Date(row.created_at_ms).toLocaleString() }}</td>
          <td>{{ row.operation === "selected_audit" ? "Selected audit" : row.mode === "crawl" ? "Crawl" : "Crawl + audit" }}
            <div v-if="row.operation === 'crawl'" class="muted">{{ row.engine }} · {{ row.branch_crawl ? "branch" : "domain" }}</div>
          </td>
          <td>{{ row.operation === "selected_audit" || row.mode === "crawl_and_audit" ? row.audit_level.replaceAll("_", " ") : "—" }}</td>
          <td>{{ row.status }}</td><td>{{ row.findings_count }}</td>
          <td><button class="btn" type="button" :title="row.id" :aria-label="`Open report ${row.id}`" :disabled="opening === row.id" @click="openReport(row.id)">Open {{ row.id.slice(0, 8) }}</button></td>
        </tr>
      </tbody>
    </table>
    <p v-else-if="!error" class="empty-state">No saved reports started here.</p>
  </section>
</template>

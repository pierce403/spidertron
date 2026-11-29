<script setup lang="ts">
import { formatTime, SpidertronClient } from "../api";
import type { FindingRecord } from "../types";

const props = defineProps<{
  client: SpidertronClient;
  projectId: string;
  findings: FindingRecord[];
}>();

const emit = defineEmits<{
  (e: "open-exchange", exchangeId: string): void;
  (e: "refresh"): void;
  (e: "notify", msg: string): void;
}>();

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
</script>

<template>
  <section class="panel" style="flex: 1">
    <div class="panel-head">
      <span>Passive &amp; Active Findings ({{ findings.length }})</span>
      <button type="button" class="btn" @click="emit('refresh')">Refresh</button>
    </div>
    <div class="table-wrap">
      <table class="grid">
        <thead>
          <tr>
            <th>Sev</th>
            <th>Title</th>
            <th>Category</th>
            <th>Rule</th>
            <th>Evidence</th>
            <th>Actor</th>
            <th>Status</th>
            <th>Time</th>
            <th>Source</th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="f in findings" :key="f.id">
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
          <tr v-if="!findings.length">
            <td colspan="9" class="empty-state">
              No findings yet. Passive checks run automatically on captured traffic; trigger Active Scan from HTTP History for in-scope targets.
            </td>
          </tr>
        </tbody>
      </table>
    </div>
  </section>
</template>

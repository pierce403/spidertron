<script setup lang="ts">
import { onBeforeUnmount, ref } from "vue";
import type { SpidertronClient } from "../api";

type RuleEvidence = {
  exported_finding_ids?: string[];
  header_observations?: { signal: number; no_signal: number; not_applicable: number };
  recorded_checks?: { completed: number; skipped: number; incomplete: number; error: number };
};

type OwaspEvidence = {
  edition: string;
  categories: { id: string; name: string; rules: Record<string, RuleEvidence> }[];
  unmapped_findings: number;
  unmapped_check_entries: number;
};

const props = defineProps<{ client: SpidertronClient; projectId: string; jobId: string }>();
const evidence = ref<OwaspEvidence>();
const error = ref("");
let version = 0;

async function loadEvidence() {
  const request = ++version;
  evidence.value = undefined;
  error.value = "";
  try {
    const result = await props.client.get<OwaspEvidence>(
      `/api/projects/${encodeURIComponent(props.projectId)}/quickscan/${encodeURIComponent(props.jobId)}/owasp-evidence`
    );
    if (request === version) evidence.value = result;
  } catch (cause) {
    if (request === version) error.value = cause instanceof Error ? cause.message : String(cause);
  }
}

function onToggle(event: Event) {
  if ((event.currentTarget as HTMLDetailsElement).open) {
    void loadEvidence();
  } else {
    ++version;
    evidence.value = undefined;
    error.value = "";
  }
}

onBeforeUnmount(() => { ++version; });
</script>

<template>
  <details class="scan-owasp-evidence mono" @toggle="onToggle">
    <summary>OWASP Top 10 evidence</summary>
    <div v-if="error" role="alert">
      Could not load this job’s evidence. {{ error }}
      <button class="btn" type="button" @click="loadEvidence">Retry</button>
    </div>
    <template v-else-if="evidence">
      <table class="grid">
        <caption>{{ evidence.edition }} · Recorded checks and findings (false positives excluded)</caption>
        <thead><tr><th scope="col">Category</th><th scope="col">Evidence for this job</th></tr></thead>
        <tbody>
          <tr v-for="category in evidence.categories" :key="category.id" :data-category="category.id">
            <th scope="row">{{ category.id }} {{ category.name }}</th>
            <td>
              <span v-if="!Object.keys(category.rules).length" class="muted">No mapped evidence</span>
              <ul v-else>
                <li v-for="(rule, name) in category.rules" :key="name">
                  <code>{{ name }}</code> · {{ rule.exported_finding_ids?.length ?? 0 }} {{ rule.exported_finding_ids?.length === 1 ? "finding" : "findings" }}
                  <span v-if="rule.header_observations">
                    · {{ rule.header_observations.signal }} {{ rule.header_observations.signal === 1 ? "signal" : "signals" }},
                    {{ rule.header_observations.no_signal }} no signal,
                    {{ rule.header_observations.not_applicable }} inapplicable
                  </span>
                  <span v-if="rule.recorded_checks">
                    · {{ rule.recorded_checks.completed }} completed,
                    {{ rule.recorded_checks.skipped }} skipped,
                    {{ rule.recorded_checks.incomplete }} incomplete,
                    {{ rule.recorded_checks.error }} errors
                  </span>
                </li>
              </ul>
            </td>
          </tr>
        </tbody>
      </table>
      <p v-if="evidence.unmapped_findings || evidence.unmapped_check_entries">
        Outside this mapping · {{ evidence.unmapped_findings }} findings · {{ evidence.unmapped_check_entries }} check entries
      </p>
    </template>
    <p v-else role="status">Loading recorded evidence…</p>
  </details>
</template>

<style scoped>
details { max-height: 50vh; overflow: auto; flex-shrink: 0; padding: 4px 10px; font-size: 11.5px; }
caption, th { text-align: left; }
table.grid th, table.grid td { vertical-align: top; white-space: normal; overflow-wrap: anywhere; }
table.grid thead th:first-child { width: 30%; }
table.grid tbody th { position: static; }
table.grid tbody tr { cursor: default; }
ul { margin: 0; padding-left: 1rem; }
</style>

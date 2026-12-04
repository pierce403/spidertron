<script setup lang="ts">
import type { SpidertronClient } from "../api";
import type { QuickScanJobRecord } from "../types";
import CrawlDepthPages from "./CrawlDepthPages.vue";

defineProps<{ client: SpidertronClient; projectId: string; job: QuickScanJobRecord; expanded?: boolean }>();
const emit = defineEmits<{ (e: "open-exchange", id: string): void }>();
</script>

<template>
  <details
    :open="expanded"
    class="mono crawl-depth-report"
    style="padding: 4px 10px; font-size: 11.5px"
  >
    <summary>Pages by crawl depth</summary>
    <p v-if="job.branch_start_url_count !== undefined">
      Branch starting URLs supplied: {{ job.branch_start_url_count }}. Starting URLs are at depth 0, including previously recorded pages.
    </p>
    <p v-if="job.metadata_responses" class="crawl-capture-counts">
      Captured responses · navigation pages {{ (job.pages_by_depth ?? []).reduce((total, count) => total + count, 0) }}
      · <span title="Captured responses for robots files, sitemaps, API descriptions, and source maps">discovery metadata {{ job.metadata_responses.discovery }}</span>
      · <span title="Captured responses for other metadata requests, including well-known configuration paths">other metadata {{ job.metadata_responses.other }}</span>
    </p>
    <p v-if="job.metadata_responses_missing !== undefined">
      Metadata attempts without a captured response: {{ job.metadata_responses_missing }}
    </p>
    <p v-if="job.navigation_responses_missing !== undefined">
      Navigation attempts without a captured response: {{ job.navigation_responses_missing }}
    </p>
    <table v-if="job.pages_by_depth?.length" class="grid">
      <thead><tr><th scope="col">Navigation depth</th><th scope="col">Pages captured</th>
        <th v-if="job.http_status_counts_by_depth?.length" scope="col">HTTP responses by status</th>
        <th v-if="job.page_samples_by_depth?.length || job.indexed_pages_by_depth?.length" scope="col">Saved requests</th>
      </tr></thead>
      <tbody>
        <tr v-for="(count, depth) in job.pages_by_depth" :key="depth">
          <td>{{ depth }}</td><td>{{ count }}</td>
          <td v-if="job.http_status_counts_by_depth?.length">
            {{ Object.entries(job.http_status_counts_by_depth[depth] ?? {})
              .map(([status, total]) => `${status === 'unavailable' ? 'No parsed status' : status} × ${total}`).join(', ') || '—' }}
          </td>
          <td v-if="job.page_samples_by_depth?.length || job.indexed_pages_by_depth?.length">
            <button v-for="sample in job.page_samples_by_depth?.[depth]" :key="sample.exchange_id"
              class="btn" type="button" :aria-label="`Open request #${sample.sequence_num} at depth ${depth} in History`"
              @click="emit('open-exchange', sample.exchange_id)">#{{ sample.sequence_num }}</button>
            <CrawlDepthPages
              v-if="job.status !== 'running' && (job.indexed_pages_by_depth?.[depth] ?? 0) > 0"
              :client="client" :project="projectId" :job="job.id" :depth="depth"
              :indexed="job.indexed_pages_by_depth![depth]" @open-exchange="emit('open-exchange', $event)"
            />
            <small v-if="job.indexed_pages_by_depth && job.indexed_pages_by_depth[depth] < count">
              {{ job.indexed_pages_by_depth[depth] }} of {{ count }} captures indexed
            </small>
            <small v-else-if="job.status === 'running' && job.indexed_pages_by_depth && count > (job.page_samples_by_depth?.[depth]?.length ?? 0)">
              Showing the first {{ job.page_samples_by_depth?.[depth]?.length ?? 0 }} requests. The full list opens when the crawl stops.
            </small>
            <small v-else-if="!job.indexed_pages_by_depth && count > (job.page_samples_by_depth?.[depth]?.length ?? 0)">
              This report retained {{ job.page_samples_by_depth?.[depth]?.length ?? 0 }} of {{ count }} requests.
            </small>
          </td>
        </tr>
      </tbody>
    </table>
    <p v-else-if="job.metadata_responses">
      {{ job.metadata_responses.discovery || job.metadata_responses.other
        ? "Only metadata responses have been captured. No navigation depth has been observed."
        : "No navigation page response has been captured." }}
    </p>
    <p v-else>No page depth counts recorded.</p>
  </details>
</template>

<style scoped>
table.grid td { vertical-align: top; }
</style>

<script setup lang="ts">
import { onBeforeUnmount, ref } from "vue";
import type { SpidertronClient } from "../api";

interface Capture {
  exchange_id: string;
  sequence_num: number;
  method: string;
  scheme: string;
  host: string;
  port: number;
  path: string;
  query: string;
  status_code: number | null;
}

interface CapturePage {
  pages: Capture[];
  next_after: number | null;
  captured: number;
}

const props = defineProps<{ client: SpidertronClient; project: string; job: string; depth: number; indexed: number }>();
const emit = defineEmits<{ (e: "open-exchange", id: string): void }>();
const page = ref<CapturePage>();
const cursors = ref<number[]>([0]);
const busy = ref(false);
const error = ref("");
const pageSize = 50;
let generation = 0;

async function load(history: number[]) {
  const current = ++generation;
  busy.value = true;
  error.value = "";
  try {
    const after = history[history.length - 1];
    const response = await props.client.get<CapturePage>(
      `/api/projects/${props.project}/quickscan/${props.job}/pages/${props.depth}?after=${after}&limit=${pageSize}`
    );
    if (current === generation) {
      page.value = response;
      cursors.value = history;
    }
  } catch (cause) {
    if (current === generation) error.value = String(cause);
  } finally {
    if (current === generation) busy.value = false;
  }
}

function toggle(event: Event) {
  if ((event.currentTarget as HTMLDetailsElement).open) {
    void load([0]);
  } else {
    ++generation;
    page.value = undefined;
    error.value = "";
  }
}

function url(row: Capture) {
  const host = row.host.includes(":") && !row.host.startsWith("[") ? `[${row.host}]` : row.host;
  const port = (row.scheme === "https" && row.port === 443) || (row.scheme === "http" && row.port === 80) ? "" : `:${row.port}`;
  return `${row.scheme}://${host}${port}${row.path}${row.query ? "?" + row.query : ""}`;
}

onBeforeUnmount(() => { ++generation; });
</script>

<template>
  <details class="crawl-depth-pages" :aria-label="`Saved requests at depth ${depth}`" @toggle="toggle">
    <summary>Browse {{ indexed }} saved {{ indexed === 1 ? "request" : "requests" }}</summary>
    <p v-if="error" role="alert">{{ error }} <button v-if="!page" type="button" class="btn" @click="load([0])">Retry</button></p>
    <span v-if="busy" role="status">Loading saved requests…</span>
    <template v-if="page">
      <ul aria-label="Saved navigation requests">
        <li v-for="row in page.pages" :key="row.exchange_id">
          <button type="button" class="btn" :aria-label="`Open request #${row.sequence_num} in History`"
                  @click="emit('open-exchange', row.exchange_id)">#{{ row.sequence_num }}</button>
          {{ row.status_code ?? "No status" }} · {{ row.method }} {{ url(row) }}
        </li>
      </ul>
      <span v-if="page.pages.length">Requests {{ (cursors.length - 1) * pageSize + 1 }}–{{ (cursors.length - 1) * pageSize + page.pages.length }}</span>
      <span v-if="page.next_after === null && (cursors.length - 1) * pageSize + page.pages.length < page.captured">
        · {{ (cursors.length - 1) * pageSize + page.pages.length }} of {{ page.captured }} captured requests are available
      </span>
      <button v-if="cursors.length > 1" type="button" class="btn" :disabled="busy" @click="load(cursors.slice(0, -1))">Previous</button>
      <button v-if="page.next_after !== null" type="button" class="btn" :disabled="busy" @click="load([...cursors, page.next_after])">Next</button>
    </template>
  </details>
</template>

<style scoped>
details { margin-top: 4px; white-space: normal; }
ul { margin: 4px 0; padding: 0; list-style: none; max-height: 34vh; overflow: auto; }
details > button { margin-inline-start: 6px; }
li { padding: 2px 0; overflow-wrap: anywhere; }
</style>

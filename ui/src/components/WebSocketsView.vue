<script setup lang="ts">
import { computed, ref, watch } from "vue";
import { formatTime, SpidertronClient } from "../api";
import type { ExchangeSummary, WsFrameRecord } from "../types";

const props = defineProps<{
  client: SpidertronClient;
  projectId: string;
  exchanges: ExchangeSummary[];
}>();

const emit = defineEmits<{
  (e: "notify", msg: string): void;
}>();

const wsExchanges = computed(() => props.exchanges.filter((e) => e.is_websocket));
const selectedExchangeId = ref<string | null>(null);
const frames = ref<WsFrameRecord[]>([]);
const injectDir = ref<"client_to_server" | "server_to_client">("client_to_server");
const injectPayload = ref("");

async function loadFrames(eid: string | null) {
  if (!eid) {
    frames.value = [];
    return;
  }
  frames.value = await props.client.get<WsFrameRecord[]>(
    `/api/projects/${props.projectId}/exchanges/${eid}/ws-frames`
  );
}

watch(
  () => [selectedExchangeId.value, props.projectId] as const,
  ([eid]) => loadFrames(eid),
  { immediate: true }
);

async function injectFrame() {
  if (!selectedExchangeId.value) return;
  try {
    await props.client.post(
      `/api/projects/${props.projectId}/exchanges/${selectedExchangeId.value}/ws-inject`,
      {
        direction: injectDir.value,
        opcode: 1,
        payload_text: injectPayload.value,
      }
    );
    injectPayload.value = "";
    emit("notify", "Injected WebSocket text frame");
    await loadFrames(selectedExchangeId.value);
  } catch (err) {
    emit("notify", `Inject failed: ${String(err)}`);
  }
}
</script>

<template>
  <div class="split-h">
    <section class="panel">
      <div class="panel-head">
        <span>WebSocket Upgrades ({{ wsExchanges.length }})</span>
      </div>
      <div class="table-wrap">
        <table class="grid">
          <thead>
            <tr>
              <th>#</th>
              <th>Target</th>
              <th>Actor</th>
              <th>Time</th>
            </tr>
          </thead>
          <tbody>
            <tr
              v-for="ex in wsExchanges"
              :key="ex.id"
              :class="{ selected: ex.id === selectedExchangeId }"
              @click="selectedExchangeId = ex.id"
            >
              <td class="mono muted">#{{ ex.sequence_num }}</td>
              <td class="mono">{{ ex.scheme }}://{{ ex.host }}:{{ ex.port }}{{ ex.path }}</td>
              <td class="mono">{{ ex.actor_name }}</td>
              <td class="mono muted">{{ formatTime(ex.created_at_ms) }}</td>
            </tr>
            <tr v-if="!wsExchanges.length">
              <td colspan="4" class="empty-state">No WebSocket 101 upgrades logged yet.</td>
            </tr>
          </tbody>
        </table>
      </div>
    </section>

    <section class="panel">
      <div class="panel-head">
        <span>Frames ({{ frames.length }})</span>
        <button
          v-if="selectedExchangeId"
          type="button"
          class="btn"
          @click="loadFrames(selectedExchangeId)"
        >
          Refresh
        </button>
      </div>
      <div class="table-wrap">
        <table class="grid">
          <thead>
            <tr>
              <th>#</th>
              <th>Dir</th>
              <th>Op</th>
              <th>Actor</th>
              <th>Payload</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="f in frames" :key="f.id">
              <td class="mono muted">{{ f.frame_index }}</td>
              <td class="mono">{{ f.direction === "client_to_server" ? "C → S" : "S → C" }}</td>
              <td class="mono">{{ f.opcode }}</td>
              <td class="mono">{{ f.actor_name }}</td>
              <td class="mono">{{ f.payload_text || f.payload_base64 }}</td>
            </tr>
            <tr v-if="!frames.length">
              <td colspan="5" class="empty-state">Select a WebSocket upgrade to inspect frames.</td>
            </tr>
          </tbody>
        </table>
      </div>
      <form class="toolbar" style="border-radius: 0; border-inline: 0; border-bottom: 0" @submit.prevent="injectFrame">
        <select v-model="injectDir" class="select">
          <option value="client_to_server">C → S</option>
          <option value="server_to_client">S → C</option>
        </select>
        <input
          v-model="injectPayload"
          class="input mono"
          placeholder="Inject text frame on live tunnel..."
          style="flex: 1"
        />
        <button type="submit" class="btn btn-primary" :disabled="!selectedExchangeId">Send Frame</button>
      </form>
    </section>
  </div>
</template>

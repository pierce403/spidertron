<script setup lang="ts">
import { ref, watch } from "vue";
import { formatTime, SpidertronClient } from "../api";
import type { PendingInterceptView } from "../types";

const props = defineProps<{
  client: SpidertronClient;
  projectId: string;
  enabled: boolean;
  interceptResponses: boolean;
  scopeOnly: boolean;
  queue: PendingInterceptView[];
}>();

const emit = defineEmits<{
  (e: "toggle-config", cfg: { enabled: boolean; intercept_responses: boolean; scope_only: boolean }): void;
  (e: "refresh"): void;
  (e: "notify", msg: string): void;
}>();

const activeId = ref<string | null>(null);
const editorText = ref("");
const autoCl = ref(true);

watch(
  () => props.queue,
  (list) => {
    if (!list.length) {
      activeId.value = null;
      editorText.value = "";
      return;
    }
    const existing = list.find((i) => i.id === activeId.value);
    if (!existing) {
      activeId.value = list[0].id;
      editorText.value = list[0].raw_text;
    }
  },
  { immediate: true, deep: true }
);

function selectItem(item: PendingInterceptView) {
  activeId.value = item.id;
  editorText.value = item.raw_text;
}

async function forwardCurrent() {
  if (!activeId.value) return;
  try {
    await props.client.post(`/api/projects/${props.projectId}/intercept/${activeId.value}/forward`, {
      raw_text: editorText.value,
      auto_content_length: autoCl.value,
    });
    emit("notify", "Forwarded intercepted payload");
    emit("refresh");
  } catch (err) {
    emit("notify", `Forward failed: ${String(err)}`);
  }
}

async function dropCurrent() {
  if (!activeId.value) return;
  try {
    await props.client.post(`/api/projects/${props.projectId}/intercept/${activeId.value}/drop`, {});
    emit("notify", "Dropped intercepted payload");
    emit("refresh");
  } catch (err) {
    emit("notify", `Drop failed: ${String(err)}`);
  }
}
</script>

<template>
  <div class="toolbar">
    <button
      type="button"
      class="btn"
      :class="enabled ? 'btn-primary' : ''"
      @click="emit('toggle-config', { enabled: !enabled, intercept_responses: interceptResponses, scope_only: scopeOnly })"
    >
      Intercept is {{ enabled ? "ON" : "OFF" }}
    </button>
    <label class="check-label">
      <input
        type="checkbox"
        :checked="interceptResponses"
        @change="
          emit('toggle-config', {
            enabled,
            intercept_responses: ($event.target as HTMLInputElement).checked,
            scope_only: scopeOnly,
          })
        "
      />
      Intercept Responses
    </label>
    <label class="check-label">
      <input
        type="checkbox"
        :checked="scopeOnly"
        @change="
          emit('toggle-config', {
            enabled,
            intercept_responses: interceptResponses,
            scope_only: ($event.target as HTMLInputElement).checked,
          })
        "
      />
      In-Scope Only
    </label>
    <div class="spacer"></div>
    <label class="check-label">
      <input v-model="autoCl" type="checkbox" /> Auto Content-Length
    </label>
    <button type="button" class="btn btn-primary" :disabled="!activeId" @click="forwardCurrent">
      Forward
    </button>
    <button type="button" class="btn btn-danger" :disabled="!activeId" @click="dropCurrent">
      Drop
    </button>
  </div>

  <div class="split-h">
    <section class="panel">
      <div class="panel-head">
        <span>Held Queue ({{ queue.length }})</span>
        <button type="button" class="btn" @click="emit('refresh')">Refresh</button>
      </div>
      <div class="table-wrap">
        <table class="grid">
          <thead>
            <tr>
              <th>Time</th>
              <th>Kind</th>
              <th>Target</th>
              <th>Actor</th>
            </tr>
          </thead>
          <tbody>
            <tr
              v-for="item in queue"
              :key="item.id"
              :class="{ selected: item.id === activeId }"
              @click="selectItem(item)"
            >
              <td class="mono muted">{{ formatTime(item.created_at_ms) }}</td>
              <td class="mono">{{ item.kind }}</td>
              <td class="mono">{{ item.method }} {{ item.host }}:{{ item.port }}{{ item.path }}</td>
              <td class="mono">{{ item.actor_name }}</td>
            </tr>
            <tr v-if="!queue.length">
              <td colspan="4" class="empty-state">
                {{ enabled ? "Waiting for matching traffic..." : "Intercept is OFF (all held traffic auto-forwards)." }}
              </td>
            </tr>
          </tbody>
        </table>
      </div>
    </section>

    <section class="panel">
      <div class="panel-head">
        <span>Raw Wire Editor</span>
        <span class="muted">Exact bytes delivered on Forward</span>
      </div>
      <div class="panel-body" style="display: flex; flex-direction: column">
        <textarea
          v-model="editorText"
          class="textarea mono"
          style="flex: 1; min-height: 300px"
          placeholder="Select a held request/response to edit raw bytes before forwarding..."
        ></textarea>
      </div>
    </section>
  </div>
</template>

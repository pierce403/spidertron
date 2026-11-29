<script setup lang="ts">
import { computed, ref, watch } from "vue";
import {
  base64ToHexPairs,
  formatTime,
  hasNonUtf8OrNulBytes,
  hexPairsToBase64,
  SpidertronClient,
} from "../api";
import type { PendingInterceptView, SpanEditResponse } from "../types";
import MessageInspectorPanel from "./MessageInspectorPanel.vue";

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
const editorMode = ref<"text" | "hex" | "inspector">("text");
const editorText = ref("");
const editorHex = ref("");
const currentBase64 = ref("");
const originalText = ref("");
const originalHex = ref("");
const originalBase64 = ref("");
const isBinary = ref(false);
const autoCl = ref(true);

const activeItem = computed(
  () => props.queue.find((i) => i.id === activeId.value) ?? null
);

const isDirty = computed(() => {
  if (currentBase64.value !== originalBase64.value) return true;
  if (editorMode.value === "hex") return editorHex.value !== originalHex.value;
  if (editorMode.value === "text") return editorText.value !== originalText.value;
  return false;
});

function loadItem(item: PendingInterceptView | null) {
  if (!item) {
    activeId.value = null;
    editorText.value = "";
    editorHex.value = "";
    currentBase64.value = "";
    originalText.value = "";
    originalHex.value = "";
    originalBase64.value = "";
    isBinary.value = false;
    editorMode.value = "text";
    return;
  }
  activeId.value = item.id;
  originalBase64.value = item.raw_base64;
  currentBase64.value = item.raw_base64;
  originalText.value = item.raw_text;
  originalHex.value = base64ToHexPairs(item.raw_base64);
  editorText.value = originalText.value;
  editorHex.value = originalHex.value;
  isBinary.value = hasNonUtf8OrNulBytes(item.raw_base64);
  // Default binary/non-UTF-8 payloads to lossless Hex editing so untouched or hex-edited bytes survive verbatim.
  editorMode.value = isBinary.value ? "hex" : "text";
}

function onSpanEdited(res: SpanEditResponse) {
  currentBase64.value = res.raw_base64;
  editorText.value = res.raw_text;
  editorHex.value = base64ToHexPairs(res.raw_base64);
  isBinary.value = hasNonUtf8OrNulBytes(res.raw_base64);
}

watch(
  () => props.queue,
  (list) => {
    if (!list.length) {
      loadItem(null);
      return;
    }
    const existing = list.find((i) => i.id === activeId.value);
    if (!existing) {
      loadItem(list[0]);
    }
  },
  { immediate: true, deep: true }
);

function selectItem(item: PendingInterceptView) {
  loadItem(item);
}

function resetDraft() {
  if (activeItem.value) loadItem(activeItem.value);
}

async function forwardCurrent() {
  if (!activeId.value) return;
  try {
    let payload: Record<string, unknown>;
    if (!isDirty.value) {
      // Untouched: omit raw body so InterceptController forwards original_raw byte-for-byte with zero mutation.
      payload = { auto_content_length: false };
    } else if (editorMode.value === "inspector") {
      payload = {
        raw_base64: currentBase64.value,
        auto_content_length: autoCl.value,
      };
    } else if (editorMode.value === "hex") {
      const b64 = hexPairsToBase64(editorHex.value);
      payload = {
        raw_base64: b64,
        auto_content_length: autoCl.value,
      };
    } else {
      payload = {
        raw_text: editorText.value,
        auto_content_length: autoCl.value,
      };
    }
    await props.client.post(`/api/projects/${props.projectId}/intercept/${activeId.value}/forward`, payload);
    emit("notify", isDirty.value ? "Forwarded edited payload" : "Forwarded untouched raw bytes");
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
      <input v-model="autoCl" type="checkbox" /> Auto Content-Length (on edit)
    </label>
    <button type="button" class="btn" :disabled="!isDirty" @click="resetDraft">Reset</button>
    <button type="button" class="btn btn-primary" :disabled="!activeId" @click="forwardCurrent">
      {{ isDirty ? "Forward Edited" : "Forward Exact" }}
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
        <span>
          Raw Wire Editor
          <span v-if="isBinary" class="pill warn" style="margin-left: 6px">BINARY / NON-UTF8</span>
          <span v-if="!isDirty && activeId" class="pill ok" style="margin-left: 6px">EXACT PASSTHROUGH</span>
        </span>
        <div class="tabs-row">
          <button
            type="button"
            class="tab-chip"
            :class="{ active: editorMode === 'text' }"
            @click="editorMode = 'text'"
          >
            Text
          </button>
          <button
            type="button"
            class="tab-chip"
            :class="{ active: editorMode === 'hex' }"
            @click="editorMode = 'hex'"
          >
            Hex (Lossless)
          </button>
          <button
            type="button"
            class="tab-chip"
            :class="{ active: editorMode === 'inspector' }"
            @click="editorMode = 'inspector'"
          >
            Inspector
          </button>
        </div>
      </div>
      <div class="panel-body" style="display: flex; flex-direction: column; gap: 6px">
        <div v-if="isBinary && editorMode === 'text'" class="pill warn" style="white-space: normal">
          Binary or non-UTF-8 bytes detected. Forwarding without editing preserves exact wire bytes; switch to Hex (Lossless) or Inspector before modifying bytes.
        </div>
        <textarea
          v-if="editorMode === 'text'"
          v-model="editorText"
          class="textarea mono"
          style="flex: 1; min-height: 300px"
          placeholder="Select a held request/response to edit raw bytes before forwarding..."
        ></textarea>
        <textarea
          v-else-if="editorMode === 'hex'"
          v-model="editorHex"
          class="textarea mono"
          style="flex: 1; min-height: 300px"
          placeholder="Space-separated hex byte pairs (e.g. 47 45 54 20 2f ...)"
        ></textarea>
        <MessageInspectorPanel
          v-else
          :client="client"
          :raw-base64="currentBase64"
          :editable="true"
          :auto-content-length="autoCl"
          @edited="onSpanEdited"
          @notify="(m) => emit('notify', m)"
        />
      </div>
    </section>
  </div>
</template>

<script setup lang="ts">
import { computed, ref, watch } from "vue";
import {
  base64ToHexdump,
  base64ToHexPairs,
  formatTime,
  hasNonUtf8OrNulBytes,
  hexPairsToBase64,
  SpidertronClient,
} from "../api";
import type { ReplayEntry, ReplaySession } from "../types";

const props = defineProps<{
  client: SpidertronClient;
  projectId: string;
  sessions: ReplaySession[];
  activeSessionId: string | null;
}>();

const emit = defineEmits<{
  (e: "select-session", id: string): void;
  (e: "refresh-sessions"): void;
  (e: "notify", msg: string): void;
}>();

const nameDraft = ref("New Replay");
const hostDraft = ref("127.0.0.1");
const portDraft = ref(80);
const tlsDraft = ref(false);
const autoClDraft = ref(true);
const reqEditMode = ref<"text" | "hex">("text");
const rawDraft = ref("GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n");
const hexDraft = ref("");
const baselineText = ref("");
const baselineHex = ref("");
const baselineBase64 = ref("");
const isBinaryReq = ref(false);

const entries = ref<ReplayEntry[]>([]);
const selectedEntryId = ref<string | null>(null);
const respMode = ref<"raw" | "hex" | "diff">("raw");
const sending = ref(false);

const activeSession = computed(
  () => props.sessions.find((s) => s.id === props.activeSessionId) ?? null
);
const activeEntry = computed(
  () => entries.value.find((e) => e.id === selectedEntryId.value) ?? entries.value[0] ?? null
);
const previousEntry = computed(() => {
  if (!activeEntry.value) return null;
  const idx = entries.value.findIndex((e) => e.id === activeEntry.value?.id);
  return idx >= 0 && idx + 1 < entries.value.length ? entries.value[idx + 1] : null;
});
const reqDirty = computed(() =>
  reqEditMode.value === "hex"
    ? hexDraft.value !== baselineHex.value
    : rawDraft.value !== baselineText.value
);

watch(
  () => activeSession.value,
  async (sess) => {
    if (!sess) {
      entries.value = [];
      return;
    }
    nameDraft.value = sess.name;
    hostDraft.value = sess.target_host;
    portDraft.value = sess.target_port;
    tlsDraft.value = sess.use_tls;
    autoClDraft.value = sess.auto_content_length;
    baselineBase64.value = sess.raw_request_base64 || "";
    baselineText.value = sess.raw_request_text;
    baselineHex.value = sess.raw_request_base64 ? base64ToHexPairs(sess.raw_request_base64) : "";
    rawDraft.value = baselineText.value;
    hexDraft.value = baselineHex.value;
    isBinaryReq.value = sess.raw_request_base64 ? hasNonUtf8OrNulBytes(sess.raw_request_base64) : false;
    reqEditMode.value = isBinaryReq.value ? "hex" : "text";
    await loadEntries(sess.id);
  },
  { immediate: true }
);

async function loadEntries(sid: string) {
  try {
    entries.value = await props.client.get<ReplayEntry[]>(
      `/api/projects/${props.projectId}/replay/${sid}/entries`
    );
    selectedEntryId.value = entries.value[0]?.id ?? null;
  } catch (err) {
    emit("notify", `Failed to load replay history: ${String(err)}`);
  }
}

async function createTab() {
  const created = await props.client.post<ReplaySession>(
    `/api/projects/${props.projectId}/replay`,
    {
      name: `Tab ${props.sessions.length + 1}`,
      target_host: "127.0.0.1",
      target_port: 80,
      use_tls: false,
      raw_request_text: "GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
      auto_content_length: true,
    }
  );
  emit("refresh-sessions");
  emit("select-session", created.id);
}

async function deleteTab(sid: string) {
  await props.client.del(`/api/projects/${props.projectId}/replay/${sid}`);
  emit("refresh-sessions");
}

async function sendNow() {
  if (!activeSession.value || sending.value) return;
  sending.value = true;
  try {
    const body: Record<string, unknown> = {
      target_host: hostDraft.value.trim(),
      target_port: Number(portDraft.value),
      use_tls: tlsDraft.value,
      auto_content_length: autoClDraft.value,
    };
    if (!reqDirty.value && baselineBase64.value) {
      // Untouched: send exact original base64 bytes so binary/non-UTF-8 payloads are never mangled.
      body.raw_request_base64 = baselineBase64.value;
    } else if (reqEditMode.value === "hex") {
      body.raw_request_base64 = hexPairsToBase64(hexDraft.value);
    } else {
      body.raw_request_text = rawDraft.value;
    }
    const entry = await props.client.post<ReplayEntry>(
      `/api/projects/${props.projectId}/replay/${activeSession.value.id}/send`,
      body
    );
    baselineBase64.value = entry.raw_request_base64;
    baselineText.value = entry.raw_request_text;
    baselineHex.value = base64ToHexPairs(entry.raw_request_base64);
    rawDraft.value = baselineText.value;
    hexDraft.value = baselineHex.value;
    isBinaryReq.value = hasNonUtf8OrNulBytes(entry.raw_request_base64);
    entries.value = [entry, ...entries.value];
    selectedEntryId.value = entry.id;
    emit("notify", `Replayed -> HTTP ${entry.status_code ?? "ERR"} (${entry.duration_ms}ms)`);
  } catch (err) {
    emit("notify", `Replay failed: ${String(err)}`);
  } finally {
    sending.value = false;
  }
}

function onEditorKeydown(e: KeyboardEvent) {
  if ((e.ctrlKey || e.metaKey) && e.key === "Enter") {
    e.preventDefault();
    sendNow();
  }
}

const simpleDiff = computed(() => {
  if (!activeEntry.value) return "(no response)";
  if (!previousEntry.value) return "(send at least twice to compare against previous response)";
  const a = previousEntry.value.raw_response_text.split("\n");
  const b = activeEntry.value.raw_response_text.split("\n");
  const max = Math.max(a.length, b.length);
  const out: string[] = [];
  for (let i = 0; i < max; i++) {
    if (a[i] === b[i]) {
      out.push(`  ${b[i] ?? ""}`);
    } else {
      if (a[i] !== undefined) out.push(`- ${a[i]}`);
      if (b[i] !== undefined) out.push(`+ ${b[i]}`);
    }
  }
  return out.join("\n");
});
</script>

<template>
  <div class="toolbar">
    <div class="tabs-row" style="flex: 1">
      <button
        v-for="s in sessions"
        :key="s.id"
        type="button"
        class="tab-chip"
        :class="{ active: s.id === activeSessionId }"
        @click="emit('select-session', s.id)"
      >
        <span>{{ s.name }}</span>
        <span
          class="muted"
          title="Close tab"
          @click.stop="deleteTab(s.id)"
        >×</span>
      </button>
      <button type="button" class="btn" @click="createTab">+ Tab</button>
    </div>
  </div>

  <div v-if="activeSession" class="toolbar">
    <input v-model="hostDraft" class="input mono" placeholder="Host" style="width: 170px" />
    <input v-model.number="portDraft" type="number" class="input mono" style="width: 80px" />
    <label class="check-label"><input v-model="tlsDraft" type="checkbox" /> TLS</label>
    <label class="check-label"><input v-model="autoClDraft" type="checkbox" /> Auto Content-Length</label>
    <div class="spacer"></div>
    <button type="button" class="btn btn-primary" :disabled="sending" @click="sendNow">
      {{ sending ? "Sending..." : "Send (Ctrl+Enter)" }}
    </button>
  </div>

  <div v-if="activeSession" class="split-h">
    <section class="panel">
      <div class="panel-head">
        <span>
          Raw Request Editor
          <span v-if="isBinaryReq" class="pill warn" style="margin-left: 6px">BINARY</span>
        </span>
        <div class="tabs-row">
          <button
            type="button"
            class="tab-chip"
            :class="{ active: reqEditMode === 'text' }"
            @click="reqEditMode = 'text'"
          >
            Text
          </button>
          <button
            type="button"
            class="tab-chip"
            :class="{ active: reqEditMode === 'hex' }"
            @click="reqEditMode = 'hex'"
          >
            Hex (Lossless)
          </button>
        </div>
      </div>
      <div class="panel-body" style="display: flex; flex-direction: column; gap: 6px">
        <div v-if="isBinaryReq && reqEditMode === 'text'" class="pill warn" style="white-space: normal">
          Request contains raw binary/non-UTF-8 bytes. Unedited sends preserve exact bytes; use Hex (Lossless) to edit safely.
        </div>
        <textarea
          v-if="reqEditMode === 'text'"
          v-model="rawDraft"
          class="textarea mono"
          style="flex: 1; min-height: 300px"
          @keydown="onEditorKeydown"
        ></textarea>
        <textarea
          v-else
          v-model="hexDraft"
          class="textarea mono"
          style="flex: 1; min-height: 300px"
          @keydown="onEditorKeydown"
        ></textarea>
      </div>
    </section>

    <section class="panel">
      <div class="panel-head">
        <span>
          Response {{ activeEntry ? `· ${activeEntry.status_code ?? "ERR"} · ${activeEntry.duration_ms}ms` : "" }}
        </span>
        <div class="tabs-row">
          <select
            v-if="entries.length"
            v-model="selectedEntryId"
            class="select mono"
            style="max-width: 190px"
          >
            <option v-for="(e, idx) in entries" :key="e.id" :value="e.id">
              #{{ entries.length - idx }} · {{ e.status_code ?? "ERR" }} · {{ e.duration_ms }}ms · {{ formatTime(e.created_at_ms) }}
            </option>
          </select>
          <button type="button" class="tab-chip" :class="{ active: respMode === 'raw' }" @click="respMode = 'raw'">Raw</button>
          <button type="button" class="tab-chip" :class="{ active: respMode === 'hex' }" @click="respMode = 'hex'">Hex</button>
          <button type="button" class="tab-chip" :class="{ active: respMode === 'diff' }" @click="respMode = 'diff'">Diff</button>
        </div>
      </div>
      <pre v-if="!activeEntry" class="code-view">(Hit Send or Ctrl+Enter to transmit raw bytes)</pre>
      <pre v-else-if="respMode === 'raw'" class="code-view">{{ activeEntry.raw_response_text || "(empty)" }}</pre>
      <pre v-else-if="respMode === 'hex'" class="code-view">{{ base64ToHexdump(activeEntry.raw_response_base64) }}</pre>
      <pre v-else class="code-view">{{ simpleDiff }}</pre>
    </section>
  </div>

  <div v-else class="panel">
    <div class="empty-state">
      No Replay tabs yet. Click <strong>+ Tab</strong> or send any exchange from HTTP History.
    </div>
  </div>
</template>

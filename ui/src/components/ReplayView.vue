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
import type {
  CompareResult,
  ComparerSeed,
  DiffMode,
  ReplayEntry,
  ReplaySession,
  SessionProfile,
  SessionWorkspace,
  SpanEditResponse,
} from "../types";
import MessageInspectorPanel from "./MessageInspectorPanel.vue";

const props = defineProps<{
  client: SpidertronClient;
  projectId: string;
  sessions: ReplaySession[];
  activeSessionId: string | null;
}>();

const emit = defineEmits<{
  (e: "select-session", id: string): void;
  (e: "refresh-sessions"): void;
  (e: "send-to-comparer", slot: "left" | "right", seed: ComparerSeed): void;
  (e: "notify", msg: string): void;
}>();

const nameDraft = ref("New Replay");
const hostDraft = ref("127.0.0.1");
const portDraft = ref(80);
const tlsDraft = ref(false);
const protocolDraft = ref<"auto" | "http1" | "http2" | "h2c" | "http2_no_alpn">("auto");
const connectIpDraft = ref("");
const sniDraft = ref("");
const sessionDraft = ref("");
const sessionProfiles = ref<SessionProfile[]>([]);
const autoClDraft = ref(true);
const reqEditMode = ref<"text" | "hex" | "inspector">("text");
const rawDraft = ref("GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n");
const hexDraft = ref("");
const currentBase64 = ref("");
const baselineText = ref("");
const baselineHex = ref("");
const baselineBase64 = ref("");
const isBinaryReq = ref(false);

const entries = ref<ReplayEntry[]>([]);
const selectedEntryId = ref<string | null>(null);
const respMode = ref<"raw" | "inspector" | "hex" | "diff">("raw");
const diffMode = ref<DiffMode>("word");
const diffMaskVolatile = ref(true);
const diffResult = ref<CompareResult | null>(null);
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
const reqDirty = computed(() => {
  if (currentBase64.value !== baselineBase64.value) return true;
  if (reqEditMode.value === "hex") return hexDraft.value !== baselineHex.value;
  if (reqEditMode.value === "text") return rawDraft.value !== baselineText.value;
  return false;
});

watch(
  () => props.projectId,
  async (pid) => {
    if (!pid) return;
    try {
      const ws = await props.client.get<SessionWorkspace>(`/api/projects/${pid}/sessions/workspace`);
      sessionProfiles.value = ws.sessions || [];
    } catch {
      sessionProfiles.value = [];
    }
  },
  { immediate: true }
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
    currentBase64.value = sess.raw_request_base64 || "";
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

async function refreshInlineDiff() {
  if (respMode.value !== "diff" || !activeEntry.value || !previousEntry.value) {
    diffResult.value = null;
    return;
  }
  try {
    diffResult.value = await props.client.post<CompareResult>("/api/compare", {
      left_base64: previousEntry.value.raw_response_base64,
      right_base64: activeEntry.value.raw_response_base64,
      mode: diffMode.value,
      mask: { mask_volatile_headers: diffMaskVolatile.value },
    });
  } catch (err) {
    emit("notify", `Diff failed: ${String(err)}`);
  }
}

watch([respMode, activeEntry, previousEntry, diffMode, diffMaskVolatile], refreshInlineDiff);

function onSpanEdited(res: SpanEditResponse) {
  currentBase64.value = res.raw_base64;
  rawDraft.value = res.raw_text;
  hexDraft.value = base64ToHexPairs(res.raw_base64);
  isBinaryReq.value = hasNonUtf8OrNulBytes(res.raw_base64);
}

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

async function importFromCurl() {
  const cmd = window.prompt("Paste cURL command to import into a new Replay tab:");
  if (!cmd?.trim()) return;
  try {
    const parsed = await props.client.post<{
      host: string;
      port: number;
      use_tls: boolean;
      raw_request_base64: string;
      method: string;
      path_and_query: string;
    }>("/api/replay/curl/import", { command: cmd.trim() });
    const created = await props.client.post<ReplaySession>(
      `/api/projects/${props.projectId}/replay`,
      {
        name: `${parsed.method} ${parsed.path_and_query.slice(0, 24)}`,
        target_host: parsed.host,
        target_port: parsed.port,
        use_tls: parsed.use_tls,
        raw_request_base64: parsed.raw_request_base64,
        auto_content_length: true,
      }
    );
    emit("refresh-sessions");
    emit("select-session", created.id);
    emit("notify", `Imported cURL into Replay tab '${created.name}'`);
  } catch (err) {
    emit("notify", `cURL import failed: ${String(err)}`);
  }
}

async function copyAsCurl() {
  if (!activeSession.value) return;
  try {
    const res = await props.client.post<{ command: string }>("/api/replay/curl/export", {
      scheme: tlsDraft.value ? "https" : "http",
      host: hostDraft.value.trim(),
      port: Number(portDraft.value),
      raw_request_base64: reqEditMode.value === "hex" ? hexPairsToBase64(hexDraft.value) : undefined,
      raw_request_text: reqEditMode.value === "hex" ? undefined : rawDraft.value,
    });
    if (navigator.clipboard?.writeText) {
      await navigator.clipboard.writeText(res.command);
      emit("notify", "Copied cURL command to clipboard");
    } else {
      window.prompt("cURL command:", res.command);
    }
  } catch (err) {
    emit("notify", `cURL export failed: ${String(err)}`);
  }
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
      protocol: protocolDraft.value,
    };
    if (connectIpDraft.value.trim()) body.connect_ip = connectIpDraft.value.trim();
    if (sniDraft.value.trim()) body.sni_override = sniDraft.value.trim();
    if (sessionDraft.value) body.session_id = sessionDraft.value;
    if (!reqDirty.value && baselineBase64.value) {
      // Untouched: send exact original base64 bytes so binary/non-UTF-8 payloads are never mangled.
      body.raw_request_base64 = baselineBase64.value;
    } else if (reqEditMode.value === "inspector" && currentBase64.value) {
      body.raw_request_base64 = currentBase64.value;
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
    currentBase64.value = entry.raw_request_base64;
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
      <button type="button" class="btn" @click="importFromCurl">Import cURL</button>
    </div>
  </div>

  <div v-if="activeSession" class="toolbar" style="flex-wrap: wrap">
    <input v-model="hostDraft" class="input mono" placeholder="Host" style="width: 155px" />
    <input v-model.number="portDraft" type="number" class="input mono" style="width: 72px" />
    <label class="check-label"><input v-model="tlsDraft" type="checkbox" /> TLS</label>
    <select v-model="protocolDraft" class="select mono" title="HTTP transport protocol">
      <option value="auto">Auto (H2/H1)</option>
      <option value="http1">HTTP/1.1</option>
      <option value="http2">HTTP/2 (ALPN)</option>
      <option value="h2c">h2c (Plain H2)</option>
      <option value="http2_no_alpn">H2 (No ALPN)</option>
    </select>
    <input v-model="connectIpDraft" class="input mono" placeholder="Connect IP (opt)" style="width: 125px" title="Override TCP connect IP separately from Host/SNI" />
    <input v-model="sniDraft" class="input mono" placeholder="TLS SNI (opt)" style="width: 125px" title="Override TLS SNI separately from Host/Connect IP" />
    <select v-model="sessionDraft" class="select mono" title="Attach isolated Session/Identity profile (cookies, env secrets, auth macros)">
      <option value="">No Session</option>
      <option v-for="sp in sessionProfiles" :key="sp.id" :value="sp.id">Session: {{ sp.name }}</option>
    </select>
    <label class="check-label"><input v-model="autoClDraft" type="checkbox" /> Auto CL</label>
    <div class="spacer"></div>
    <button type="button" class="btn" @click="copyAsCurl">Copy cURL</button>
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
          <button
            type="button"
            class="tab-chip"
            :class="{ active: reqEditMode === 'inspector' }"
            @click="reqEditMode = 'inspector'"
          >
            Inspector
          </button>
        </div>
      </div>
      <div class="panel-body" style="display: flex; flex-direction: column; gap: 6px">
        <div v-if="isBinaryReq && reqEditMode === 'text'" class="pill warn" style="white-space: normal">
          Request contains raw binary/non-UTF-8 bytes. Unedited sends preserve exact bytes; use Hex (Lossless) or Inspector to edit safely.
        </div>
        <textarea
          v-if="reqEditMode === 'text'"
          v-model="rawDraft"
          class="textarea mono"
          style="flex: 1; min-height: 300px"
          @keydown="onEditorKeydown"
        ></textarea>
        <textarea
          v-else-if="reqEditMode === 'hex'"
          v-model="hexDraft"
          class="textarea mono"
          style="flex: 1; min-height: 300px"
          @keydown="onEditorKeydown"
        ></textarea>
        <MessageInspectorPanel
          v-else
          :client="client"
          :raw-base64="currentBase64"
          :editable="true"
          :auto-content-length="autoClDraft"
          @edited="onSpanEdited"
          @notify="(m) => emit('notify', m)"
        />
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
          <button type="button" class="tab-chip" :class="{ active: respMode === 'inspector' }" @click="respMode = 'inspector'">Inspector</button>
          <button type="button" class="tab-chip" :class="{ active: respMode === 'hex' }" @click="respMode = 'hex'">Hex</button>
          <button type="button" class="tab-chip" :class="{ active: respMode === 'diff' }" @click="respMode = 'diff'">Diff</button>
          <button
            v-if="activeEntry"
            type="button"
            class="btn"
            title="Send response to Comparer A"
            @click="
              emit('send-to-comparer', 'left', {
                label: `Replay ${activeSession.name} (${activeEntry.status_code ?? 'ERR'})`,
                rawBase64: activeEntry.raw_response_base64,
                rawText: activeEntry.raw_response_text,
              })
            "
          >
            → Cmp A
          </button>
          <button
            v-if="activeEntry"
            type="button"
            class="btn"
            title="Send response to Comparer B"
            @click="
              emit('send-to-comparer', 'right', {
                label: `Replay ${activeSession.name} (${activeEntry.status_code ?? 'ERR'})`,
                rawBase64: activeEntry.raw_response_base64,
                rawText: activeEntry.raw_response_text,
              })
            "
          >
            → Cmp B
          </button>
        </div>
      </div>
      <pre v-if="!activeEntry" class="code-view">(Hit Send or Ctrl+Enter to transmit raw bytes)</pre>
      <pre v-else-if="respMode === 'raw'" class="code-view">{{ activeEntry.raw_response_text || "(empty)" }}</pre>
      <MessageInspectorPanel
        v-else-if="respMode === 'inspector'"
        :client="client"
        :raw-base64="activeEntry.raw_response_base64"
        :editable="false"
        @notify="(m) => emit('notify', m)"
      />
      <pre v-else-if="respMode === 'hex'" class="code-view">{{ base64ToHexdump(activeEntry.raw_response_base64) }}</pre>
      <div v-else class="panel-body" style="display: flex; flex-direction: column; gap: 6px; overflow: auto">
        <div class="tabs-row">
          <select v-model="diffMode" class="select">
            <option value="word">Word Diff</option>
            <option value="line">Line Diff</option>
            <option value="byte">Byte Diff</option>
          </select>
          <label class="check-label">
            <input v-model="diffMaskVolatile" type="checkbox" /> Mask volatile headers
          </label>
          <span v-if="diffResult" class="pill mono">
            {{
              diffResult.identical
                ? "IDENTICAL"
                : diffResult.identical_after_masking
                  ? "IDENTICAL AFTER MASKING"
                  : `${diffResult.stats.changed_hunks} hunk(s) · -${diffResult.stats.deleted_units} / +${diffResult.stats.inserted_units}`
            }}
          </span>
        </div>
        <div v-if="!previousEntry" class="empty-state">
          Send at least twice in this Replay tab to run an insertion-aware diff against the previous response.
        </div>
        <div v-else-if="diffResult" class="mono" style="font-size: 12px; line-height: 1.45">
          <div
            v-for="h in diffResult.hunks"
            :key="h.index"
            style="margin-bottom: 4px; padding: 4px 6px; border-radius: 3px; white-space: pre-wrap; word-break: break-all"
            :style="
              h.kind === 'equal'
                ? 'color: var(--muted)'
                : h.kind === 'delete'
                  ? 'background: rgba(239,68,68,0.16); color: #fca5a5'
                  : h.kind === 'insert'
                    ? 'background: rgba(34,197,94,0.16); color: #86efac'
                    : 'background: rgba(249,115,22,0.18); color: #fdba74'
            "
          >
            <template v-if="h.kind === 'equal'">{{ h.left_text }}</template>
            <template v-else-if="h.kind === 'delete'">[-] {{ h.left_text }}</template>
            <template v-else-if="h.kind === 'insert'">[+] {{ h.right_text }}</template>
            <template v-else>[-] {{ h.left_text }}
[+] {{ h.right_text }}</template>
          </div>
        </div>
      </div>
    </section>
  </div>

  <div v-else class="panel">
    <div class="empty-state">
      No Replay tabs yet. Click <strong>+ Tab</strong> or send any exchange from HTTP History.
    </div>
  </div>
</template>

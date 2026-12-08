<script setup lang="ts">
import { onBeforeUnmount, ref, shallowRef, watch } from "vue";
import { bytesToBase64, SpidertronClient } from "../api";
import type { ExchangeDetail, SessionWorkspace } from "../types";

const props = defineProps<{
  client: SpidertronClient;
  projectId: string;
  exchange: ExchangeDetail;
}>();

const emit = defineEmits<{
  (e: "close"): void;
  (e: "replayed", exchangeId: string): void;
}>();

interface CapturedJwtPreview {
  header: Record<string, unknown>;
  payload: Record<string, unknown>;
  signatureBytes: number;
  tokenBytes: number;
}

const preview = ref<CapturedJwtPreview | null>(null);
const previewError = ref("");
const headerDraft = ref("");
const payloadDraft = ref("");
const algorithm = ref("");
const keepAlg = ref(false);
const keyFile = shallowRef<File | null>(null);
const savedKeys = ref<string[]>([]);
const keyName = ref("");
const sending = ref(false);
const error = ref("");
let disposed = false;
onBeforeUnmount(() => { disposed = true; });

watch(() => props.projectId, async projectId => {
  savedKeys.value = [];
  keyName.value = "";
  try {
    const workspace = await props.client.get<SessionWorkspace>(`/api/projects/${projectId}/sessions/workspace`);
    if (!disposed && props.projectId === projectId) {
      savedKeys.value = workspace.environments.find(env => env.id === "captured-jwt-signing-keys")?.vars
        .filter(variable => variable.is_secret).map(variable => variable.key) ?? [];
    }
  } catch {
    // A file remains usable when the project workspace cannot be listed.
  }
}, { immediate: true });

function decodedSegment(segment: string): Uint8Array {
  if (!/^[A-Za-z0-9_-]*$/.test(segment)) throw new Error("invalid base64url");
  const padded = segment.replace(/-/g, "+").replace(/_/g, "/").padEnd(Math.ceil(segment.length / 4) * 4, "=");
  return Uint8Array.from(atob(padded), char => char.charCodeAt(0));
}

function jsonObject(bytes: Uint8Array): Record<string, unknown> {
  const value: unknown = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
  if (!value || typeof value !== "object" || Array.isArray(value)) throw new Error("not a JSON object");
  return value as Record<string, unknown>;
}

function inspectCapturedJwt(exchange: ExchangeDetail): CapturedJwtPreview {
  if (exchange.summary.http_version !== "HTTP/1.1" || exchange.summary.truncated || exchange.summary.is_websocket) {
    throw new Error("Select a complete HTTP/1.1 request.");
  }
  const authorization = exchange.req_headers.filter(header => header.name.toLowerCase() === "authorization");
  if (authorization.length !== 1) throw new Error("The request needs one Authorization: Bearer header.");
  const match = /^Bearer[ \t]+([A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*)[ \t]*$/i.exec(authorization[0].value);
  if (!match) throw new Error("The Authorization header needs a compact three-part JWT.");
  const [header, payload, signature] = match[1].split(".");
  if (match[1].length > 256 * 1024) throw new Error("The captured JWT exceeds the 256 KiB limit.");
  try {
    return {
      header: jsonObject(decodedSegment(header)),
      payload: jsonObject(decodedSegment(payload)),
      signatureBytes: decodedSegment(signature).length,
      tokenBytes: match[1].length,
    };
  } catch {
    throw new Error("The captured JWT needs valid base64url JSON header and payload objects.");
  }
}

watch(() => props.exchange, exchange => {
  error.value = "";
  keyFile.value = null;
  keepAlg.value = false;
  try {
    const parsed = inspectCapturedJwt(exchange);
    preview.value = parsed;
    previewError.value = "";
    headerDraft.value = JSON.stringify(parsed.header, null, 2);
    payloadDraft.value = JSON.stringify(parsed.payload, null, 2);
    algorithm.value = typeof parsed.header.alg === "string" ? parsed.header.alg : "none";
  } catch (err) {
    preview.value = null;
    previewError.value = err instanceof Error ? err.message : "Could not inspect the captured JWT.";
  }
}, { immediate: true });

function onKeyChange(event: Event) {
  keyFile.value = (event.target as HTMLInputElement).files?.[0] ?? null;
}

function parseDraft(text: string, label: string): Record<string, unknown> {
  try {
    const value: unknown = JSON.parse(text);
    if (value && typeof value === "object" && !Array.isArray(value)) return value as Record<string, unknown>;
  } catch {
    // Keep edit contents out of errors and logs.
  }
  throw new Error(`${label} must be a JSON object.`);
}

async function forgeAndReplay() {
  if (!preview.value || sending.value) return;
  error.value = "";
  const mode = algorithm.value.trim();
  if (!/^(none|keep|HS(?:256|384|512)|RS(?:256|384|512)|PS(?:256|384|512)|ES(?:256|384)|EdDSA)$/i.test(mode)) {
    error.value = "Choose a supported signing mode.";
    return;
  }
  let header: Record<string, unknown>;
  let payload: Record<string, unknown>;
  try {
    header = parseDraft(headerDraft.value, "Header");
    payload = parseDraft(payloadDraft.value, "Payload");
  } catch (err) {
    error.value = err instanceof Error ? err.message : "JSON edit is invalid.";
    return;
  }
  const needsKey = !/^(none|keep)$/i.test(mode);
  if (needsKey && !keyFile.value && !keyName.value) {
    error.value = "Choose a signing key file or saved project key for this mode.";
    return;
  }
  if (needsKey && keyFile.value && keyName.value) {
    error.value = "Choose either a file or a saved project key.";
    return;
  }
  sending.value = true;
  const projectId = props.projectId;
  const sourceId = props.exchange.summary.id;
  try {
    let keyBase64: string | undefined;
    if (needsKey && keyFile.value) {
      if (keyFile.value.size > 64 * 1024) throw new Error("Signing key exceeds 64 KiB.");
      const keyBytes = new Uint8Array(await keyFile.value.arrayBuffer());
      try {
        if (keyBytes.length > 64 * 1024) throw new Error("Signing key exceeds 64 KiB.");
        keyBase64 = bytesToBase64(keyBytes);
      } finally {
        keyBytes.fill(0);
      }
    }
    const result = await props.client.post<{ replay_exchange_id: string }>(
      `/api/projects/${projectId}/replay/jwt`,
      {
        source_exchange_id: sourceId,
        alg: mode,
        key_base64: keyBase64,
        key_name: needsKey && keyName.value ? keyName.value : undefined,
        header_json: JSON.stringify(header) === JSON.stringify(preview.value.header) ? undefined : JSON.stringify(header),
        payload_json: JSON.stringify(payload) === JSON.stringify(preview.value.payload) ? undefined : JSON.stringify(payload),
        keep_alg: keepAlg.value,
      }
    );
    if (!result.replay_exchange_id) throw new Error("No replay exchange was recorded.");
    if (!disposed && props.projectId === projectId && props.exchange.summary.id === sourceId) {
      emit("replayed", result.replay_exchange_id);
    }
  } catch {
    // The API may fail during signing or transport. Never reflect supplied key or claim text.
    error.value = "JWT forge or Replay failed. Check the signing mode, key, JSON edits, and node connection.";
  } finally {
    sending.value = false;
  }
}
</script>

<template>
  <section class="panel jwt-editor" aria-label="Captured JWT editor">
    <div class="panel-head">
      <span>Captured JWT editor · request #{{ exchange.summary.sequence_num }}</span>
      <button type="button" class="btn" @click="emit('close')">Close</button>
    </div>
    <div v-if="previewError" class="panel-body" role="alert">{{ previewError }}</div>
    <template v-else-if="preview">
      <div class="toolbar mono jwt-metadata">
        <span>Source {{ exchange.summary.method }} {{ exchange.summary.scheme }}://{{ exchange.summary.host }}:{{ exchange.summary.port }}{{ exchange.summary.path }}</span>
        <span>alg {{ preview.header.alg ?? "(absent)" }}</span>
        <span>{{ preview.signatureBytes }} signature bytes</span>
        <span>{{ preview.tokenBytes }} token bytes</span>
      </div>
      <div class="jwt-json-grid">
        <label>Header JSON
          <textarea v-model="headerDraft" class="textarea mono" rows="9" spellcheck="false" aria-label="JWT header JSON" />
        </label>
        <label>Payload JSON
          <textarea v-model="payloadDraft" class="textarea mono" rows="9" spellcheck="false" aria-label="JWT payload JSON" />
        </label>
      </div>
      <div class="toolbar jwt-options">
        <label>Signing mode / alg
          <input v-model="algorithm" class="input mono" aria-label="JWT signing mode" placeholder="none, HS256, RS256, keep…" />
        </label>
        <label>Signing key file
          <input class="input" type="file" aria-label="JWT signing key file" @change="onKeyChange" />
        </label>
        <label v-if="savedKeys.length">Saved project key
          <select v-model="keyName" class="input mono" aria-label="Saved JWT signing key">
            <option value="">Choose a saved key</option>
            <option v-for="name in savedKeys" :key="name" :value="name">{{ name }}</option>
          </select>
        </label>
        <label class="check-label" title="Preserve the alg value written in Header JSON instead of replacing it with the signing mode">
          <input v-model="keepAlg" type="checkbox" /> Keep edited header alg
        </label>
      </div>
      <div class="toolbar jwt-footer">
        <span class="muted">Sends one request to the recorded endpoint. Key bytes are read only when sending and are not saved in the action log. The derived raw request remains in History.</span>
        <button type="button" class="btn btn-primary" :disabled="sending" @click="forgeAndReplay">{{ sending ? "Sending…" : "Forge & Replay" }}</button>
      </div>
      <div v-if="error" class="panel-body" role="alert">{{ error }}</div>
    </template>
  </section>
</template>

<style scoped>
.jwt-editor { margin: 8px 0; }
.jwt-metadata { flex-wrap: wrap; gap: 8px 16px; }
.jwt-json-grid { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 10px; padding: 10px; }
.jwt-json-grid label, .jwt-options label { display: grid; gap: 5px; }
.jwt-options { flex-wrap: wrap; align-items: end; }
.jwt-options .check-label { display: flex; }
.jwt-footer { justify-content: space-between; align-items: center; gap: 12px; }
.jwt-footer .muted { max-width: 720px; }
@media (max-width: 780px) { .jwt-json-grid { grid-template-columns: 1fr; } }
</style>

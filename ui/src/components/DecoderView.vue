<script setup lang="ts">
import { ref } from "vue";
import { SpidertronClient } from "../api";
import type { CodecOpSpec, CodecStepResult, SmartDecodeResult } from "../types";

const props = defineProps<{
  client: SpidertronClient;
}>();

const emit = defineEmits<{
  (e: "notify", msg: string): void;
}>();

const ALL_OPS = [
  "url_encode",
  "url_decode",
  "base64_encode",
  "base64_decode",
  "base64_url_encode",
  "base64_url_decode",
  "hex_encode",
  "hex_decode",
  "html_encode",
  "html_decode",
  "gzip_compress",
  "gzip_decompress",
  "deflate_compress",
  "deflate_decompress",
  "unicode_escape",
  "unicode_unescape",
  "md5",
  "sha1",
  "sha256",
  "jwt_decode",
  "hexdump",
  "rot13",
  "rot47",
  "base32_encode",
  "base32_decode",
  "z85_encode",
  "z85_decode",
  "aes_cbc_decrypt",
  "aes_cbc_encrypt",
  "hashids_decode",
  "hashids_encode",
];

const AES_OPS = ["aes_cbc_decrypt", "aes_cbc_encrypt"];
const HASHIDS_OPS = ["hashids_decode", "hashids_encode"];
const HASHIDS_DEFAULT_ALPHABET = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890";
const aesKeyHex = ref("");
const aesIvHex = ref("");
const aesPadding = ref<"pkcs7" | "none">("pkcs7");
const revealKey = ref(false);
const hashidsSalt = ref("");
const hashidsMinLength = ref(0);
const hashidsAlphabet = ref(HASHIDS_DEFAULT_ALPHABET);
const inputBase64 = ref<string | null>(null);
const inputFileName = ref("");

function opLabel(op: CodecOpSpec): string {
  if (typeof op === "string") return op;
  const name = Object.keys(op)[0] ?? "?";
  const params = op[name] ?? {};
  if (HASHIDS_OPS.includes(name)) return `${name} (salt "${String(params.salt ?? "")}")`;
  if (AES_OPS.includes(name)) return `${name} (${String(params.padding ?? "pkcs7")})`;
  return name;
}

function buildOp(name: string): CodecOpSpec {
  if (AES_OPS.includes(name)) {
    return { [name]: { key_hex: aesKeyHex.value.trim(), iv_hex: aesIvHex.value.trim(), padding: aesPadding.value } };
  }
  if (HASHIDS_OPS.includes(name)) {
    return { [name]: { salt: hashidsSalt.value, min_length: Number(hashidsMinLength.value) || 0, alphabet: hashidsAlphabet.value } };
  }
  return name;
}

async function loadFile(event: Event) {
  const file = (event.target as HTMLInputElement).files?.[0];
  if (!file) return;
  const bytes = new Uint8Array(await file.arrayBuffer());
  let binary = "";
  for (let i = 0; i < bytes.length; i += 0x8000) binary += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  inputBase64.value = btoa(binary);
  inputFileName.value = `${file.name} (${bytes.length} bytes)`;
}

function clearFile() {
  inputBase64.value = null;
  inputFileName.value = "";
}

function inputPayload() {
  return inputBase64.value !== null ? { input_base64: inputBase64.value } : { input_text: inputText.value };
}

function downloadStep(step: CodecStepResult, idx: number) {
  const bytes = Uint8Array.from(atob(step.output_base64), (c) => c.charCodeAt(0));
  const url = URL.createObjectURL(new Blob([bytes], { type: "application/octet-stream" }));
  const a = document.createElement("a");
  a.href = url;
  a.download = `decoder-step-${idx + 1}.bin`;
  a.click();
  URL.revokeObjectURL(url);
}

const inputText = ref("eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiJhZG1pbiIsInJvbGUiOiJzdXBlcnVzZXIifQ.");
const chain = ref<CodecOpSpec[]>(["jwt_decode"]);
const nextOp = ref("base64_decode");
const steps = ref<CodecStepResult[]>([]);
const smartResult = ref<SmartDecodeResult | null>(null);
const smartEditDraft = ref("");
const reencodedOutput = ref("");

function addOp() {
  chain.value.push(buildOp(nextOp.value));
  runPipeline();
}

function removeOp(idx: number) {
  chain.value.splice(idx, 1);
  runPipeline();
}

async function runPipeline() {
  smartResult.value = null;
  reencodedOutput.value = "";
  if (!chain.value.length) {
    steps.value = [];
    return;
  }
  try {
    const res = await props.client.post<{ steps: CodecStepResult[] }>("/api/decoder/apply", {
      ...inputPayload(),
      ops: chain.value,
    });
    steps.value = res.steps;
  } catch (err) {
    emit("notify", `Codec error: ${String(err)}`);
  }
}

async function runSmartDecode() {
  steps.value = [];
  reencodedOutput.value = "";
  try {
    const res = await props.client.post<SmartDecodeResult>("/api/decoder/smart-decode", {
      ...inputPayload(),
      max_depth: 8,
    });
    smartResult.value = res;
    smartEditDraft.value = res.final_text;
    emit("notify", `Smart decode found ${res.layers.length} layer(s)`);
  } catch (err) {
    emit("notify", `Smart decode failed: ${String(err)}`);
  }
}

async function runReencode() {
  if (!smartResult.value?.reverse_ops.length) return;
  try {
    const res = await props.client.post<{ output_text: string; byte_len: number }>(
      "/api/decoder/reencode",
      {
        input_text: smartEditDraft.value,
        encode_ops: smartResult.value.reverse_ops,
      }
    );
    reencodedOutput.value = res.output_text;
    emit("notify", `Re-encoded ${res.byte_len} bytes`);
  } catch (err) {
    emit("notify", `Re-encode failed: ${String(err)}`);
  }
}
</script>

<template>
  <div class="toolbar" style="flex-wrap: wrap">
    <select v-model="nextOp" class="select mono">
      <option v-for="op in ALL_OPS" :key="op" :value="op">{{ op }}</option>
    </select>
    <button type="button" class="btn" @click="addOp">+ Add Step</button>
    <div class="tabs-row" style="flex: 1">
      <button
        v-for="(op, idx) in chain"
        :key="idx"
        type="button"
        class="tab-chip active"
        @click="removeOp(idx)"
      >
        {{ idx + 1 }}. {{ opLabel(op) }} ×
      </button>
    </div>
    <label class="btn" title="Decode a local file's bytes">
      Load file
      <input type="file" style="display: none" @change="loadFile" />
    </label>
    <button type="button" class="btn" @click="runSmartDecode">Smart Decode</button>
    <button type="button" class="btn btn-primary" @click="runPipeline">Run Pipeline</button>
  </div>

  <div v-if="AES_OPS.includes(nextOp)" class="toolbar" style="flex-wrap: wrap" aria-label="AES-CBC parameters">
    <label class="mono muted">Key (hex, 16/24/32 bytes)
      <input v-model="aesKeyHex" class="input mono" :type="revealKey ? 'text' : 'password'" autocomplete="off" spellcheck="false" />
    </label>
    <button type="button" class="btn" @click="revealKey = !revealKey">{{ revealKey ? "Hide" : "Reveal" }}</button>
    <label class="mono muted">IV (hex, 16 bytes)
      <input v-model="aesIvHex" class="input mono" type="text" autocomplete="off" spellcheck="false" />
    </label>
    <label class="mono muted">Padding
      <select v-model="aesPadding" class="select mono"><option value="pkcs7">pkcs7</option><option value="none">none</option></select>
    </label>
  </div>
  <div v-if="HASHIDS_OPS.includes(nextOp)" class="toolbar" style="flex-wrap: wrap" aria-label="Hashids parameters">
    <label class="mono muted">Salt <input v-model="hashidsSalt" class="input mono" type="text" spellcheck="false" /></label>
    <label class="mono muted">Min length <input v-model.number="hashidsMinLength" class="input mono" type="number" min="0" max="1024" style="width: 80px" /></label>
    <label class="mono muted">Alphabet <input v-model="hashidsAlphabet" class="input mono" type="text" spellcheck="false" /></label>
    <span class="muted">Encode takes numbers separated by commas.</span>
  </div>

  <div class="split-h">
    <section class="panel">
      <div class="panel-head">
        <span>Input</span>
        <span v-if="inputFileName" class="muted">{{ inputFileName }} <button type="button" class="btn" @click="clearFile">Use text</button></span>
      </div>
      <div class="panel-body" style="display: flex; flex-direction: column">
        <textarea v-model="inputText" class="textarea mono" style="flex: 1; min-height: 280px" :disabled="inputBase64 !== null"></textarea>
      </div>
    </section>

    <section class="panel">
      <div class="panel-head">
        <span v-if="smartResult">Smart Decode ({{ smartResult.layers.length }} layers)</span>
        <span v-else>Chained Output ({{ steps.length }} steps)</span>
      </div>
      <div class="panel-body form-grid">
        <template v-if="smartResult">
          <div v-if="smartResult.stopped_reason" class="pill err" style="white-space: normal">
            {{ smartResult.stopped_reason }}
          </div>
          <div v-for="l in smartResult.layers" :key="l.depth" class="panel">
            <div class="panel-head">
              <span>Layer {{ l.depth }}: {{ l.detected_encoding }}</span>
              <span class="muted">{{ l.byte_len }} bytes</span>
            </div>
            <pre class="code-view">{{ l.output_text }}</pre>
          </div>
          <div v-if="!smartResult.layers.length" class="empty-state">
            No nested encodings automatically detected.
          </div>
          <div v-if="smartResult.reverse_ops.length" class="panel" style="padding: 8px">
            <div class="form-grid">
              <span class="mono muted" style="font-size: 11px">
                Edit Decoded Layer &amp; Re-encode ({{ smartResult.reverse_ops.join(" → ") }}):
              </span>
              <textarea v-model="smartEditDraft" class="textarea mono" rows="3"></textarea>
              <div class="form-row" style="justify-content: flex-end">
                <button type="button" class="btn btn-primary" @click="runReencode">Re-encode</button>
              </div>
              <pre v-if="reencodedOutput" class="code-view">{{ reencodedOutput }}</pre>
            </div>
          </div>
        </template>
        <template v-else>
          <div v-for="(s, idx) in steps" :key="idx" class="panel">
            <div class="panel-head">
              <span>Step {{ idx + 1 }}: {{ opLabel(s.op) }}</span>
              <span class="muted">{{ s.byte_len }} bytes <button type="button" class="btn" @click="downloadStep(s, idx)">Download</button></span>
            </div>
            <pre class="code-view">{{ s.output_text }}</pre>
          </div>
          <div v-if="!steps.length" class="empty-state">
            Click Run Pipeline or Smart Decode to inspect transformations.
          </div>
        </template>
      </div>
    </section>
  </div>
</template>

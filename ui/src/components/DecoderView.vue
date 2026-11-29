<script setup lang="ts">
import { ref } from "vue";
import { SpidertronClient } from "../api";
import type { CodecStepResult, SmartDecodeResult } from "../types";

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
];

const inputText = ref("eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiJhZG1pbiIsInJvbGUiOiJzdXBlcnVzZXIifQ.");
const chain = ref<string[]>(["jwt_decode"]);
const nextOp = ref("base64_decode");
const steps = ref<CodecStepResult[]>([]);
const smartResult = ref<SmartDecodeResult | null>(null);
const smartEditDraft = ref("");
const reencodedOutput = ref("");

function addOp() {
  chain.value.push(nextOp.value);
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
      input_text: inputText.value,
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
      input_text: inputText.value,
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
        {{ idx + 1 }}. {{ op }} ×
      </button>
    </div>
    <button type="button" class="btn" @click="runSmartDecode">Smart Decode</button>
    <button type="button" class="btn btn-primary" @click="runPipeline">Run Pipeline</button>
  </div>

  <div class="split-h">
    <section class="panel">
      <div class="panel-head"><span>Input</span></div>
      <div class="panel-body" style="display: flex; flex-direction: column">
        <textarea v-model="inputText" class="textarea mono" style="flex: 1; min-height: 280px"></textarea>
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
              <span>Step {{ idx + 1 }}: {{ s.op }}</span>
              <span class="muted">{{ s.byte_len }} bytes</span>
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

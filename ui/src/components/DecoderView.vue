<script setup lang="ts">
import { ref } from "vue";
import { SpidertronClient } from "../api";
import type { CodecStepResult } from "../types";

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

function addOp() {
  chain.value.push(nextOp.value);
  runPipeline();
}

function removeOp(idx: number) {
  chain.value.splice(idx, 1);
  runPipeline();
}

async function runPipeline() {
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
</script>

<template>
  <div class="toolbar">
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
      <div class="panel-head"><span>Chained Output ({{ steps.length }} steps)</span></div>
      <div class="panel-body form-grid">
        <div v-for="(s, idx) in steps" :key="idx" class="panel">
          <div class="panel-head">
            <span>Step {{ idx + 1 }}: {{ s.op }}</span>
            <span class="muted">{{ s.byte_len }} bytes</span>
          </div>
          <pre class="code-view">{{ s.output_text }}</pre>
        </div>
        <div v-if="!steps.length" class="empty-state">Click Run Pipeline to inspect transformations.</div>
      </div>
    </section>
  </div>
</template>

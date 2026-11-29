<script setup lang="ts">
import { computed, ref, watch } from "vue";
import { SpidertronClient } from "../api";
import type { CompareResult, ComparerSeed, DiffMode, ExchangeSummary } from "../types";

const props = defineProps<{
  client: SpidertronClient;
  projectId: string;
  exchanges: ExchangeSummary[];
  leftSeed: ComparerSeed | null;
  rightSeed: ComparerSeed | null;
}>();

const emit = defineEmits<{
  (e: "notify", msg: string): void;
}>();

const sourceMode = ref<"exchanges" | "manual">("exchanges");
const leftExchangeId = ref("");
const rightExchangeId = ref("");
const exchangePart = ref<"request" | "response">("response");
const leftManualText = ref("");
const rightManualText = ref("");
const leftManualB64 = ref("");
const rightManualB64 = ref("");
const leftLabel = ref("Left (A)");
const rightLabel = ref("Right (B)");

const diffMode = ref<DiffMode>("word");
const maskVolatileHeaders = ref(true);
const customMaskHeaders = ref("");
const customMaskRegex = ref("");

const result = ref<CompareResult | null>(null);
const loading = ref(false);
const activeDiffIdx = ref(0);

watch(
  () => props.leftSeed,
  (seed) => {
    if (!seed) return;
    sourceMode.value = "manual";
    leftLabel.value = seed.label;
    leftManualText.value = seed.rawText;
    leftManualB64.value = seed.rawBase64;
    if (rightManualText.value || rightManualB64.value) runCompare();
  },
  { immediate: true }
);

watch(
  () => props.rightSeed,
  (seed) => {
    if (!seed) return;
    sourceMode.value = "manual";
    rightLabel.value = seed.label;
    rightManualText.value = seed.rawText;
    rightManualB64.value = seed.rawBase64;
    if (leftManualText.value || leftManualB64.value) runCompare();
  },
  { immediate: true }
);

const changedHunkIndices = computed(() => {
  if (!result.value) return [];
  return result.value.hunks
    .map((h, i) => (h.kind !== "equal" ? i : -1))
    .filter((i) => i >= 0);
});

const changedStructuredRows = computed(() => {
  if (!result.value) return [];
  return result.value.structured.filter((r) => r.kind !== "equal");
});

function jumpDiff(delta: number) {
  const list = changedHunkIndices.value;
  if (!list.length) return;
  activeDiffIdx.value = (activeDiffIdx.value + delta + list.length) % list.length;
  const targetHunk = list[activeDiffIdx.value];
  const el = document.getElementById(`cmp-hunk-${targetHunk}`);
  el?.scrollIntoView({ behavior: "smooth", block: "center" });
}

async function runCompare() {
  loading.value = true;
  activeDiffIdx.value = 0;
  try {
    const maskHeaders = customMaskHeaders.value
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean);
    const maskRegexes = customMaskRegex.value
      .split("\n")
      .map((s) => s.trim())
      .filter(Boolean);

    const payload: Record<string, unknown> = {
      project_id: props.projectId,
      mode: diffMode.value,
      mask: {
        mask_volatile_headers: maskVolatileHeaders.value,
        mask_headers: maskHeaders,
        mask_regexes: maskRegexes,
      },
    };

    if (sourceMode.value === "exchanges") {
      if (!leftExchangeId.value || !rightExchangeId.value) {
        emit("notify", "Select both Left and Right exchanges to compare");
        return;
      }
      payload.left_exchange_id = leftExchangeId.value;
      payload.right_exchange_id = rightExchangeId.value;
      payload.part = exchangePart.value;
    } else {
      if (leftManualB64.value && leftManualText.value === props.leftSeed?.rawText) {
        payload.left_base64 = leftManualB64.value;
      } else {
        payload.left_text = leftManualText.value;
      }
      if (rightManualB64.value && rightManualText.value === props.rightSeed?.rawText) {
        payload.right_base64 = rightManualB64.value;
      } else {
        payload.right_text = rightManualText.value;
      }
    }

    result.value = await props.client.post<CompareResult>("/api/compare", payload);
  } catch (err) {
    emit("notify", `Compare failed: ${String(err)}`);
  } finally {
    loading.value = false;
  }
}

function kindMarker(kind: string): string {
  if (kind === "delete") return "[-]";
  if (kind === "insert") return "[+]";
  if (kind === "replace") return "[~]";
  return "[=]";
}
</script>

<template>
  <div class="toolbar" style="flex-wrap: wrap">
    <div class="tabs-row">
      <button
        type="button"
        class="tab-chip"
        :class="{ active: sourceMode === 'exchanges' }"
        @click="sourceMode = 'exchanges'"
      >
        History Exchanges
      </button>
      <button
        type="button"
        class="tab-chip"
        :class="{ active: sourceMode === 'manual' }"
        @click="sourceMode = 'manual'"
      >
        Loaded / Arbitrary Input
      </button>
    </div>

    <template v-if="sourceMode === 'exchanges'">
      <select v-model="leftExchangeId" class="select mono" style="max-width: 240px">
        <option value="">Left Exchange (A)...</option>
        <option v-for="ex in exchanges" :key="ex.id" :value="ex.id">
          #{{ ex.sequence_num }} {{ ex.method }} {{ ex.host }}{{ ex.path }} ({{ ex.status_code ?? ex.attempt_state }})
        </option>
      </select>
      <select v-model="rightExchangeId" class="select mono" style="max-width: 240px">
        <option value="">Right Exchange (B)...</option>
        <option v-for="ex in exchanges" :key="ex.id" :value="ex.id">
          #{{ ex.sequence_num }} {{ ex.method }} {{ ex.host }}{{ ex.path }} ({{ ex.status_code ?? ex.attempt_state }})
        </option>
      </select>
      <select v-model="exchangePart" class="select">
        <option value="response">Response</option>
        <option value="request">Request</option>
      </select>
    </template>

    <select v-model="diffMode" class="select">
      <option value="word">Word Diff</option>
      <option value="line">Line Diff</option>
      <option value="byte">Byte (Binary) Diff</option>
      <option value="structured">Structured HTTP Diff</option>
    </select>

    <label class="check-label" title="Masks Date, ETag, Set-Cookie, X-Request-Id, etc. without modifying originals">
      <input v-model="maskVolatileHeaders" type="checkbox" /> Mask volatile headers
    </label>

    <input
      v-model="customMaskHeaders"
      class="input mono"
      placeholder="Extra mask headers (comma-sep)"
      style="width: 185px"
    />
    <input
      v-model="customMaskRegex"
      class="input mono"
      placeholder="Mask regex (optional)"
      style="width: 155px"
    />

    <div class="spacer"></div>
    <button type="button" class="btn btn-primary" :disabled="loading" @click="runCompare">
      {{ loading ? "Comparing..." : "Compare" }}
    </button>
  </div>

  <div v-if="sourceMode === 'manual'" class="split-h" style="max-height: 220px; margin-bottom: 8px">
    <section class="panel">
      <div class="panel-head"><span>{{ leftLabel }}</span></div>
      <div class="panel-body">
        <textarea v-model="leftManualText" class="textarea mono" style="height: 140px; width: 100%"></textarea>
      </div>
    </section>
    <section class="panel">
      <div class="panel-head"><span>{{ rightLabel }}</span></div>
      <div class="panel-body">
        <textarea v-model="rightManualText" class="textarea mono" style="height: 140px; width: 100%"></textarea>
      </div>
    </section>
  </div>

  <section v-if="result" class="panel" style="flex: 1; min-height: 280px">
    <div class="panel-head" style="flex-wrap: wrap; gap: 6px">
      <span class="mono">
        {{ result.mode.toUpperCase() }} ·
        Left {{ result.left_byte_len }} B (sha256:{{ result.left_sha256.slice(0, 10) }}) vs
        Right {{ result.right_byte_len }} B (sha256:{{ result.right_sha256.slice(0, 10) }})
      </span>
      <div class="tabs-row">
        <span class="pill" :class="result.identical ? 'ok' : result.identical_after_masking ? 'ok' : 'warn'">
          {{
            result.identical
              ? "IDENTICAL"
              : result.identical_after_masking
                ? "IDENTICAL AFTER MASKING"
                : `${result.stats.changed_hunks} DIFF HUNK(S) · -${result.stats.deleted_units} / +${result.stats.inserted_units}`
          }}
        </span>
        <span v-if="result.truncated" class="pill warn">BOUNDED / TRUNCATED</span>
        <button
          v-if="changedHunkIndices.length"
          type="button"
          class="btn"
          @click="jumpDiff(-1)"
        >
          ← Prev Diff
        </button>
        <button
          v-if="changedHunkIndices.length"
          type="button"
          class="btn"
          @click="jumpDiff(1)"
        >
          Next Diff → ({{ activeDiffIdx + 1 }}/{{ changedHunkIndices.length }})
        </button>
      </div>
    </div>

    <div
      v-if="result.masks_applied.length || result.mask_warnings.length"
      class="toolbar mono"
      style="border-radius: 0; border-inline: 0; border-top: 0; font-size: 11px; flex-wrap: wrap"
    >
      <span class="muted">Masks applied (originals untouched):</span>
      <span v-for="(m, idx) in result.masks_applied" :key="idx" class="pill">{{ m }}</span>
      <span v-for="(w, idx) in result.mask_warnings" :key="`w-${idx}`" class="pill err">{{ w }}</span>
    </div>

    <div v-if="result.mode === 'structured'" class="table-wrap" style="flex: 1">
      <table class="grid">
        <thead>
          <tr>
            <th>Status</th>
            <th>Section</th>
            <th>Field</th>
            <th>Left (A)</th>
            <th>Right (B)</th>
          </tr>
        </thead>
        <tbody>
          <tr
            v-for="(row, i) in result.structured"
            :key="i"
            :style="row.kind !== 'equal' ? 'background: rgba(255, 138, 0, 0.08)' : ''"
          >
            <td class="mono">{{ kindMarker(row.kind) }} {{ row.kind }}</td>
            <td class="mono muted">{{ row.section }}</td>
            <td class="mono">{{ row.name }}</td>
            <td class="mono" style="word-break: break-all">{{ row.left_value ?? "(absent)" }}</td>
            <td class="mono" style="word-break: break-all">{{ row.right_value ?? "(absent)" }}</td>
          </tr>
          <tr v-if="!result.structured.length">
            <td colspan="5" class="empty-state">No structured fields compared.</td>
          </tr>
        </tbody>
      </table>
      <div v-if="!changedStructuredRows.length" class="muted mono" style="padding: 8px">
        All compared structured fields match.
      </div>
    </div>

    <div v-else class="panel-body mono" style="flex: 1; overflow: auto; font-size: 12px; line-height: 1.45">
      <div
        v-for="h in result.hunks"
        :id="`cmp-hunk-${h.index}`"
        :key="h.index"
        style="margin-bottom: 6px; border: 1px solid var(--border); border-radius: 4px; overflow: hidden"
      >
        <div
          style="padding: 3px 8px; font-size: 11px; display: flex; justify-content: space-between"
          :style="
            h.kind === 'equal'
              ? 'background: rgba(255,255,255,0.02); color: var(--muted)'
              : h.kind === 'delete'
                ? 'background: rgba(239,68,68,0.18); color: #fca5a5'
                : h.kind === 'insert'
                  ? 'background: rgba(34,197,94,0.18); color: #86efac'
                  : 'background: rgba(249,115,22,0.22); color: #fdba74'
          "
        >
          <span>{{ kindMarker(h.kind) }} {{ h.kind.toUpperCase() }}</span>
          <span>L:{{ h.left_start }}({{ h.left_count }}) · R:{{ h.right_start }}({{ h.right_count }})</span>
        </div>
        <div v-if="h.kind === 'equal'" style="padding: 6px 8px; white-space: pre-wrap; word-break: break-all">
          {{ h.left_text }}
        </div>
        <div v-else style="display: grid; grid-template-columns: 1fr 1fr; gap: 1px; background: var(--border)">
          <div style="background: var(--bg); padding: 6px 8px; white-space: pre-wrap; word-break: break-all">
            <div v-if="h.left_count > 0">
              <span class="muted">- </span>{{ h.left_text }}
              <div v-if="h.left_hex" class="muted" style="font-size: 11px; margin-top: 4px">
                hex: {{ h.left_hex }}
              </div>
            </div>
            <span v-else class="muted">(none)</span>
          </div>
          <div style="background: var(--bg); padding: 6px 8px; white-space: pre-wrap; word-break: break-all">
            <div v-if="h.right_count > 0">
              <span class="muted">+ </span>{{ h.right_text }}
              <div v-if="h.right_hex" class="muted" style="font-size: 11px; margin-top: 4px">
                hex: {{ h.right_hex }}
              </div>
            </div>
            <span v-else class="muted">(none)</span>
          </div>
        </div>
      </div>
    </div>
  </section>

  <div v-else class="panel">
    <div class="empty-state">
      Select two exchanges above or click <strong>→ Cmp A / → Cmp B</strong> from History or Replay to run insertion-aware diffs.
    </div>
  </div>
</template>

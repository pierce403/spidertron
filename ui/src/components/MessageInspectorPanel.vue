<script setup lang="ts">
import { computed, ref, watch } from "vue";
import { SpidertronClient } from "../api";
import type {
  InspectedField,
  InspectedMessage,
  SmartDecodeResult,
  SpanEditResponse,
} from "../types";

const props = defineProps<{
  client: SpidertronClient;
  rawBase64: string;
  editable?: boolean;
  autoContentLength?: boolean;
}>();

const emit = defineEmits<{
  (e: "edited", res: SpanEditResponse): void;
  (e: "notify", msg: string): void;
}>();

const inspected = ref<InspectedMessage | null>(null);
const loading = ref(false);
const activeSubTab = ref<"fields" | "decoded" | "render" | "smart">("fields");

const editingField = ref<InspectedField | null>(null);
const editValue = ref("");
const editUrlEncode = ref(false);
const smartResult = ref<SmartDecodeResult | null>(null);
const smartSourceField = ref<InspectedField | null>(null);
const smartEditedText = ref("");

const allStructuredSections = computed(() => {
  if (!inspected.value) return [];
  const sections: { label: string; items: InspectedField[] }[] = [
    { label: "Query Parameters", items: inspected.value.query_params },
    { label: "Cookies", items: inspected.value.cookies },
    { label: "Form Parameters", items: inspected.value.form_params },
    {
      label: inspected.value.is_graphql ? "GraphQL Fields" : "JSON Fields",
      items: inspected.value.json_fields,
    },
    { label: "XML Elements", items: inspected.value.xml_fields },
    { label: "Multipart Parts", items: inspected.value.multipart_parts },
    { label: "Headers", items: inspected.value.headers },
  ];
  return sections.filter((s) => s.items.length > 0);
});

async function parseNow() {
  if (!props.rawBase64) {
    inspected.value = null;
    return;
  }
  loading.value = true;
  editingField.value = null;
  try {
    inspected.value = await props.client.post<InspectedMessage>("/api/inspector/parse", {
      raw_base64: props.rawBase64,
    });
    if (activeSubTab.value === "render" && !inspected.value.renderable_html) {
      activeSubTab.value = "decoded";
    }
  } catch (err) {
    emit("notify", `Inspector parse failed: ${String(err)}`);
  } finally {
    loading.value = false;
  }
}

watch(() => props.rawBase64, parseNow, { immediate: true });

function startEdit(field: InspectedField) {
  if (!field.editable || !field.span) {
    emit("notify", field.edit_note || "Field cannot be edited in-place");
    return;
  }
  editingField.value = field;
  editValue.value = field.decoded_value;
  editUrlEncode.value = field.encoding === "url";
}

async function commitEdit() {
  if (!editingField.value?.span) return;
  try {
    const isJsonStr = editingField.value.encoding === "json_string";
    const reencodeOps = editUrlEncode.value ? ["url_encode"] : [];
    const res = await props.client.post<SpanEditResponse>("/api/inspector/edit", {
      raw_base64: props.rawBase64,
      span: editingField.value.span,
      replacement_text: editValue.value,
      reencode_ops: reencodeOps,
      json_escape_string: isJsonStr,
      auto_content_length: props.autoContentLength ?? true,
      newline_mode: "preserve",
    });
    editingField.value = null;
    emit("edited", res);
    emit("notify", `Span-edited field (${res.transforms.join(", ")})`);
  } catch (err) {
    emit("notify", `Span edit failed: ${String(err)}`);
  }
}

async function runSmartDecodeOnField(field: InspectedField) {
  try {
    smartSourceField.value = field;
    const res = await props.client.post<SmartDecodeResult>("/api/decoder/smart-decode", {
      input_base64: field.raw_value_base64,
    });
    smartResult.value = res;
    smartEditedText.value = res.final_text;
    activeSubTab.value = "smart";
  } catch (err) {
    emit("notify", `Smart decode failed: ${String(err)}`);
  }
}

async function applySmartDecodedBackToSpan() {
  if (!props.editable || !smartSourceField.value?.span || !smartResult.value) return;
  try {
    const res = await props.client.post<SpanEditResponse>("/api/inspector/edit", {
      raw_base64: props.rawBase64,
      span: smartSourceField.value.span,
      replacement_text: smartEditedText.value,
      reencode_ops: smartResult.value.reverse_ops,
      json_escape_string: false,
      auto_content_length: props.autoContentLength ?? true,
      newline_mode: "preserve",
    });
    emit("edited", res);
    emit("notify", `Re-encoded and applied to '${smartSourceField.value.name}'`);
  } catch (err) {
    emit("notify", `Re-encode span apply failed: ${String(err)}`);
  }
}
</script>

<template>
  <div class="panel-body" style="display: flex; flex-direction: column; gap: 8px; overflow: auto">
    <div v-if="loading" class="muted mono">Parsing message spans...</div>
    <template v-else-if="inspected">
      <div class="tabs-row" style="flex-wrap: wrap">
        <button
          type="button"
          class="tab-chip"
          :class="{ active: activeSubTab === 'fields' }"
          @click="activeSubTab = 'fields'"
        >
          Structured ({{
            inspected.query_params.length +
            inspected.cookies.length +
            inspected.form_params.length +
            inspected.json_fields.length +
            inspected.xml_fields.length +
            inspected.multipart_parts.length +
            inspected.headers.length
          }})
        </button>
        <button
          type="button"
          class="tab-chip"
          :class="{ active: activeSubTab === 'decoded' }"
          @click="activeSubTab = 'decoded'"
        >
          Decoded / Pretty
        </button>
        <button
          v-if="inspected.renderable_html"
          type="button"
          class="tab-chip"
          :class="{ active: activeSubTab === 'render' }"
          @click="activeSubTab = 'render'"
        >
          Sandboxed Render
        </button>
        <button
          v-if="smartResult"
          type="button"
          class="tab-chip"
          :class="{ active: activeSubTab === 'smart' }"
          @click="activeSubTab = 'smart'"
        >
          Smart Decode ({{ smartResult.layers.length }})
        </button>
        <span class="pill mono">{{ inspected.byte_len }} B · {{ inspected.line_ending }}</span>
        <span v-if="inspected.html_text_encoding" class="pill mono">HTML decoded as {{ inspected.html_text_encoding }}</span>
        <span v-else-if="inspected.charset" class="pill mono">charset={{ inspected.charset }}</span>
        <span v-if="inspected.is_graphql" class="pill ok">GraphQL</span>
        <span v-if="inspected.has_binary_bytes" class="pill warn">BINARY BYTES</span>
      </div>

      <div
        v-for="(w, idx) in inspected.warnings"
        :key="idx"
        class="pill warn"
        style="white-space: normal; line-height: 1.35"
      >
        {{ w }}
      </div>

      <div v-if="editingField" class="panel" style="padding: 8px">
        <div class="form-grid">
          <div class="mono" style="font-size: 12px">
            Editing <strong>{{ editingField.name }}</strong>
            <span class="muted">
              (span [{{ editingField.span?.start }}..{{ editingField.span?.end }}] — untouched bytes preserved verbatim)
            </span>
          </div>
          <textarea v-model="editValue" class="textarea mono" rows="3"></textarea>
          <div class="form-row">
            <label v-if="editingField.encoding === 'url'" class="check-label">
              <input v-model="editUrlEncode" type="checkbox" /> URL-encode replacement
            </label>
            <div class="spacer"></div>
            <button type="button" class="btn" @click="editingField = null">Cancel</button>
            <button type="button" class="btn btn-primary" @click="commitEdit">Apply Span Edit</button>
          </div>
        </div>
      </div>

      <template v-if="activeSubTab === 'fields'">
        <div v-for="sec in allStructuredSections" :key="sec.label" style="margin-bottom: 6px">
          <div class="mono muted" style="font-size: 11px; margin-bottom: 4px; text-transform: uppercase">
            {{ sec.label }} ({{ sec.items.length }})
          </div>
          <table class="grid">
            <thead>
              <tr>
                <th>Name</th>
                <th>Value</th>
                <th style="width: 110px">Span</th>
                <th style="width: 145px">Actions</th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="f in sec.items" :key="f.id">
                <td class="mono">{{ f.name }}</td>
                <td class="mono" style="word-break: break-all">
                  {{ f.decoded_value }}
                  <span v-if="f.is_binary" class="pill warn" style="margin-left: 4px">BIN</span>
                  <span v-if="!f.editable && f.edit_note" class="muted" :title="f.edit_note"> (read-only)</span>
                </td>
                <td class="mono muted">
                  {{ f.span ? `${f.span.start}..${f.span.end}` : "derived" }}
                </td>
                <td>
                  <div class="tabs-row">
                    <button
                      v-if="editable && f.editable"
                      type="button"
                      class="btn"
                      @click="startEdit(f)"
                    >
                      Edit
                    </button>
                    <button
                      type="button"
                      class="btn"
                      title="Auto-detect nested encodings"
                      @click="runSmartDecodeOnField(f)"
                    >
                      Decode
                    </button>
                  </div>
                </td>
              </tr>
            </tbody>
          </table>
        </div>
        <div v-if="!allStructuredSections.length" class="empty-state">
          No structured fields parsed from this message.
        </div>
      </template>

      <template v-else-if="activeSubTab === 'decoded'">
        <div v-if="inspected.decoded_body_truncated" class="pill warn" style="white-space: normal">
          Decoded body exceeded view limit and was truncated for display; original wire bytes are unchanged.
        </div>
        <div v-if="inspected.decoded_body_error" class="pill err" style="white-space: normal">
          {{ inspected.decoded_body_error }}
        </div>
        <div v-if="inspected.decoded_body_failed">Showing fallback bytes because body decoding failed.</div>
        <pre class="code-view">{{
          inspected.decoded_body_pretty || inspected.decoded_body_text || "(empty body)"
        }}</pre>
      </template>

      <template v-else-if="activeSubTab === 'render' && inspected.renderable_html">
        <div class="pill warn" style="white-space: normal">
          Isolated sandbox preview (<code>sandbox=""</code>: scripts, forms, popups, and same-origin access strictly blocked).
        </div>
        <iframe
          sandbox=""
          referrerpolicy="no-referrer"
          :srcdoc="inspected.decoded_body_text"
          title="Isolated HTML Response Preview"
          style="width: 100%; min-height: 280px; border: 1px solid var(--border); background: #fff; border-radius: 4px"
        ></iframe>
      </template>

      <template v-else-if="activeSubTab === 'smart' && smartResult">
        <div class="mono" style="font-size: 12px">
          Field: <strong>{{ smartSourceField?.name }}</strong>
          · {{ smartResult.layers.length }} encoding layer(s) detected
        </div>
        <div v-if="smartResult.stopped_reason" class="pill err" style="white-space: normal">
          {{ smartResult.stopped_reason }}
        </div>
        <div v-for="layer in smartResult.layers" :key="layer.depth" class="panel" style="padding: 6px">
          <div class="mono muted" style="font-size: 11px; margin-bottom: 4px">
            Layer {{ layer.depth }}: {{ layer.detected_encoding }} ({{ layer.byte_len }} B)
          </div>
          <pre class="code-view" style="max-height: 140px">{{ layer.output_text }}</pre>
        </div>
        <div v-if="!smartResult.layers.length" class="empty-state">
          No nested encodings detected on this value.
        </div>
        <div
          v-if="editable && smartSourceField?.editable && smartResult.reverse_ops.length"
          class="form-grid"
        >
          <span class="mono muted" style="font-size: 11px">
            Edit decoded value &amp; re-encode ({{ smartResult.reverse_ops.join(" → ") }}):
          </span>
          <textarea v-model="smartEditedText" class="textarea mono" rows="3"></textarea>
          <div class="form-row" style="justify-content: flex-end">
            <button type="button" class="btn btn-primary" @click="applySmartDecodedBackToSpan">
              Re-encode &amp; Apply to Span
            </button>
          </div>
        </div>
      </template>
    </template>
  </div>
</template>

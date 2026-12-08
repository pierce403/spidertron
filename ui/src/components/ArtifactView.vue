<script setup lang="ts">
import { computed, onBeforeUnmount, ref, watch } from "vue";
import { SpidertronClient } from "../api";
import type { ArtifactReport, ArtifactSeed } from "../types";
import LocalImagePreview from "./LocalImagePreview.vue";

// Offline analysis of a local file or a captured response body. The node does the parsing;
// nothing here runs or renders the artifact except a preview of a recognised raster image.

const props = defineProps<{
  client: SpidertronClient;
  projectId: string;
  seed: ArtifactSeed | null;
}>();

const emit = defineEmits<{
  (e: "notify", msg: string): void;
}>();

const PREVIEW_KINDS = ["png", "jpeg", "gif", "webp", "bmp"];

const fileBase64 = ref<string | null>(null);
const fileName = ref("");
const fileLabel = ref("");
const exchangeSource = ref<ArtifactSeed | null>(null);
const kdbxPassword = ref("");
const keyFileBase64 = ref<string | null>(null);
const keyFileName = ref("");
const revealSecrets = ref(false);
const withStrings = ref(false);
const report = ref<ArtifactReport | null>(null);
const busy = ref(false);
const showJson = ref(false);
const previewUrl = ref("");
let previewBlob: Blob | null = null;

function toBase64(bytes: Uint8Array): string {
  let binary = "";
  for (let i = 0; i < bytes.length; i += 0x8000) binary += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  return btoa(binary);
}

function clearPreview() {
  if (previewUrl.value) URL.revokeObjectURL(previewUrl.value);
  previewUrl.value = "";
}

async function loadFile(event: Event) {
  const input = event.target as HTMLInputElement;
  const file = input.files?.[0];
  input.value = "";
  if (!file) return;
  clearPreview();
  report.value = null;
  const bytes = new Uint8Array(await file.arrayBuffer());
  fileBase64.value = toBase64(bytes);
  fileName.value = file.name;
  fileLabel.value = `${file.name} (${bytes.length} bytes)`;
  previewBlob = new Blob([bytes]);
  exchangeSource.value = null;
  await inspect();
}

async function loadKeyFile(event: Event) {
  const input = event.target as HTMLInputElement;
  const file = input.files?.[0];
  input.value = "";
  if (!file) return;
  keyFileBase64.value = toBase64(new Uint8Array(await file.arrayBuffer()));
  keyFileName.value = file.name;
}

function sourceBody(): Record<string, unknown> | null {
  if (exchangeSource.value) return { exchange_id: exchangeSource.value.exchangeId, part: "response-body" };
  if (fileBase64.value !== null) return { data_base64: fileBase64.value, filename: fileName.value };
  return null;
}

function credentials(): Record<string, unknown> {
  const body: Record<string, unknown> = {};
  if (kdbxPassword.value) body.kdbx_password = kdbxPassword.value;
  if (keyFileBase64.value) body.kdbx_key_file_base64 = keyFileBase64.value;
  if (revealSecrets.value) body.reveal_secrets = true;
  return body;
}

async function inspect() {
  const source = sourceBody();
  if (!source || !props.projectId) return;
  busy.value = true;
  try {
    const body = { ...source, ...credentials(), ...(exchangeSource.value ? { preview_image: true } : {}), ...(withStrings.value ? { strings: { min_len: 6, max_strings: 500 } } : {}) };
    const res = await props.client.post<ArtifactReport>(`/api/projects/${props.projectId}/artifacts/inspect`, body);
    report.value = res;
    clearPreview();
    if (PREVIEW_KINDS.includes(res.detected.kind)) {
      let image = previewBlob;
      if (res.preview_image?.data_base64) {
        const bytes = Uint8Array.from(atob(res.preview_image.data_base64), (c) => c.charCodeAt(0));
        image = new Blob([bytes]);
      }
      if (image) previewUrl.value = URL.createObjectURL(new Blob([image], { type: res.detected.mime }));
    }
  } catch (err) {
    emit("notify", `Artifact analysis failed: ${err}`);
  } finally {
    busy.value = false;
  }
}

async function extract(entry: string) {
  const source = sourceBody();
  if (!source) return;
  try {
    const res = await props.client.post<ArtifactReport>(`/api/projects/${props.projectId}/artifacts/inspect`, {
      ...source,
      extract_entry: entry,
    });
    const out = res.extracted;
    if (!out || out.error || !out.data_base64) {
      emit("notify", `Cannot extract ${entry}: ${out?.error ?? "no data"}`);
      return;
    }
    const bytes = Uint8Array.from(atob(out.data_base64), (c) => c.charCodeAt(0));
    const url = URL.createObjectURL(new Blob([bytes], { type: "application/octet-stream" }));
    const a = document.createElement("a");
    a.href = url;
    // Only the last path segment, so a hostile entry name cannot pick a directory.
    const base = entry === "@trailing" ? "trailing.bin" : entry === "@thumbnail" ? "thumbnail.bin" : entry.split(/[\\/]/).pop() || "entry.bin";
    a.download = base.replace(/^\.+/, "_");
    a.click();
    URL.revokeObjectURL(url);
    emit("notify", `Extracted ${out.size} bytes${out.crc_ok === false ? " (CRC mismatch)" : ""}`);
  } catch (err) {
    emit("notify", `Extraction failed: ${err}`);
  }
}

watch(
  () => props.seed,
  (seed) => {
    if (!seed) return;
    exchangeSource.value = seed;
    fileBase64.value = null;
    fileLabel.value = "";
    previewBlob = null;
    clearPreview();
    report.value = null;
    void inspect();
  },
  { immediate: true }
);

onBeforeUnmount(clearPreview);

const sourceLabel = computed(() =>
  exchangeSource.value ? `Exchange: ${exchangeSource.value.label}` : fileLabel.value || "No artifact loaded"
);
const isKdbx = computed(() => !!report.value?.kdbx);
const fmtBytes = (n: number) => (n >= 1048576 ? `${(n / 1048576).toFixed(1)} MiB` : n >= 1024 ? `${(n / 1024).toFixed(1)} KiB` : `${n} B`);
</script>

<template>
  <div class="toolbar" style="flex-wrap: wrap">
    <label class="btn" title="Analyse a local file (it is sent to the local node only)">
      Load file
      <input type="file" style="display: none" @change="loadFile" />
    </label>
    <span class="mono muted">{{ sourceLabel }}</span>
    <label class="check-label"><input v-model="withStrings" type="checkbox" /> Strings</label>
    <span style="flex: 1"></span>
    <button type="button" class="btn btn-primary" :disabled="busy || (!exchangeSource && fileBase64 === null)" @click="inspect">
      {{ busy ? "Analysing…" : "Analyse" }}
    </button>
  </div>
  <div v-if="isKdbx" class="toolbar" style="flex-wrap: wrap" aria-label="KeePass unlock">
    <label class="mono muted">KeePass password
      <input v-model="kdbxPassword" class="input mono" type="password" autocomplete="off" spellcheck="false" />
    </label>
    <label class="btn" title="Optional KeePass key file">
      {{ keyFileName ? `Key file: ${keyFileName}` : "Key file…" }}
      <input type="file" style="display: none" @change="loadKeyFile" />
    </label>
    <button v-if="keyFileName" type="button" class="btn" @click="keyFileBase64 = null; keyFileName = ''">Clear key file</button>
    <label class="check-label" title="Include password values, notes and protected fields in the result">
      <input v-model="revealSecrets" type="checkbox" /> Reveal secrets
    </label>
    <button type="button" class="btn btn-primary" :disabled="busy" @click="inspect">Unlock</button>
  </div>

  <div class="split-h">
    <section class="panel">
      <div class="panel-head">
        <span>Summary</span>
        <button v-if="report" type="button" class="btn" @click="showJson = !showJson">{{ showJson ? "Formatted" : "JSON" }}</button>
      </div>
      <div class="panel-body">
        <p v-if="!report" class="muted">Load a file, or use “Analyse body” on a response in History.</p>
        <pre v-else-if="showJson" class="code-view">{{ JSON.stringify(report, null, 2) }}</pre>
        <div v-else class="form-grid mono" style="font-size: 12px">
          <div><b>{{ report.detected.description }}</b> <span class="muted">({{ report.detected.kind }}, {{ report.detected.mime }})</span></div>
          <div>{{ fmtBytes(report.size) }} · entropy {{ report.entropy_bits_per_byte.toFixed(3) }} bits/byte</div>
          <div class="muted">sha256 {{ report.hashes.sha256 }}<br />sha1 {{ report.hashes.sha1 }}<br />md5 {{ report.hashes.md5 }}</div>
          <div v-for="w in report.warnings" :key="w" class="pill warn">{{ w }}</div>

          <template v-if="report.image">
            <h4>Image</h4>
            <div>{{ report.image.format }} {{ report.image.width ?? "?" }}×{{ report.image.height ?? "?" }} {{ report.image.color ?? "" }}</div>
            <div v-if="report.image.modified">Modified {{ report.image.modified }}</div>
            <div v-for="(t, i) in report.image.text" :key="`t${i}`">{{ t.source }}{{ t.key ? ` ${t.key}` : "" }}: {{ t.value }}</div>
            <template v-for="(e, i) in report.image.exif" :key="`e${i}`">
              <div v-if="e.gps?.coordinates" class="pill err">GPS {{ e.gps.coordinates }}<template v-if="e.gps.altitude_m !== undefined"> · {{ e.gps.altitude_m }} m</template><template v-if="e.gps.timestamp_utc"> · {{ e.gps.timestamp_utc }}</template></div>
              <div v-for="(v, k) in e.summary" :key="k">{{ k }}: {{ v }}</div>
              <details>
                <summary>Exif ({{ e.source }}, {{ e.tags.length }} tags)</summary>
                <div v-for="(tag, j) in e.tags" :key="j">{{ tag.ifd }} {{ tag.name }} = {{ tag.value }}</div>
              </details>
            </template>
            <details v-if="report.image.xmp">
              <summary>XMP ({{ report.image.xmp.length }} bytes)</summary>
              <div v-for="([k, v], j) in report.image.xmp.properties" :key="j">{{ k }}: {{ v }}</div>
            </details>
            <div v-for="(t, i) in report.image.thumbnails" :key="`th${i}`">
              Thumbnail {{ t.source }} {{ fmtBytes(t.length) }}
              <button v-if="t.offset !== undefined" type="button" class="btn" @click="extract('@thumbnail')">Save</button>
            </div>
            <div v-if="report.image.trailing_data" class="pill warn">
              {{ fmtBytes(report.image.trailing_data.length) }} after the image ends at {{ report.image.trailing_data.offset }}: {{ report.image.trailing_data.detected.description }}
              <button type="button" class="btn" @click="extract('@trailing')">Save</button>
            </div>
            <div v-for="w in report.image.warnings" :key="w" class="muted">! {{ w }}</div>
          </template>

          <template v-if="report.archive">
            <h4>{{ report.archive.format }}{{ report.archive.subtype ? ` (${report.archive.subtype})` : "" }}: {{ report.archive.entry_count }} entries, {{ fmtBytes(report.archive.total_uncompressed) }}<template v-if="report.archive.compression_ratio"> · {{ report.archive.compression_ratio }}:1</template></h4>
            <div v-if="report.archive.bomb_suspected" class="pill err">Decompression bomb suspected</div>
            <div v-if="report.archive.comment">Comment: {{ report.archive.comment }}</div>
            <table class="grid">
              <tbody>
                <tr v-for="e in report.archive.entries" :key="e.name">
                  <td style="text-align: right">{{ e.is_dir ? "dir" : fmtBytes(e.size) }}</td>
                  <td>{{ e.name }}<span v-if="e.link_target" class="muted"> → {{ e.link_target }}</span></td>
                  <td>
                    <span v-if="e.unsafe_name" class="pill err">{{ e.unsafe_name }}</span>
                    <span v-if="e.encrypted" class="pill warn">encrypted</span>
                    <span v-if="e.nested_archive" class="pill warn">nested</span>
                    <span v-if="e.detected" class="muted">{{ e.detected }}</span>
                  </td>
                  <td><button v-if="!e.is_dir && !e.link_target && !e.encrypted" type="button" class="btn" @click="extract(e.name)">Save</button></td>
                </tr>
              </tbody>
            </table>
            <div v-if="report.archive.entries_truncated" class="muted">… more entries not listed</div>
            <div v-if="report.archive.trailing_data" class="pill warn">
              {{ fmtBytes(report.archive.trailing_data.length) }} after the archive <button type="button" class="btn" @click="extract('@trailing')">Save</button>
            </div>
            <div v-for="w in report.archive.warnings" :key="w" class="muted">! {{ w }}</div>
          </template>

          <template v-if="report.kdbx">
            <h4>{{ report.kdbx.format }}</h4>
            <div>Cipher {{ report.kdbx.cipher ?? "?" }} · compression {{ report.kdbx.compression ?? "?" }}</div>
            <div v-if="report.kdbx.kdf">
              KDF {{ report.kdbx.kdf.name }}<template v-if="report.kdbx.kdf.rounds"> · {{ report.kdbx.kdf.rounds }} rounds</template><template v-if="report.kdbx.kdf.memory_kib"> · {{ fmtBytes(report.kdbx.kdf.memory_kib * 1024) }}</template><template v-if="report.kdbx.kdf.iterations"> · {{ report.kdbx.kdf.iterations }} iterations</template>
            </div>
            <div v-if="report.kdbx.error" class="pill err">{{ report.kdbx.error }}</div>
            <div v-if="!report.kdbx.unlock_attempted" class="muted">Locked. Enter the password above to list entries.</div>
            <template v-if="report.kdbx.database">
              <div>{{ report.kdbx.database.entries.length }} entries in {{ report.kdbx.database.groups.length }} groups{{ report.kdbx.database.secrets_revealed ? " (secrets revealed)" : "" }}</div>
              <table class="grid">
                <thead><tr><th>Group</th><th>Title</th><th>User</th><th>URL</th><th>Password</th></tr></thead>
                <tbody>
                  <tr v-for="(e, i) in report.kdbx.database.entries" :key="i">
                    <td>{{ e.group }}</td>
                    <td>{{ e.title }}</td>
                    <td>{{ e.username }}</td>
                    <td>{{ e.url }}</td>
                    <td>{{ e.password ?? (e.password_present ? "********" : "") }}<span v-for="f in e.custom_fields" :key="f.name" class="muted"><br />{{ f.name }}: {{ f.value ?? "********" }}</span></td>
                  </tr>
                </tbody>
              </table>
            </template>
          </template>

          <template v-if="report.embedded_signatures.length">
            <h4>Embedded signatures</h4>
            <div v-for="s in report.embedded_signatures" :key="s.offset">@{{ s.offset }} {{ s.description }}</div>
          </template>
        </div>
      </div>
    </section>

    <section class="panel">
      <div class="panel-head"><span>{{ previewUrl ? "Preview" : "Strings" }}</span></div>
      <div class="panel-body">
        <LocalImagePreview v-if="previewUrl" :key="previewUrl" :src="previewUrl" />
        <p v-if="!previewUrl && report?.preview_image?.error" class="muted">Preview unavailable: {{ report.preview_image.error }}</p>
        <pre v-if="report?.strings" class="code-view">{{ report.strings.strings.map((s) => `${s.offset.toString(16).padStart(8, " ")}  ${s.text}`).join("\n") }}{{ report.strings.truncated ? "\n…" : "" }}</pre>
        <p v-else-if="!previewUrl && !report?.preview_image?.error" class="muted">Tick “Strings” to list printable strings.</p>
      </div>
    </section>
  </div>
</template>

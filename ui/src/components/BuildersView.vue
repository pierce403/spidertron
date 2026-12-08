<script setup lang="ts">
import { computed, ref } from "vue";
import { SpidertronClient } from "../api";
import type { BuiltArchive, BuiltMultipart, RawReplaySeed } from "../types";

// Byte-exact upload payloads. The node builds the bytes (POST /api/tools/build/*); nothing is
// sent until the result is opened in Replay.

const props = defineProps<{
  client: SpidertronClient;
}>();

const emit = defineEmits<{
  (e: "notify", msg: string): void;
  (e: "open-in-replay", seed: RawReplaySeed): void;
}>();

type Bytes = { text: string; hex: boolean; fileBase64: string | null; fileLabel: string };
const emptyBytes = (text = ""): Bytes => ({ text, hex: false, fileBase64: null, fileLabel: "" });

interface PartRow { name: string; filename: Bytes; isFile: boolean; contentType: string; headers: string; body: Bytes; twice: boolean }
interface EntryRow { name: Bytes; kind: "file" | "dir" | "symlink"; data: Bytes; target: string; mode: string; mtime: string; method: "" | "stored" | "deflate" }

const mode = ref<"multipart" | "archive">("multipart");

// --- multipart ---
const parts = ref<PartRow[]>([
  { name: "file", filename: emptyBytes("test.txt"), isFile: true, contentType: "text/plain", headers: "", body: emptyBytes("hello"), twice: false },
]);
const boundary = ref("");
const lineEnding = ref<"crlf" | "lf" | "cr">("crlf");
const omitFinal = ref(false);
const wrapRequest = ref(true);
const requestUrl = ref("http://127.0.0.1/upload");
const requestMethod = ref("POST");
const requestHeaders = ref("");
const multipartResult = ref<BuiltMultipart | null>(null);

// --- archive ---
const format = ref<"zip" | "tar" | "tar.gz" | "gzip">("zip");
const defaultMethod = ref<"deflate" | "stored">("deflate");
const defaultMtime = ref("");
const prefix = ref<Bytes>(emptyBytes());
const entries = ref<EntryRow[]>([{ name: emptyBytes("../../example.txt"), kind: "file", data: emptyBytes("content"), target: "", mode: "", mtime: "", method: "" }]);
const archiveResult = ref<BuiltArchive | null>(null);

const busy = ref(false);

function toBase64(bytes: Uint8Array): string {
  let binary = "";
  for (let i = 0; i < bytes.length; i += 0x8000) binary += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  return btoa(binary);
}

function fromBase64(b64: string) {
  return Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));
}

async function loadInto(target: Bytes, event: Event) {
  const input = event.target as HTMLInputElement;
  const file = input.files?.[0];
  input.value = "";
  if (!file) return;
  target.fileBase64 = toBase64(new Uint8Array(await file.arrayBuffer()));
  target.fileLabel = `${file.name} (${file.size} bytes)`;
}

/** The JSON byte value the API takes: file contents, hex, or text. */
function byteValue(b: Bytes): string | { base64: string } | { hex: string } {
  if (b.fileBase64 !== null) return { base64: b.fileBase64 };
  if (b.hex) return { hex: b.text };
  return b.text;
}

function headerLines(text: string): string[] {
  return text.split(/\r?\n/).map((l) => l.trimEnd()).filter((l) => l.length > 0);
}

async function buildMultipart() {
  busy.value = true;
  try {
    const spec: Record<string, unknown> = {
      parts: parts.value.map((p) => ({
        name: p.name,
        ...(p.isFile ? { filename: byteValue(p.filename) } : {}),
        ...(p.contentType ? { content_type: p.contentType } : {}),
        headers: headerLines(p.headers),
        body: byteValue(p.body),
      })),
      line_ending: lineEnding.value,
      omit_final_boundary: omitFinal.value,
      duplicate_parts: parts.value.flatMap((p, i) => (p.twice ? [i + 1] : [])),
    };
    if (boundary.value) spec.boundary = boundary.value;
    if (wrapRequest.value) spec.request = { url: requestUrl.value, method: requestMethod.value, headers: headerLines(requestHeaders.value) };
    multipartResult.value = await props.client.post<BuiltMultipart>("/api/tools/build/multipart", spec);
  } catch (err) {
    emit("notify", `Build failed: ${err}`);
  } finally {
    busy.value = false;
  }
}

async function buildArchive() {
  busy.value = true;
  try {
    const spec: Record<string, unknown> = {
      format: format.value,
      entries: entries.value.map((e) => ({
        name: byteValue(e.name),
        kind: e.kind,
        ...(e.kind === "file" ? { data: byteValue(e.data) } : {}),
        ...(e.kind === "symlink" ? { target: e.target } : {}),
        ...(e.mode ? { mode: e.mode } : {}),
        ...(e.mtime ? { mtime: e.mtime } : {}),
        ...(e.method && format.value === "zip" ? { method: e.method } : {}),
      })),
    };
    if (format.value === "zip") {
      spec.method = defaultMethod.value;
      if (prefix.value.text || prefix.value.fileBase64) spec.prefix = byteValue(prefix.value);
    }
    if (defaultMtime.value) spec.mtime = defaultMtime.value;
    archiveResult.value = await props.client.post<BuiltArchive>("/api/tools/build/archive", spec);
  } catch (err) {
    emit("notify", `Build failed: ${err}`);
  } finally {
    busy.value = false;
  }
}

function download(b64: string, name: string) {
  const url = URL.createObjectURL(new Blob([fromBase64(b64)], { type: "application/octet-stream" }));
  const a = document.createElement("a");
  a.href = url;
  a.download = name;
  a.click();
  URL.revokeObjectURL(url);
}

function openInReplay() {
  const r = multipartResult.value;
  if (!r?.request || !r.raw_request_base64) return;
  emit("open-in-replay", {
    name: `upload ${r.request.target}`.slice(0, 32),
    host: r.request.host,
    port: r.request.port,
    useTls: r.request.use_tls,
    rawBase64: r.raw_request_base64,
  });
}

/** Put the built archive into a new multipart file part. */
function useAsPart() {
  const r = archiveResult.value;
  if (!r) return;
  const ext = r.format === "tar.gz" ? "tar.gz" : r.format === "gzip" ? "gz" : r.format;
  const type = { zip: "application/zip", tar: "application/x-tar", "tar.gz": "application/gzip", gzip: "application/gzip" }[r.format] ?? "application/octet-stream";
  parts.value.push({
    name: "file",
    filename: emptyBytes(`archive.${ext}`),
    isFile: true,
    contentType: type,
    headers: "",
    body: { text: "", hex: false, fileBase64: r.data_base64, fileLabel: `built ${r.format} (${r.length} bytes)` },
    twice: false,
  });
  mode.value = "multipart";
  emit("notify", "Added the archive as a multipart file part");
}

/** Printable preview: text with control and non-ASCII bytes escaped, first 8 KiB. */
function preview(b64: string | undefined): string {
  if (!b64) return "";
  const bytes = fromBase64(b64);
  let out = "";
  const n = Math.min(bytes.length, 8192);
  for (let i = 0; i < n; i++) {
    const c = bytes[i];
    if (c === 0x0a) out += "\\n\n";
    else if (c === 0x0d) out += "\\r";
    else if (c >= 0x20 && c < 0x7f) out += String.fromCharCode(c);
    else out += `\\x${c.toString(16).padStart(2, "0")}`;
  }
  return bytes.length > n ? `${out}\n… ${bytes.length - n} more bytes` : out;
}

const requestPreview = computed(() => preview(multipartResult.value?.raw_request_base64 ?? multipartResult.value?.body_base64));
</script>

<template>
  <div class="toolbar" style="flex-wrap: wrap">
    <button type="button" class="tab-chip" :class="{ active: mode === 'multipart' }" @click="mode = 'multipart'">Multipart upload</button>
    <button type="button" class="tab-chip" :class="{ active: mode === 'archive' }" @click="mode = 'archive'">Archive</button>
    <span class="muted">Names, file names and bytes are written exactly as given; nothing is sent until you open the result in Replay.</span>
  </div>

  <div class="split-h">
    <section class="panel">
      <div class="panel-head"><span>{{ mode === "multipart" ? "Parts" : "Entries" }}</span></div>
      <div class="panel-body mono" style="font-size: 12px">
        <template v-if="mode === 'multipart'">
          <div v-for="(p, i) in parts" :key="i" class="form-grid" style="border-bottom: 1px solid var(--border, #333); padding-bottom: 6px; margin-bottom: 6px">
            <div class="toolbar" style="flex-wrap: wrap">
              <b>Part {{ i + 1 }}</b>
              <label>name <input v-model="p.name" class="input mono" style="width: 120px" /></label>
              <label class="check-label"><input v-model="p.isFile" type="checkbox" /> file</label>
              <template v-if="p.isFile">
                <label>filename <input v-model="p.filename.text" class="input mono" style="width: 200px" /></label>
                <label class="check-label" title="The filename field is hex (for NUL and other raw bytes)"><input v-model="p.filename.hex" type="checkbox" /> hex</label>
              </template>
              <label>type <input v-model="p.contentType" class="input mono" style="width: 150px" placeholder="(none)" /></label>
              <label class="check-label" title="Write this part twice (malformed)"><input v-model="p.twice" type="checkbox" /> ×2</label>
              <button type="button" class="btn" @click="parts.splice(i, 1)">Remove</button>
            </div>
            <textarea v-model="p.headers" class="input mono" rows="1" placeholder="extra part headers, one per line"></textarea>
            <div class="toolbar">
              <label class="btn">
                Body from file
                <input type="file" style="display: none" @change="loadInto(p.body, $event)" />
              </label>
              <template v-if="p.body.fileBase64 !== null">
                <span class="muted">{{ p.body.fileLabel }}</span>
                <button type="button" class="btn" @click="p.body.fileBase64 = null; p.body.fileLabel = ''">Clear</button>
              </template>
              <label v-else class="check-label"><input v-model="p.body.hex" type="checkbox" /> body is hex</label>
            </div>
            <textarea v-if="p.body.fileBase64 === null" v-model="p.body.text" class="input mono" rows="3" placeholder="body"></textarea>
          </div>
          <div class="toolbar" style="flex-wrap: wrap">
            <button type="button" class="btn" @click="parts.push({ name: 'field', filename: emptyBytes(), isFile: false, contentType: '', headers: '', body: emptyBytes(), twice: false })">Add part</button>
            <label>boundary <input v-model="boundary" class="input mono" placeholder="(random)" style="width: 180px" /></label>
            <label>line ending
              <select v-model="lineEnding" class="input">
                <option value="crlf">CRLF</option>
                <option value="lf">LF (malformed)</option>
                <option value="cr">CR (malformed)</option>
              </select>
            </label>
            <label class="check-label"><input v-model="omitFinal" type="checkbox" /> omit final boundary</label>
          </div>
          <div class="toolbar" style="flex-wrap: wrap">
            <label class="check-label"><input v-model="wrapRequest" type="checkbox" /> raw request</label>
            <template v-if="wrapRequest">
              <input v-model="requestMethod" class="input mono" style="width: 70px" />
              <input v-model="requestUrl" class="input mono" style="flex: 1; min-width: 220px" placeholder="http://host:port/path" />
            </template>
          </div>
          <textarea v-if="wrapRequest" v-model="requestHeaders" class="input mono" rows="2" placeholder="extra request headers (Cookie: …), one per line"></textarea>
          <div class="toolbar">
            <span style="flex: 1"></span>
            <button type="button" class="btn btn-primary" :disabled="busy || !parts.length" @click="buildMultipart">{{ busy ? "Building…" : "Build" }}</button>
          </div>
        </template>

        <template v-else>
          <div class="toolbar" style="flex-wrap: wrap">
            <label>format
              <select v-model="format" class="input">
                <option value="zip">ZIP</option>
                <option value="tar">tar</option>
                <option value="tar.gz">tar.gz</option>
                <option value="gzip">gzip (one file)</option>
              </select>
            </label>
            <label v-if="format === 'zip'">method
              <select v-model="defaultMethod" class="input"><option value="deflate">deflate</option><option value="stored">stored</option></select>
            </label>
            <label>mtime <input v-model="defaultMtime" class="input mono" placeholder="1980-01-01T00:00:00Z" style="width: 190px" /></label>
            <template v-if="format === 'zip'">
              <label title="Bytes before the archive, e.g. GIF89a for a polyglot">prefix <input v-model="prefix.text" class="input mono" style="width: 120px" /></label>
              <label class="check-label"><input v-model="prefix.hex" type="checkbox" /> hex</label>
            </template>
          </div>
          <div v-for="(e, i) in entries" :key="i" class="form-grid" style="border-bottom: 1px solid var(--border, #333); padding-bottom: 6px; margin-bottom: 6px">
            <div class="toolbar" style="flex-wrap: wrap">
              <b>{{ i + 1 }}</b>
              <input v-model="e.name.text" class="input mono" style="width: 220px" placeholder="entry name" />
              <label class="check-label"><input v-model="e.name.hex" type="checkbox" /> hex</label>
              <select v-model="e.kind" class="input">
                <option value="file">file</option>
                <option value="dir">dir</option>
                <option value="symlink">symlink</option>
              </select>
              <input v-if="e.kind === 'symlink'" v-model="e.target" class="input mono" style="width: 160px" placeholder="link target" />
              <input v-model="e.mode" class="input mono" style="width: 60px" placeholder="mode" />
              <input v-model="e.mtime" class="input mono" style="width: 170px" placeholder="mtime" />
              <select v-if="format === 'zip' && e.kind === 'file'" v-model="e.method" class="input">
                <option value="">default</option>
                <option value="deflate">deflate</option>
                <option value="stored">stored</option>
              </select>
              <button type="button" class="btn" @click="entries.splice(i, 1)">Remove</button>
            </div>
            <template v-if="e.kind === 'file'">
              <div class="toolbar">
                <label class="btn">
                  Data from file
                  <input type="file" style="display: none" @change="loadInto(e.data, $event)" />
                </label>
                <template v-if="e.data.fileBase64 !== null">
                  <span class="muted">{{ e.data.fileLabel }}</span>
                  <button type="button" class="btn" @click="e.data.fileBase64 = null; e.data.fileLabel = ''">Clear</button>
                </template>
                <label v-else class="check-label"><input v-model="e.data.hex" type="checkbox" /> data is hex</label>
              </div>
              <textarea v-if="e.data.fileBase64 === null" v-model="e.data.text" class="input mono" rows="2" placeholder="content"></textarea>
            </template>
          </div>
          <div class="toolbar">
            <button type="button" class="btn" @click="entries.push({ name: emptyBytes(), kind: 'file', data: emptyBytes(), target: '', mode: '', mtime: '', method: '' })">Add entry</button>
            <span style="flex: 1"></span>
            <button type="button" class="btn btn-primary" :disabled="busy || !entries.length" @click="buildArchive">{{ busy ? "Building…" : "Build" }}</button>
          </div>
        </template>
      </div>
    </section>

    <section class="panel">
      <div class="panel-head"><span>Result</span></div>
      <div class="panel-body mono" style="font-size: 12px">
        <template v-if="mode === 'multipart'">
          <p v-if="!multipartResult" class="muted">Build to see the exact bytes.</p>
          <template v-else>
            <div>Content-Type: {{ multipartResult.content_type }}</div>
            <div class="muted">body {{ multipartResult.body_length }} bytes · sha256 {{ multipartResult.body_sha256 }}</div>
            <div v-for="v in multipartResult.variants" :key="v" class="pill warn">{{ v }}</div>
            <div v-for="w in multipartResult.warnings" :key="w" class="pill warn">{{ w }}</div>
            <table class="grid">
              <thead><tr><th>#</th><th>name</th><th>filename</th><th>bytes</th><th>offset</th></tr></thead>
              <tbody>
                <tr v-for="p in multipartResult.parts" :key="p.index">
                  <td>{{ p.index + 1 }}</td>
                  <td>{{ p.name.text }}</td>
                  <td>{{ p.filename?.text }}<span v-if="p.filename?.hex" class="muted"> (hex {{ p.filename.hex }})</span></td>
                  <td style="text-align: right">{{ p.body_length }}</td>
                  <td style="text-align: right">{{ p.body_offset }}</td>
                </tr>
              </tbody>
            </table>
            <div class="toolbar">
              <button type="button" class="btn" @click="download(multipartResult.body_base64, 'multipart-body.bin')">Save body</button>
              <button v-if="multipartResult.raw_request_base64" type="button" class="btn" @click="download(multipartResult.raw_request_base64, 'upload.http')">Save request</button>
              <button v-if="multipartResult.request" type="button" class="btn btn-primary" title="Open a new Replay session with this exact request" @click="openInReplay">Open in Replay</button>
            </div>
            <pre class="code-view">{{ requestPreview }}</pre>
          </template>
        </template>
        <template v-else>
          <p v-if="!archiveResult" class="muted">Build to see the entries.</p>
          <template v-else>
            <div>{{ archiveResult.format }} · {{ archiveResult.length }} bytes · sha256 {{ archiveResult.sha256 }}</div>
            <div v-for="w in archiveResult.warnings" :key="w" class="pill warn">{{ w }}</div>
            <table class="grid">
              <thead><tr><th>name</th><th>kind</th><th>size</th><th>mode</th><th>mtime</th><th></th></tr></thead>
              <tbody>
                <tr v-for="e in archiveResult.entries" :key="e.index">
                  <td>{{ e.name.text }}<span v-if="e.link_target" class="muted"> → {{ e.link_target.text }}</span></td>
                  <td>{{ e.kind }}{{ e.method ? ` ${e.method}` : "" }}</td>
                  <td style="text-align: right">{{ e.size }}</td>
                  <td>{{ e.mode }}</td>
                  <td>{{ e.mtime }}</td>
                  <td><span v-if="e.unsafe_name" class="pill err">{{ e.unsafe_name }}</span></td>
                </tr>
              </tbody>
            </table>
            <div class="toolbar">
              <button type="button" class="btn" @click="download(archiveResult.data_base64, `built.${archiveResult.format === 'gzip' ? 'gz' : archiveResult.format}`)">Save</button>
              <button type="button" class="btn btn-primary" @click="useAsPart">Use as multipart file part</button>
            </div>
          </template>
        </template>
      </div>
    </section>
  </div>
</template>

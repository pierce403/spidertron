<script setup lang="ts">
import { ref, watch } from "vue";
import { SpidertronClient } from "../api";
import type { RewriteRule, ScopeRule } from "../types";

const props = defineProps<{
  client: SpidertronClient;
  projectId: string;
}>();

const emit = defineEmits<{
  (e: "notify", msg: string): void;
}>();

const scopeRules = ref<ScopeRule[]>([]);
const rewriteRules = ref<RewriteRule[]>([]);

const sType = ref<"include" | "exclude">("include");
const sScheme = ref("");
const sHost = ref("127.0.0.1");
const sPort = ref<number | undefined>(undefined);
const sPath = ref("");
const sRegex = ref(false);

const rName = ref("Custom Header");
const rDir = ref<"request" | "response">("request");
const rTarget = ref<"first_line" | "header" | "body" | "raw">("header");
const rMatch = ref("");
const rReplace = ref("");
const rRegex = ref(false);

async function reload() {
  if (!props.projectId) return;
  const [sc, rw] = await Promise.all([
    props.client.get<ScopeRule[]>(`/api/projects/${props.projectId}/scope`),
    props.client.get<RewriteRule[]>(`/api/projects/${props.projectId}/rewrites`),
  ]);
  scopeRules.value = sc;
  rewriteRules.value = rw;
}

watch(() => props.projectId, reload, { immediate: true });

async function addScope() {
  if (!sHost.value.trim()) return;
  await props.client.post(`/api/projects/${props.projectId}/scope`, {
    rule_type: sType.value,
    scheme: sScheme.value.trim() || null,
    host_pattern: sHost.value.trim(),
    port: sPort.value ? Number(sPort.value) : null,
    path_pattern: sPath.value.trim() || null,
    is_regex: sRegex.value,
    enabled: true,
  });
  emit("notify", "Added scope rule");
  await reload();
}

async function delScope(id: string) {
  await props.client.del(`/api/projects/${props.projectId}/scope/${id}`);
  await reload();
}

async function addRewrite() {
  if (!rMatch.value) return;
  await props.client.post(`/api/projects/${props.projectId}/rewrites`, {
    name: rName.value.trim() || "Rule",
    direction: rDir.value,
    target: rTarget.value,
    match_pattern: rMatch.value,
    replace_value: rReplace.value,
    is_regex: rRegex.value,
    enabled: true,
  });
  rMatch.value = "";
  rReplace.value = "";
  emit("notify", "Added Match/Replace rule");
  await reload();
}

async function delRewrite(id: string) {
  await props.client.del(`/api/projects/${props.projectId}/rewrites/${id}`);
  await reload();
}
</script>

<template>
  <div class="split-h">
    <section class="panel">
      <div class="panel-head">
        <span>Target Scope Rules ({{ scopeRules.length }})</span>
        <span class="muted">Active scanner strictly requires Include scope</span>
      </div>
      <form class="toolbar" style="border-radius: 0; border-inline: 0" @submit.prevent="addScope">
        <select v-model="sType" class="select">
          <option value="include">Include</option>
          <option value="exclude">Exclude</option>
        </select>
        <input v-model="sScheme" class="input mono" placeholder="http/https" style="width: 82px" />
        <input v-model="sHost" class="input mono" placeholder="Host glob/regex" style="flex: 1" />
        <input v-model.number="sPort" type="number" class="input mono" placeholder="Port" style="width: 68px" />
        <input v-model="sPath" class="input mono" placeholder="Path" style="width: 100px" />
        <label class="check-label"><input v-model="sRegex" type="checkbox" /> Regex</label>
        <button type="submit" class="btn btn-primary">Add</button>
      </form>
      <div class="table-wrap">
        <table class="grid">
          <thead>
            <tr>
              <th>Type</th>
              <th>Scheme</th>
              <th>Host</th>
              <th>Port</th>
              <th>Path</th>
              <th>Mode</th>
              <th></th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="r in scopeRules" :key="r.id">
              <td class="mono" :class="r.rule_type === 'include' ? 'status-2xx' : 'sev-high'">
                {{ r.rule_type }}
              </td>
              <td class="mono muted">{{ r.scheme ?? "*" }}</td>
              <td class="mono">{{ r.host_pattern }}</td>
              <td class="mono muted">{{ r.port ?? "*" }}</td>
              <td class="mono muted">{{ r.path_pattern ?? "*" }}</td>
              <td class="mono muted">{{ r.is_regex ? "regex" : "glob" }}</td>
              <td><button type="button" class="btn btn-danger" @click="delScope(r.id)">Del</button></td>
            </tr>
            <tr v-if="!scopeRules.length">
              <td colspan="7" class="empty-state">No scope rules configured for this project.</td>
            </tr>
          </tbody>
        </table>
      </div>
    </section>

    <section class="panel">
      <div class="panel-head">
        <span>Match &amp; Replace Rules ({{ rewriteRules.length }})</span>
        <span class="muted">Applied live on proxied traffic</span>
      </div>
      <form class="toolbar" style="border-radius: 0; border-inline: 0" @submit.prevent="addRewrite">
        <input v-model="rName" class="input" placeholder="Rule name" style="width: 110px" />
        <select v-model="rDir" class="select">
          <option value="request">Request</option>
          <option value="response">Response</option>
        </select>
        <select v-model="rTarget" class="select">
          <option value="header">Header</option>
          <option value="body">Body</option>
          <option value="first_line">First Line</option>
          <option value="raw">Raw</option>
        </select>
        <input v-model="rMatch" class="input mono" placeholder="Match" style="flex: 1" />
        <input v-model="rReplace" class="input mono" placeholder="Replace" style="flex: 1" />
        <label class="check-label"><input v-model="rRegex" type="checkbox" /> Regex</label>
        <button type="submit" class="btn btn-primary">Add</button>
      </form>
      <div class="table-wrap">
        <table class="grid">
          <thead>
            <tr>
              <th>Name</th>
              <th>Dir</th>
              <th>Target</th>
              <th>Match → Replace</th>
              <th></th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="r in rewriteRules" :key="r.id">
              <td>{{ r.name }}</td>
              <td class="mono">{{ r.direction }}</td>
              <td class="mono muted">{{ r.target }}</td>
              <td class="mono">{{ r.match_pattern }} → {{ r.replace_value }}</td>
              <td><button type="button" class="btn btn-danger" @click="delRewrite(r.id)">Del</button></td>
            </tr>
            <tr v-if="!rewriteRules.length">
              <td colspan="5" class="empty-state">No Match &amp; Replace rules configured.</td>
            </tr>
          </tbody>
        </table>
      </div>
    </section>
  </div>
</template>

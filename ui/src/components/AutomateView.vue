<script setup lang="ts">
import { ref, watch } from "vue";
import { SpidertronClient } from "../api";
import type { AttackMode, FuzzJobRecord, FuzzResultRecord, ResourcePoolConfig } from "../types";

const props = defineProps<{
  client: SpidertronClient;
  projectId: string;
  initialTemplate?: { host: string; port: number; useTls: boolean; raw: string } | null;
}>();

const emit = defineEmits<{
  (e: "open-exchange", exchangeId: string): void;
  (e: "notify", msg: string): void;
}>();

const name = ref("Fuzz Job");
const targetHost = ref("127.0.0.1");
const targetPort = ref(80);
const useTls = ref(false);
const attackMode = ref<AttackMode>("sniper");
const templateText = ref("GET /items?id=§1§ HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n");
const payloadSet1 = ref("1\n2\n3\nadmin\ntest");
const payloadSet2 = ref("");
const grepPattern = ref("");
const concurrency = ref(4);
const delayMs = ref(0);
const autoCl = ref(true);
const selectedPoolId = ref("");
const requireInScope = ref(false);
const pools = ref<ResourcePoolConfig[]>([]);

const jobs = ref<FuzzJobRecord[]>([]);
const activeJobId = ref<string | null>(null);
const results = ref<FuzzResultRecord[]>([]);

watch(
  () => props.initialTemplate,
  (tpl) => {
    if (!tpl) return;
    targetHost.value = tpl.host;
    targetPort.value = tpl.port;
    useTls.value = tpl.useTls;
    templateText.value = tpl.raw;
  }
);

async function loadJobs() {
  if (!props.projectId) return;
  const [j, p] = await Promise.all([
    props.client.get<FuzzJobRecord[]>(`/api/projects/${props.projectId}/fuzz`),
    props.client.get<ResourcePoolConfig[]>(`/api/projects/${props.projectId}/pools`).catch(() => []),
  ]);
  jobs.value = j;
  pools.value = p;
  if (!activeJobId.value && jobs.value.length) {
    activeJobId.value = jobs.value[0].id;
  }
  if (activeJobId.value) {
    await loadResults(activeJobId.value);
  }
}

async function loadResults(jid: string) {
  results.value = await props.client.get<FuzzResultRecord[]>(
    `/api/projects/${props.projectId}/fuzz/${jid}/results`
  );
}

watch(() => props.projectId, loadJobs, { immediate: true });
watch(activeJobId, (jid) => {
  if (jid) loadResults(jid);
});

async function launchJob() {
  const sets: string[][] = [
    payloadSet1.value
      .split("\n")
      .map((s) => s.trim())
      .filter(Boolean),
  ];
  const s2 = payloadSet2.value
    .split("\n")
    .map((s) => s.trim())
    .filter(Boolean);
  if (s2.length) sets.push(s2);

  try {
    const job = await props.client.post<FuzzJobRecord>(`/api/projects/${props.projectId}/fuzz`, {
      name: name.value,
      target_host: targetHost.value,
      target_port: Number(targetPort.value),
      use_tls: useTls.value,
      attack_mode: attackMode.value,
      template_text: templateText.value,
      payload_sets: sets,
      grep_pattern: grepPattern.value,
      concurrency: Number(concurrency.value),
      delay_ms: Number(delayMs.value),
      auto_content_length: autoCl.value,
      pool_id: selectedPoolId.value || null,
      require_in_scope: requireInScope.value,
    });
    activeJobId.value = job.id;
    emit("notify", `Started ${job.attack_mode} fuzz job (${job.total_requests} requests)`);
    await loadJobs();
  } catch (err) {
    emit("notify", `Fuzz launch error: ${String(err)}`);
  }
}

async function controlJob(action: "pause" | "resume" | "cancel") {
  if (!activeJobId.value) return;
  try {
    await props.client.post(`/api/projects/${props.projectId}/fuzz/${activeJobId.value}/${action}`, {});
    emit("notify", `Fuzz job ${action}d`);
    await loadJobs();
  } catch (err) {
    emit("notify", String(err));
  }
}

async function resumeFromCheckpoint(allowNonIdempotent = false) {
  if (!activeJobId.value) return;
  try {
    await props.client.post(
      `/api/projects/${props.projectId}/fuzz/${activeJobId.value}/resume-interrupted`,
      { allow_non_idempotent: allowNonIdempotent }
    );
    emit("notify", "Resumed job from durable checkpoint");
    await loadJobs();
  } catch (err) {
    emit("notify", String(err));
  }
}

defineExpose({ reload: loadJobs });
</script>

<template>
  <div class="split-v">
    <section class="panel">
      <div class="panel-head">
        <span>Automate / Fuzzer Setup (wrap payload positions in §markers§)</span>
        <div class="tabs-row">
          <button type="button" class="btn btn-primary" @click="launchJob">Launch Fuzz</button>
          <button type="button" class="btn" @click="controlJob('pause')">Pause</button>
          <button type="button" class="btn" @click="controlJob('resume')">Resume</button>
          <button type="button" class="btn" @click="resumeFromCheckpoint(false)">Resume Checkpoint</button>
          <button type="button" class="btn btn-danger" @click="controlJob('cancel')">Cancel</button>
        </div>
      </div>
      <div class="panel-body split-h">
        <div class="form-grid">
          <div class="form-row">
            <input v-model="name" class="input" placeholder="Job name" style="width: 130px" />
            <input v-model="targetHost" class="input mono" placeholder="Host" style="flex: 1" />
            <input v-model.number="targetPort" type="number" class="input mono" style="width: 72px" />
            <label class="check-label"><input v-model="useTls" type="checkbox" /> TLS</label>
          </div>
          <div class="form-row">
            <select v-model="attackMode" class="select">
              <option value="sniper">Sniper</option>
              <option value="battering_ram">Battering Ram</option>
              <option value="pitchfork">Pitchfork</option>
              <option value="cluster_bomb">Cluster Bomb</option>
            </select>
            <input v-model="grepPattern" class="input mono" placeholder="Grep regex..." style="flex: 1" />
            <label class="check-label">Conc <input v-model.number="concurrency" type="number" class="input mono" style="width: 52px" /></label>
            <label class="check-label">Delay ms <input v-model.number="delayMs" type="number" class="input mono" style="width: 64px" /></label>
            <select v-model="selectedPoolId" class="select mono" title="Shared resource pool">
              <option value="">Pool: auto</option>
              <option v-for="p in pools" :key="p.id" :value="p.id">Pool: {{ p.name || p.id }}</option>
            </select>
            <label class="check-label"><input v-model="requireInScope" type="checkbox" /> Scope-only</label>
          </div>
          <textarea v-model="templateText" class="textarea mono" rows="6"></textarea>
        </div>
        <div class="split-h">
          <div class="form-grid">
            <span class="muted mono">Payload Set 1 (one per line)</span>
            <textarea v-model="payloadSet1" class="textarea mono" rows="8"></textarea>
          </div>
          <div class="form-grid">
            <span class="muted mono">Payload Set 2 (Pitchfork / Cluster Bomb)</span>
            <textarea v-model="payloadSet2" class="textarea mono" rows="8"></textarea>
          </div>
        </div>
      </div>
    </section>

    <section class="panel">
      <div class="panel-head">
        <span>Jobs &amp; Results</span>
        <div class="tabs-row">
          <select v-model="activeJobId" class="select mono">
            <option v-for="j in jobs" :key="j.id" :value="j.id">
              {{ j.name }} [{{ j.status }} {{ j.completed_requests }}/{{ j.total_requests }}] · {{ j.actor_name }}
            </option>
          </select>
          <button type="button" class="btn" @click="loadJobs">Refresh</button>
        </div>
      </div>
      <div class="table-wrap">
        <table class="grid">
          <thead>
            <tr>
              <th>Iter</th>
              <th>Payloads</th>
              <th>Status</th>
              <th>Bytes</th>
              <th>Words</th>
              <th>Lines</th>
              <th>ms</th>
              <th>Grep</th>
            </tr>
          </thead>
          <tbody>
            <tr
              v-for="r in results"
              :key="r.id"
              @click="r.exchange_id && emit('open-exchange', r.exchange_id)"
            >
              <td class="mono muted">#{{ r.iteration }}</td>
              <td class="mono">{{ r.payloads.join(" | ") }}</td>
              <td class="mono">{{ r.status_code ?? "ERR" }}</td>
              <td class="mono">{{ r.resp_len }}</td>
              <td class="mono muted">{{ r.word_count }}</td>
              <td class="mono muted">{{ r.line_count }}</td>
              <td class="mono muted">{{ r.duration_ms }}</td>
              <td class="mono" :class="r.grep_matched ? 'status-2xx' : 'muted'">
                {{ r.grep_matched ? "MATCH" : "-" }}
              </td>
            </tr>
            <tr v-if="!results.length">
              <td colspan="8" class="empty-state">No fuzz results yet.</td>
            </tr>
          </tbody>
        </table>
      </div>
    </section>
  </div>
</template>

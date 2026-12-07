<script setup lang="ts">
import { computed, ref, watch } from "vue";
import { formatTime, SpidertronClient } from "../api";
import type { ApiTokenView, PairingPolicy, PairingRequestView } from "../types";

const props = defineProps<{
  client: SpidertronClient;
  requests: PairingRequestView[];
  policy: PairingPolicy | null;
  /** Bumped by the parent whenever a pairing request changes, so credentials reload. */
  refreshTick: number;
}>();

const emit = defineEmits<{
  (e: "approve", id: string, role: string): void;
  (e: "reject", id: string): void;
  (e: "set-policy", policy: PairingPolicy): void;
  (e: "notify", msg: string): void;
}>();

const tokens = ref<ApiTokenView[]>([]);
const tokensError = ref("");
// Role chosen per pending request; empty means "what the policy allows".
const roleChoice = ref<Record<string, string>>({});
watch(
  () => props.requests,
  (requests) => {
    for (const r of requests) if (roleChoice.value[r.id] === undefined) roleChoice.value[r.id] = "";
  },
  { immediate: true }
);

function formatDateTime(ms: number): string {
  return new Date(ms).toLocaleString();
}

const pending = computed(() => props.requests.filter((r) => r.status === "pending"));
const resolved = computed(() => props.requests.filter((r) => r.status !== "pending"));

const draft = ref<PairingPolicy>({ mode: "ask", role: "request_gen", token_lifetime_secs: 86400 });
watch(
  () => props.policy,
  (p) => {
    if (p) draft.value = { ...p };
  },
  { immediate: true }
);
const policyChanged = computed(
  () =>
    !!props.policy &&
    (props.policy.mode !== draft.value.mode ||
      props.policy.role !== draft.value.role ||
      props.policy.token_lifetime_secs !== draft.value.token_lifetime_secs)
);

const LIFETIMES = [
  { secs: 3600, label: "1 hour" },
  { secs: 28800, label: "8 hours" },
  { secs: 86400, label: "24 hours" },
  { secs: 604800, label: "7 days" },
  { secs: 2592000, label: "30 days" },
];
const lifetimeOptions = computed(() =>
  LIFETIMES.some((l) => l.secs === draft.value.token_lifetime_secs)
    ? LIFETIMES
    : [...LIFETIMES, { secs: draft.value.token_lifetime_secs, label: `${draft.value.token_lifetime_secs} s` }]
);

async function loadTokens() {
  try {
    tokens.value = await props.client.get<ApiTokenView[]>("/api/tokens");
    tokensError.value = "";
  } catch (err) {
    tokensError.value = String(err);
  }
}
watch(() => props.refreshTick, loadTokens, { immediate: true });

async function revoke(t: ApiTokenView) {
  try {
    await props.client.post(`/api/tokens/${t.id}/revoke`);
    emit("notify", `Revoked credential for '${t.principal}'`);
    await loadTokens();
  } catch (err) {
    emit("notify", `Revoke failed: ${String(err)}`);
  }
}

function tokenState(t: ApiTokenView): string {
  if (t.revoked) return "revoked";
  if (t.expires_at_ms && t.expires_at_ms <= Date.now()) return "expired";
  return "active";
}

function savePolicy() {
  emit("set-policy", { ...draft.value });
}
</script>

<template>
  <div class="split-h">
    <section class="panel">
      <div class="panel-head">
        <span>Pairing requests ({{ pending.length }} waiting)</span>
        <span class="muted mono">spidertron pair --name &lt;name&gt;</span>
      </div>
      <ul class="pairing-list" aria-label="Pairing requests waiting for a decision">
        <li v-for="r in pending" :key="r.id" class="pairing-card">
          <div>
            <strong>{{ r.agent_name }}</strong>
            <span class="muted"> asks for {{ r.requested_role }}<template v-if="r.remote_addr"> from {{ r.remote_addr }}</template>, waits until {{ formatTime(r.expires_at_ms) }}</span>
          </div>
          <div class="mono pairing-code">{{ r.pairing_code }}</div>
          <div class="pairing-alert-actions">
            <select v-model="roleChoice[r.id]" class="select" :aria-label="`Role to grant ${r.agent_name}`">
              <option value="">grant policy role</option>
              <option value="read_only">grant read_only</option>
              <option value="request_gen">grant request_gen</option>
            </select>
            <button type="button" class="btn btn-mint" @click="emit('approve', r.id, roleChoice[r.id] || '')">Approve</button>
            <button type="button" class="btn btn-danger" @click="emit('reject', r.id)">Reject</button>
          </div>
        </li>
        <li v-if="!pending.length" class="empty-state">No agent is waiting. Approve only when the code here matches the code the agent shows you.</li>
      </ul>

      <div class="panel-head">
        <span>New pairing requests</span>
      </div>
      <form class="toolbar" style="border-radius: 0; border-inline: 0; flex-wrap: wrap" @submit.prevent="savePolicy">
        <label class="check"><input v-model="draft.mode" type="radio" value="ask" /> Ask me</label>
        <label class="check"><input v-model="draft.mode" type="radio" value="auto_approve" /> Auto approve</label>
        <label class="check"><input v-model="draft.mode" type="radio" value="auto_reject" /> Auto reject</label>
        <select v-model="draft.role" class="select" aria-label="Most a paired agent can be granted">
          <option value="request_gen">up to request_gen</option>
          <option value="read_only">read_only only</option>
        </select>
        <select v-model.number="draft.token_lifetime_secs" class="select" aria-label="Token lifetime">
          <option v-for="l in lifetimeOptions" :key="l.secs" :value="l.secs">valid {{ l.label }}</option>
        </select>
        <button type="submit" class="btn btn-primary" :disabled="!policyChanged">Save</button>
      </form>
      <div v-if="draft.mode === 'auto_approve'" class="panel-body">
        <span class="pill warn">Auto approve</span>
        Any program that can reach this node's control port gets a token for the active project without you seeing it first.
      </div>

      <div class="panel-head">
        <span>Decided ({{ resolved.length }})</span>
        <span class="muted">Kept until the node restarts</span>
      </div>
      <div class="table-wrap">
        <table class="grid" aria-label="Decided pairing requests">
          <thead>
            <tr><th>Agent</th><th>Outcome</th><th>By</th><th>Granted</th><th>Token</th><th>Pairing code</th></tr>
          </thead>
          <tbody>
            <tr v-for="r in resolved" :key="r.id">
              <td>{{ r.agent_name }}</td>
              <td><span class="pill mono" :class="r.status === 'approved' ? 'ok' : r.status === 'rejected' ? 'err' : 'warn'">{{ r.status }}</span></td>
              <td class="mono">{{ r.decided_by || "-" }}</td>
              <td class="mono">{{ r.granted_role || "-" }}</td>
              <td class="mono muted">{{ r.status === "approved" ? (r.collected ? "collected" : "not collected yet") : "-" }}</td>
              <td class="mono muted">{{ r.pairing_code }}</td>
            </tr>
            <tr v-if="!resolved.length"><td colspan="6" class="empty-state">Nothing decided yet.</td></tr>
          </tbody>
        </table>
      </div>
    </section>

    <section class="panel">
      <div class="panel-head">
        <span>Credentials ({{ tokens.length }})</span>
        <button type="button" class="btn" @click="loadTokens">Refresh</button>
      </div>
      <div v-if="tokensError" class="panel-body muted">Could not list credentials: {{ tokensError }}</div>
      <div class="table-wrap">
        <table class="grid" aria-label="Issued credentials">
          <thead>
            <tr><th>Principal</th><th>State</th><th></th><th>Role</th><th>Projects</th><th>Expires</th><th>Name</th></tr>
          </thead>
          <tbody>
            <tr v-for="t in tokens" :key="t.id">
              <td><strong>{{ t.principal }}</strong></td>
              <td><span class="pill mono" :class="tokenState(t) === 'active' ? 'ok' : 'warn'">{{ tokenState(t) }}</span></td>
              <td>
                <button v-if="tokenState(t) === 'active'" type="button" class="btn btn-danger" @click="revoke(t)">Revoke</button>
              </td>
              <td class="mono">{{ t.role }}</td>
              <td class="mono muted">{{ t.project_ids.length ? t.project_ids.map((p) => p.slice(0, 8)).join(", ") : "all" }}</td>
              <td class="mono muted">{{ t.expires_at_ms ? formatDateTime(t.expires_at_ms) : "never" }}</td>
              <td class="mono muted">{{ t.name }}</td>
            </tr>
            <tr v-if="!tokens.length && !tokensError"><td colspan="7" class="empty-state">No credential has been issued.</td></tr>
          </tbody>
        </table>
      </div>
    </section>
  </div>
</template>

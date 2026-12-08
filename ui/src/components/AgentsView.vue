<script setup lang="ts">
import { computed, ref, watch } from "vue";
import { formatTime, SpidertronClient } from "../api";
import { basisDescription, basisLabel, basisVerified } from "../attribution";
import type {
  AgentActivity,
  AgentsOverview,
  ApiTokenView,
  MintedAgentCredential,
  PairedAgent,
  PairingPolicy,
  PairingRequestView,
} from "../types";

const props = defineProps<{
  client: SpidertronClient;
  requests: PairingRequestView[];
  policy: PairingPolicy | null;
  /** Bumped by the parent whenever a pairing request changes, so agents reload. */
  refreshTick: number;
}>();

const emit = defineEmits<{
  (e: "approve", id: string, role: string): void;
  (e: "reject", id: string): void;
  (e: "set-policy", policy: PairingPolicy): void;
  (e: "notify", msg: string): void;
}>();

const overview = ref<AgentsOverview | null>(null);
const tokens = ref<ApiTokenView[]>([]);
const loadError = ref("");
const selected = ref("");
const activity = ref<AgentActivity | null>(null);
const activityError = ref("");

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

function ago(ms?: number | null): string {
  if (!ms) return "not since the node started";
  const secs = Math.max(0, Math.round((Date.now() - ms) / 1000));
  if (secs < 60) return `${secs} s ago`;
  if (secs < 3600) return `${Math.round(secs / 60)} min ago`;
  return formatDateTime(ms);
}

const projectName = (id?: string | null): string =>
  overview.value?.projects.find((p) => p.id === id)?.name ?? (id ? id.slice(0, 8) : "-");
const projectNames = (ids?: string[]): string => (ids?.length ? ids.map((id) => projectName(id)).join(", ") : "-");

const pending = computed(() => props.requests.filter((r) => r.status === "pending"));
const resolved = computed(() => props.requests.filter((r) => r.status !== "pending"));
const otherTokens = computed(() => tokens.value.filter((t) => !t.name.startsWith("paired:")));

// The lifetime select works on strings; "0" stands for no expiry.
const draft = ref<{ mode: PairingPolicy["mode"]; role: PairingPolicy["role"]; lifetime: string }>({
  mode: "ask",
  role: "request_gen",
  lifetime: "0",
});
watch(
  () => props.policy,
  (p) => {
    if (p) draft.value = { mode: p.mode, role: p.role, lifetime: String(p.token_lifetime_secs ?? 0) };
  },
  { immediate: true }
);
const policyChanged = computed(
  () =>
    !!props.policy &&
    (props.policy.mode !== draft.value.mode ||
      props.policy.role !== draft.value.role ||
      String(props.policy.token_lifetime_secs ?? 0) !== draft.value.lifetime)
);

const LIFETIMES = [
  { secs: "0", label: "tokens never expire" },
  { secs: "3600", label: "tokens valid 1 hour" },
  { secs: "28800", label: "tokens valid 8 hours" },
  { secs: "86400", label: "tokens valid 24 hours" },
  { secs: "604800", label: "tokens valid 7 days" },
  { secs: "2592000", label: "tokens valid 30 days" },
];
const lifetimeOptions = computed(() =>
  LIFETIMES.some((l) => l.secs === draft.value.lifetime)
    ? LIFETIMES
    : [...LIFETIMES, { secs: draft.value.lifetime, label: `tokens valid ${draft.value.lifetime} s` }]
);

function fullPolicy(change: Partial<PairingPolicy>): PairingPolicy {
  const secs = Number(draft.value.lifetime);
  return {
    mode: draft.value.mode,
    role: draft.value.role,
    token_lifetime_secs: secs > 0 ? secs : null,
    auto_approve_project_ids: props.policy?.auto_approve_project_ids ?? [],
    ...change,
  };
}

function savePolicy() {
  emit("set-policy", fullPolicy({}));
}

const autoApproved = (id: string) => !!props.policy?.auto_approve_project_ids?.includes(id);
function toggleAutoApprove(id: string, on: boolean) {
  const current = props.policy?.auto_approve_project_ids ?? [];
  const next = on ? [...current.filter((p) => p !== id), id] : current.filter((p) => p !== id);
  // Only the list changes here; unsaved edits in the form above are not applied.
  emit("set-policy", {
    mode: props.policy?.mode ?? "ask",
    role: props.policy?.role ?? "request_gen",
    token_lifetime_secs: props.policy?.token_lifetime_secs ?? null,
    auto_approve_project_ids: next,
  });
}

const confined = (id: string) => !!overview.value?.scope_enforced_project_ids.includes(id);
async function toggleConfined(id: string, on: boolean) {
  try {
    await props.client.put("/api/agents/scope", { project_id: id, enforced: on });
    emit("notify", on ? `Agents are confined to the scope of '${projectName(id)}'` : `Agents are no longer confined in '${projectName(id)}'`);
  } catch (err) {
    emit("notify", `Could not change agent confinement: ${String(err)}`);
  }
  await load();
}

async function load() {
  try {
    const [agents, issued] = await Promise.all([
      props.client.get<AgentsOverview>("/api/agents"),
      props.client.get<ApiTokenView[]>("/api/tokens"),
    ]);
    overview.value = agents;
    tokens.value = issued;
    loadError.value = "";
  } catch (err) {
    loadError.value = String(err);
  }
  if (selected.value) await loadActivity();
}
watch(() => props.refreshTick, load, { immediate: true });

async function loadActivity() {
  if (!selected.value) return;
  try {
    activity.value = await props.client.get<AgentActivity>(`/api/agents/${encodeURIComponent(selected.value)}/activity?limit=30`);
    activityError.value = "";
  } catch (err) {
    activityError.value = String(err);
  }
}

function openAgent(agent: PairedAgent) {
  selected.value = selected.value === agent.name ? "" : agent.name;
  activity.value = null;
  void loadActivity();
}

async function revoke(id: string, who: string) {
  try {
    await props.client.post(`/api/tokens/${id}/revoke`);
    emit("notify", `Revoked credential for '${who}'`);
  } catch (err) {
    emit("notify", `Revoke failed: ${String(err)}`);
  }
  await load();
}

async function removeProject(agent: PairedAgent, projectId: string) {
  try {
    await props.client.post(`/api/agents/${agent.token_id}/projects/${projectId}/remove`);
    emit("notify", `'${agent.name}' no longer has access to '${projectName(projectId)}'`);
  } catch (err) {
    emit("notify", `Could not remove the project: ${String(err)}`);
  }
  await load();
}

const selectedAgents = computed(() => overview.value?.agents.filter((a) => a.name === selected.value) ?? []);

function tokenState(t: ApiTokenView): string {
  if (t.revoked) return "revoked";
  if (t.expires_at_ms && t.expires_at_ms <= Date.now()) return "expired";
  return "active";
}

// --- Operator-made agent credentials ---
// Same naming and rules as a paired credential; the token is shown once, here.
const MINT_LIFETIMES = [
  { secs: 3600, label: "1 hour" },
  { secs: 28800, label: "8 hours" },
  { secs: 86400, label: "24 hours" },
  { secs: 604800, label: "7 days" },
  { secs: 0, label: "no expiry" },
];
const mintForm = ref({ name: "", role: "request_gen", projectIds: [] as string[], lifetime: 86400 });
const minting = ref(false);
const mintError = ref("");
const minted = ref<MintedAgentCredential | null>(null);
const showMinted = ref(false);
watch(
  () => overview.value?.active_project_id,
  (id) => {
    if (id && !mintForm.value.projectIds.length) mintForm.value.projectIds = [id];
  },
  { immediate: true }
);
function toggleMintProject(id: string, on: boolean) {
  const rest = mintForm.value.projectIds.filter((p) => p !== id);
  mintForm.value.projectIds = on ? [...rest, id] : rest;
}

async function mintCredential() {
  minting.value = true;
  mintError.value = "";
  try {
    minted.value = await props.client.post<MintedAgentCredential>("/api/agents", {
      name: mintForm.value.name.trim(),
      role: mintForm.value.role,
      projects: mintForm.value.projectIds,
      expires_in_secs: mintForm.value.lifetime,
    });
    showMinted.value = false;
    emit("notify", `Created a credential for '${minted.value.name}'; copy it now, it is shown once`);
    mintForm.value.name = "";
  } catch (err) {
    mintError.value = String(err);
  } finally {
    minting.value = false;
  }
  await load();
}

const mintedEnv = computed(() => {
  const m = minted.value;
  if (!m) return "";
  return [
    `SPIDERTRON_API_URL=${props.client.settings.apiUrl}`,
    `SPIDERTRON_TOKEN=${m.token}`,
    `SPIDERTRON_PROJECT=${m.project_ids[0] ?? ""}`,
  ].join("\n");
});
const mintedRevokeCommand = computed(() => (minted.value ? `spidertron tokens revoke ${minted.value.token_id}` : ""));

async function copyMinted(text: string, what: string) {
  try {
    await navigator.clipboard.writeText(text);
    emit("notify", `Copied ${what}`);
  } catch {
    showMinted.value = true;
    emit("notify", `Could not reach the clipboard; ${what} is shown so you can select it`);
  }
}

async function revokeMinted() {
  const m = minted.value;
  if (!m) return;
  await revoke(m.token_id, m.name);
  minted.value = null;
}

// The operator's own bearer token, for use with the CLI.
const operatorToken = computed(() => props.client.settings.token || "");
const showToken = ref(false);
const cliCommand = computed(
  () => `spidertron --api-url ${props.client.settings.apiUrl} --token ${operatorToken.value} pairing list`
);
async function copy(text: string, what: string) {
  try {
    await navigator.clipboard.writeText(text);
    emit("notify", `Copied ${what}`);
  } catch {
    // Clipboard access can be refused; revealing the field lets the operator select it.
    showToken.value = true;
    emit("notify", `Could not reach the clipboard; ${what} is shown so you can select it`);
  }
}
</script>

<template>
  <div class="split-h">
    <section class="panel agents-column">
      <div class="panel-head">
        <span>Access requests ({{ pending.length }} waiting)</span>
        <span class="muted mono">spidertron pair --name &lt;name&gt;</span>
      </div>
      <ul class="pairing-list" aria-label="Access requests waiting for a decision">
        <li v-for="r in pending" :key="r.id" class="pairing-card">
          <div>
            <strong>{{ r.agent_name }}</strong>
            <span class="muted">
              <template v-if="r.existing_token_id"> already paired, asks for more projects</template>
              <template v-else> asks to pair as {{ r.requested_role }}</template>
              <template v-if="r.remote_addr"> from {{ r.remote_addr }}</template>, waits until {{ formatTime(r.expires_at_ms) }}
            </span>
          </div>
          <div>Projects: <strong>{{ projectNames(r.project_ids) }}</strong></div>
          <div class="mono pairing-code">{{ r.pairing_code }}</div>
          <div class="pairing-alert-actions">
            <select v-if="!r.existing_token_id" v-model="roleChoice[r.id]" class="select" :aria-label="`Role to grant ${r.agent_name}`">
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
        <span>New requests</span>
      </div>
      <form class="toolbar" style="border-radius: 0; border-inline: 0; flex-wrap: wrap" @submit.prevent="savePolicy">
        <label class="check"><input v-model="draft.mode" type="radio" value="ask" /> Ask me</label>
        <label class="check"><input v-model="draft.mode" type="radio" value="auto_approve" /> Auto approve</label>
        <label class="check"><input v-model="draft.mode" type="radio" value="auto_reject" /> Auto reject</label>
        <select v-model="draft.role" class="select" aria-label="Most a paired agent can be granted">
          <option value="request_gen">up to request_gen</option>
          <option value="read_only">read_only only</option>
        </select>
        <select v-model="draft.lifetime" class="select" aria-label="Token lifetime">
          <option v-for="l in lifetimeOptions" :key="l.secs" :value="l.secs">{{ l.label }}</option>
        </select>
        <button type="submit" class="btn btn-primary" :disabled="!policyChanged">Save</button>
      </form>
      <div v-if="draft.mode === 'auto_approve'" class="panel-body">
        <span class="pill warn">Auto approve</span>
        Any program that can reach this node's control port gets a token for any project it names, without you seeing it first.
      </div>

      <div class="panel-head">
        <span>Projects</span>
        <span class="muted">Per-project rules for agents</span>
      </div>
      <div class="table-wrap">
        <table class="grid" aria-label="Per-project rules for agents">
          <thead>
            <tr><th>Project</th><th>Approve access without asking</th><th>Confine agents to scope</th></tr>
          </thead>
          <tbody>
            <tr v-for="p in overview?.projects ?? []" :key="p.id">
              <td>
                <strong>{{ p.name }}</strong>
                <span v-if="p.id === overview?.active_project_id" class="muted"> (active)</span>
              </td>
              <td>
                <label class="check">
                  <input
                    type="checkbox"
                    :checked="autoApproved(p.id)"
                    :disabled="policy?.mode !== 'ask'"
                    :aria-label="`Approve access to ${p.name} without asking`"
                    @change="toggleAutoApprove(p.id, ($event.target as HTMLInputElement).checked)"
                  />
                  {{ policy?.mode === "ask" ? (autoApproved(p.id) ? "automatic" : "ask me") : "set by the mode above" }}
                </label>
              </td>
              <td>
                <label class="check">
                  <input
                    type="checkbox"
                    :checked="confined(p.id)"
                    :aria-label="`Confine agents to the scope of ${p.name}`"
                    @change="toggleConfined(p.id, ($event.target as HTMLInputElement).checked)"
                  />
                  {{ confined(p.id) ? "in scope only" : "not confined" }}
                </label>
              </td>
            </tr>
            <tr v-if="!overview?.projects.length"><td colspan="3" class="empty-state">{{ loadError || "No project." }}</td></tr>
          </tbody>
        </table>
      </div>
      <div class="panel-body muted">
        A confined agent's requests outside the project's Include rules are recorded and not sent. With no Include rule it can send nothing.
      </div>

      <div class="panel-head">
        <span>Decided ({{ resolved.length }})</span>
        <span class="muted">Kept until the node restarts</span>
      </div>
      <div class="table-wrap">
        <table class="grid" aria-label="Decided access requests">
          <thead>
            <tr><th>Agent</th><th>Outcome</th><th>By</th><th>Projects</th><th>Token</th><th>Pairing code</th></tr>
          </thead>
          <tbody>
            <tr v-for="r in resolved" :key="r.id">
              <td>{{ r.agent_name }}</td>
              <td><span class="pill mono" :class="r.status === 'approved' ? 'ok' : r.status === 'rejected' ? 'err' : 'warn'">{{ r.status }}</span></td>
              <td class="mono">{{ r.decided_by || "-" }}</td>
              <td>{{ projectNames(r.project_ids) }}</td>
              <td class="mono muted">
                {{ r.status !== "approved" ? "-" : r.existing_token_id ? "existing token" : r.collected ? "collected" : "not collected yet" }}
              </td>
              <td class="mono muted">{{ r.pairing_code }}</td>
            </tr>
            <tr v-if="!resolved.length"><td colspan="6" class="empty-state">Nothing decided yet.</td></tr>
          </tbody>
        </table>
      </div>
    </section>

    <section class="panel agents-column">
      <div class="panel-head">
        <span>Create agent credential</span>
        <span class="muted">Without a pairing request; works exactly like a paired one</span>
      </div>
      <form class="toolbar" style="border-radius: 0; border-inline: 0; flex-wrap: wrap" aria-label="Create agent credential" @submit.prevent="mintCredential">
        <input
          v-model="mintForm.name"
          class="input"
          style="flex: 1; min-width: 140px"
          required
          maxlength="64"
          placeholder="Agent name, e.g. daybreak"
          aria-label="Agent name"
        />
        <select v-model="mintForm.role" class="select" aria-label="Role of the agent credential">
          <option value="request_gen">request_gen</option>
          <option value="read_only">read_only</option>
        </select>
        <select v-model.number="mintForm.lifetime" class="select" aria-label="Lifetime of the agent credential">
          <option v-for="l in MINT_LIFETIMES" :key="l.secs" :value="l.secs">{{ l.label }}</option>
        </select>
        <button type="submit" class="btn btn-primary" :disabled="minting || !mintForm.name.trim() || !mintForm.projectIds.length">Create</button>
      </form>
      <div class="panel-body" role="group" aria-label="Projects of the agent credential">
        <span class="muted">Projects: </span>
        <label v-for="p in overview?.projects ?? []" :key="p.id" class="check" style="margin-right: 10px">
          <input
            type="checkbox"
            :checked="mintForm.projectIds.includes(p.id)"
            @change="toggleMintProject(p.id, ($event.target as HTMLInputElement).checked)"
          />
          {{ p.name }}<span v-if="p.id === overview?.active_project_id" class="muted"> (active)</span>
        </label>
        <div v-if="mintError" class="muted">Could not create the credential: {{ mintError }}</div>
      </div>
      <div v-if="minted" class="panel-body pairing-card" aria-live="polite">
        <div>
          <strong>{{ minted.name }}</strong>
          <span class="muted">
            {{ minted.role }} in {{ projectNames(minted.project_ids) }},
            {{ minted.expires_at_ms ? `valid until ${formatDateTime(minted.expires_at_ms)}` : "does not expire" }}.
            Shown once: copy it now.
          </span>
        </div>
        <div class="pairing-alert-actions">
          <input
            class="input mono"
            style="flex: 1; min-width: 180px"
            readonly
            aria-label="New agent token"
            :type="showMinted ? 'text' : 'password'"
            :value="minted.token"
            @focus="($event.target as HTMLInputElement).select()"
          />
          <button type="button" class="btn" @click="showMinted = !showMinted">{{ showMinted ? "Hide" : "Show" }}</button>
          <button type="button" class="btn btn-primary" @click="copyMinted(minted.token, 'the agent token')">Copy token</button>
        </div>
        <pre class="mono" style="margin: 0; white-space: pre-wrap; overflow-wrap: anywhere">{{ showMinted ? mintedEnv : mintedEnv.replace(minted.token, "•".repeat(12)) }}</pre>
        <div class="pairing-alert-actions">
          <button type="button" class="btn" @click="copyMinted(mintedEnv, 'the environment lines')">Copy environment lines</button>
          <span v-if="minted.proxy_addr" class="muted">Proxy for its HTTP traffic: <span class="mono">{{ minted.proxy_addr }}</span></span>
        </div>
        <div class="pairing-alert-actions">
          <span class="mono muted">{{ mintedRevokeCommand }}</span>
          <button type="button" class="btn" @click="copyMinted(mintedRevokeCommand, 'the revoke command')">Copy</button>
          <button type="button" class="btn btn-danger" @click="revokeMinted">Revoke now</button>
          <button type="button" class="btn" @click="minted = null">Done</button>
        </div>
      </div>

      <div class="panel-head">
        <span>Operator token</span>
        <span class="muted">Full access; for your own CLI use</span>
      </div>
      <div class="toolbar" style="border-radius: 0; border-inline: 0; flex-wrap: wrap">
        <template v-if="operatorToken">
          <input
            class="input mono"
            style="flex: 1; min-width: 180px"
            readonly
            aria-label="Operator bearer token"
            :type="showToken ? 'text' : 'password'"
            :value="operatorToken"
            @focus="($event.target as HTMLInputElement).select()"
          />
          <button type="button" class="btn" @click="showToken = !showToken">{{ showToken ? "Hide" : "Show" }}</button>
          <button type="button" class="btn btn-primary" @click="copy(operatorToken, 'the operator token')">Copy token</button>
          <button type="button" class="btn" @click="copy(cliCommand, 'a CLI command with the token')">Copy CLI command</button>
        </template>
        <span v-else class="muted">This client connects without a token, so there is none to copy.</span>
      </div>

      <div class="panel-head">
        <span>Agents ({{ overview?.agents.length ?? 0 }})</span>
        <button type="button" class="btn" @click="load">Refresh</button>
      </div>
      <div v-if="loadError" class="panel-body muted">Could not list agents: {{ loadError }}</div>
      <div class="table-wrap">
        <table class="grid" aria-label="Paired agents">
          <thead>
            <tr><th>Agent</th><th>State</th><th>Working in</th><th>Last seen</th><th>Projects</th><th>Role</th><th>Expires</th></tr>
          </thead>
          <tbody>
            <tr v-for="a in overview?.agents ?? []" :key="a.token_id" :class="{ selected: a.name === selected }">
              <td><button type="button" class="btn" :aria-expanded="a.name === selected" @click="openAgent(a)">{{ a.name }}</button></td>
              <td><span class="pill mono" :class="a.state === 'active' ? 'ok' : 'warn'">{{ a.state }}</span></td>
              <td>{{ a.last_project_id ? projectName(a.last_project_id) : "-" }}</td>
              <td class="muted">{{ ago(a.last_seen_ms) }}</td>
              <td>{{ projectNames(a.project_ids) }}</td>
              <td class="mono">{{ a.role }}</td>
              <td class="mono muted">{{ a.expires_at_ms ? formatDateTime(a.expires_at_ms) : "never" }}</td>
            </tr>
            <tr v-if="!overview?.agents.length && !loadError"><td colspan="7" class="empty-state">No agent has paired yet.</td></tr>
          </tbody>
        </table>
      </div>

      <template v-if="selected">
        <div class="panel-head">
          <span>{{ selected }}</span>
        </div>
        <div class="panel-body muted mono" style="overflow-wrap: anywhere">
          {{ activity?.last_seen ? `last request ${ago(activity.last_seen.at_ms)}: ${activity.last_seen.request}` : "no request since the node started" }}
        </div>
        <div class="toolbar" style="border-radius: 0; border-inline: 0; flex-wrap: wrap">
          <template v-for="a in selectedAgents" :key="a.token_id">
            <span class="mono muted">{{ a.token_prefix }}… {{ a.state }}</span>
            <template v-if="a.state === 'active'">
              <button
                v-for="pid in a.project_ids"
                :key="pid"
                type="button"
                class="btn"
                @click="removeProject(a, pid)"
              >Remove {{ projectName(pid) }}</button>
              <button type="button" class="btn btn-danger" @click="revoke(a.token_id, a.name)">Revoke token</button>
            </template>
          </template>
          <button type="button" class="btn" @click="loadActivity">Refresh activity</button>
        </div>
        <div v-if="activityError" class="panel-body muted">Could not load activity: {{ activityError }}</div>
        <div class="agent-activity">
          <div v-for="p in activity?.projects ?? []" :key="p.project_id" class="agent-project">
            <div class="pairing-alert-actions">
              <strong>{{ p.project_name }}</strong>
              <span v-if="!p.granted" class="pill warn">no longer granted</span>
              <span class="pill mono" :class="p.scope_enforced ? 'ok' : 'warn'">{{ p.scope_enforced ? "confined to scope" : "not confined" }}</span>
              <span v-if="p.recent_requests_refused_by_scope" class="pill err">{{ p.recent_requests_refused_by_scope }} recent requests refused by scope</span>
              <span
                v-if="p.recent_requests_claimed_not_verified"
                class="pill"
                title="Requests that carry this agent's name without its credential: a proxy claim, an operator header, or rows recorded before attribution was kept."
              >{{ p.recent_requests_claimed_not_verified }} recent requests only claim this name</span>
            </div>
            <div class="muted">Tasks ({{ p.tasks.length }})</div>
            <ul>
              <li v-for="t in p.tasks.slice(0, 10)" :key="t.id"><span class="pill mono">{{ t.status }}</span> {{ t.title }}</li>
              <li v-if="!p.tasks.length" class="muted">none</li>
            </ul>
            <div class="muted">Scans started ({{ p.scans.length }})</div>
            <ul>
              <li v-for="s in p.scans.slice(0, 10)" :key="s.id">
                <span class="pill mono">{{ s.status }}</span> {{ s.target }}
                <span class="muted">{{ s.pages_crawled }} pages, {{ s.findings }} findings, {{ formatTime(s.created_at_ms) }}</span>
              </li>
              <li v-if="!p.scans.length" class="muted">none</li>
            </ul>
            <div class="muted">Recent actions</div>
            <ul>
              <li v-for="a in p.actions.slice(0, 15)" :key="a.id">
                <span class="mono muted">{{ formatTime(a.created_at_ms) }}</span> <span class="mono">{{ a.action_type }}</span> {{ a.summary }}
              </li>
              <li v-if="!p.actions.length" class="muted">none</li>
            </ul>
            <div class="muted">Recent requests</div>
            <ul>
              <li v-for="e in p.recent_exchanges.slice(0, 15)" :key="e.id">
                <span class="mono muted">#{{ e.sequence_num }}</span>{{ " " }}
                <span class="mono">{{ e.method }} {{ e.host }}{{ e.path }}</span>{{ " " }}
                <span v-if="e.failure_stage === 'agent_scope'" class="pill err">refused: out of scope</span>
                <span v-else class="mono muted">{{ e.status_code ?? "no response" }}</span>{{ " " }}
                <span
                  class="pill mono"
                  :class="{ err: !basisVerified(e.attribution_basis) }"
                  :title="basisDescription(e.attribution_basis)"
                  :data-basis="e.attribution_basis ?? 'unknown'"
                >{{ basisLabel(e.attribution_basis) }}</span>
              </li>
              <li v-if="!p.recent_exchanges.length" class="muted">none</li>
            </ul>
          </div>
          <div v-if="activity && !activity.projects.length" class="empty-state">Nothing recorded for this agent.</div>
        </div>
      </template>

      <template v-if="otherTokens.length">
        <div class="panel-head">
          <span>Other credentials ({{ otherTokens.length }})</span>
        </div>
        <div class="table-wrap">
          <table class="grid" aria-label="Credentials not made by pairing">
            <thead>
              <tr><th>Principal</th><th>State</th><th></th><th>Role</th><th>Projects</th><th>Expires</th><th>Name</th></tr>
            </thead>
            <tbody>
              <tr v-for="t in otherTokens" :key="t.id">
                <td><strong>{{ t.principal }}</strong></td>
                <td><span class="pill mono" :class="tokenState(t) === 'active' ? 'ok' : 'warn'">{{ tokenState(t) }}</span></td>
                <td>
                  <button v-if="tokenState(t) === 'active'" type="button" class="btn btn-danger" @click="revoke(t.id, t.principal)">Revoke</button>
                </td>
                <td class="mono">{{ t.role }}</td>
                <td>{{ t.project_ids.length ? projectNames(t.project_ids) : "all" }}</td>
                <td class="mono muted">{{ t.expires_at_ms ? formatDateTime(t.expires_at_ms) : "never" }}</td>
                <td class="mono muted">{{ t.name }}</td>
              </tr>
            </tbody>
          </table>
        </div>
      </template>
    </section>
  </div>
</template>

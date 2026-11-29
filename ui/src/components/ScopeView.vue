<script setup lang="ts">
import { ref, watch } from "vue";
import { SpidertronClient } from "../api";
import type {
  CaInfo,
  ListenerSpec,
  RewriteRule,
  RoutingConfig,
  ScopeRule,
  SessionWorkspace,
} from "../types";

const props = defineProps<{
  client: SpidertronClient;
  projectId: string;
}>();

const emit = defineEmits<{
  (e: "notify", msg: string): void;
}>();

const activeTab = ref<"scope" | "routing" | "sessions">("scope");

const scopeRules = ref<ScopeRule[]>([]);
const rewriteRules = ref<RewriteRule[]>([]);
const routing = ref<RoutingConfig | null>(null);
const listeners = ref<ListenerSpec[]>([]);
const caInfo = ref<CaInfo | null>(null);
const sessionWs = ref<SessionWorkspace>({ sessions: [], environments: [], rules: [] });

// Session / Env drafts
const sessName = ref("alice");
const sessAuthHdr = ref("Authorization");
const sessAuthVal = ref("Bearer {{access_token}}");
const envName = ref("default-env");
const envKey = ref("access_token");
const envVal = ref("");
const envSecret = ref(true);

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

// Routing rule draft
const rtName = ref("Upstream");
const rtHostPat = ref("*");
const rtKind = ref<"direct" | "http_proxy" | "https_proxy" | "socks5">("http_proxy");
const rtProxyHost = ref("127.0.0.1");
const rtProxyPort = ref(8081);
const rtAuthMode = ref<"none" | "basic">("none");
const rtUser = ref("");
const rtPass = ref("");
const rtRemoteDns = ref(true);

// DNS override & pass-through drafts
const dnsHostPat = ref("");
const dnsIp = ref("127.0.0.1");
const ptHostPat = ref("");
const ptPort = ref<number | undefined>(undefined);

// Listener draft
const lName = ref("Redirect Listener");
const lAddr = ref("127.0.0.1:8082");
const lInvisible = ref(false);
const lRedirHost = ref("");
const lRedirPort = ref<number | undefined>(undefined);
const lRedirTls = ref(false);

async function reload() {
  if (!props.projectId) return;
  const [sc, rw, rt, ls, ca, sw] = await Promise.all([
    props.client.get<ScopeRule[]>(`/api/projects/${props.projectId}/scope`),
    props.client.get<RewriteRule[]>(`/api/projects/${props.projectId}/rewrites`),
    props.client.get<RoutingConfig>(`/api/projects/${props.projectId}/routing`),
    props.client.get<ListenerSpec[]>("/api/listeners"),
    props.client.get<CaInfo>("/api/ca/info"),
    props.client.get<SessionWorkspace>(`/api/projects/${props.projectId}/sessions/workspace`),
  ]);
  scopeRules.value = sc;
  rewriteRules.value = rw;
  routing.value = rt;
  listeners.value = ls;
  caInfo.value = ca;
  sessionWs.value = sw;
}

async function saveSessionsWorkspace(next: SessionWorkspace) {
  try {
    sessionWs.value = await props.client.put<SessionWorkspace>(
      `/api/projects/${props.projectId}/sessions/workspace`,
      next
    );
    emit("notify", "Saved sessions & environments (secrets stored & redacted in view)");
  } catch (err) {
    emit("notify", `Session workspace save failed: ${String(err)}`);
  }
}

async function addSessionProfile() {
  if (!sessName.value.trim()) return;
  const authHeaders = sessAuthHdr.value.trim() && sessAuthVal.value.trim()
    ? [{ name: sessAuthHdr.value.trim(), value_template: sessAuthVal.value.trim(), is_secret: true }]
    : [];
  await saveSessionsWorkspace({
    ...sessionWs.value,
    sessions: [
      ...sessionWs.value.sessions,
      {
        id: `sess-${Date.now()}`,
        name: sessName.value.trim(),
        description: "",
        enabled: true,
        cookie_jar: { cookies: [] },
        vars: [],
        auth_headers: authHeaders,
      },
    ],
  });
}

async function removeSessionProfile(id: string) {
  await saveSessionsWorkspace({
    ...sessionWs.value,
    sessions: sessionWs.value.sessions.filter((s) => s.id !== id),
  });
}

async function addEnvVar() {
  if (!envKey.value.trim()) return;
  const existing = sessionWs.value.environments.find((e) => e.name === envName.value.trim());
  const nextEnvs = existing
    ? sessionWs.value.environments.map((e) =>
        e.id === existing.id
          ? {
              ...e,
              vars: [
                ...e.vars.filter((v) => v.key !== envKey.value.trim()),
                { key: envKey.value.trim(), value: envVal.value, is_secret: envSecret.value },
              ],
            }
          : e
      )
    : [
        ...sessionWs.value.environments,
        {
          id: `env-${Date.now()}`,
          name: envName.value.trim() || "default",
          enabled: true,
          priority: 100,
          vars: [{ key: envKey.value.trim(), value: envVal.value, is_secret: envSecret.value }],
        },
      ];
  await saveSessionsWorkspace({ ...sessionWs.value, environments: nextEnvs });
  envVal.value = "";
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

async function saveRouting(next: RoutingConfig) {
  try {
    routing.value = await props.client.put<RoutingConfig>(
      `/api/projects/${props.projectId}/routing`,
      next
    );
    emit("notify", "Saved shared routing & TLS policy");
  } catch (err) {
    emit("notify", `Routing update rejected: ${String(err)}`);
  }
}

async function addRouteRule() {
  if (!routing.value) return;
  const next: RoutingConfig = {
    ...routing.value,
    routes: [
      ...routing.value.routes,
      {
        id: `route-${Date.now()}`,
        name: rtName.value.trim() || "Route",
        enabled: true,
        priority: 100,
        host_pattern: rtHostPat.value.trim() || "*",
        port: null,
        kind: rtKind.value,
        proxy_host: rtKind.value === "direct" ? null : rtProxyHost.value.trim(),
        proxy_port: rtKind.value === "direct" ? null : Number(rtProxyPort.value),
        proxy_auth_mode: rtAuthMode.value,
        proxy_username: rtAuthMode.value === "basic" ? rtUser.value : null,
        proxy_password: rtAuthMode.value === "basic" ? rtPass.value : null,
        proxy_verify_tls: false,
        remote_dns: rtRemoteDns.value,
      },
    ],
  };
  await saveRouting(next);
}

async function removeRouteRule(id: string) {
  if (!routing.value) return;
  await saveRouting({
    ...routing.value,
    routes: routing.value.routes.filter((r) => r.id !== id),
  });
}

async function addDnsOverride() {
  if (!routing.value || !dnsHostPat.value.trim() || !dnsIp.value.trim()) return;
  await saveRouting({
    ...routing.value,
    dns_overrides: [
      ...routing.value.dns_overrides,
      {
        host_pattern: dnsHostPat.value.trim(),
        connect_ip: dnsIp.value.trim(),
        enabled: true,
      },
    ],
  });
  dnsHostPat.value = "";
}

async function removeDnsOverride(idx: number) {
  if (!routing.value) return;
  await saveRouting({
    ...routing.value,
    dns_overrides: routing.value.dns_overrides.filter((_, i) => i !== idx),
  });
}

async function addPassthrough() {
  if (!routing.value || !ptHostPat.value.trim()) return;
  await saveRouting({
    ...routing.value,
    tls_passthrough: [
      ...routing.value.tls_passthrough,
      {
        host_pattern: ptHostPat.value.trim(),
        port: ptPort.value ? Number(ptPort.value) : null,
        enabled: true,
      },
    ],
  });
  ptHostPat.value = "";
  ptPort.value = undefined;
}

async function removePassthrough(idx: number) {
  if (!routing.value) return;
  await saveRouting({
    ...routing.value,
    tls_passthrough: routing.value.tls_passthrough.filter((_, i) => i !== idx),
  });
}

async function addListener() {
  if (!lAddr.value.trim()) return;
  try {
    await props.client.post("/api/listeners", {
      name: lName.value.trim() || "Extra Listener",
      listen_addr: lAddr.value.trim(),
      invisible_mode: lInvisible.value,
      redirect_host: lRedirHost.value.trim() || null,
      redirect_port: lRedirPort.value ? Number(lRedirPort.value) : null,
      redirect_tls: lRedirHost.value.trim() ? lRedirTls.value : null,
    });
    emit("notify", `Started listener on ${lAddr.value}`);
    await reload();
  } catch (err) {
    emit("notify", `Listener bind failed: ${String(err)}`);
  }
}

async function delListener(id: string) {
  try {
    await props.client.del(`/api/listeners/${id}`);
    emit("notify", `Stopped listener ${id}`);
    await reload();
  } catch (err) {
    emit("notify", `Remove listener failed: ${String(err)}`);
  }
}

async function rotateCa() {
  try {
    caInfo.value = await props.client.post<CaInfo>("/api/ca/rotate", {});
    emit("notify", `Rotated Root CA (sha256:${caInfo.value.sha256_fingerprint.slice(0, 12)})`);
  } catch (err) {
    emit("notify", `CA rotation failed: ${String(err)}`);
  }
}
</script>

<template>
  <div class="toolbar">
    <div class="tabs-row">
      <button
        type="button"
        class="tab-chip"
        :class="{ active: activeTab === 'scope' }"
        @click="activeTab = 'scope'"
      >
        Scope &amp; Match/Replace
      </button>
      <button
        type="button"
        class="tab-chip"
        :class="{ active: activeTab === 'routing' }"
        @click="activeTab = 'routing'"
      >
        Routing, DNS, Listeners &amp; TLS ({{ routing?.routes.length ?? 0 }} routes · {{ listeners.length }} listeners)
      </button>
      <button
        type="button"
        class="tab-chip"
        :class="{ active: activeTab === 'sessions' }"
        @click="activeTab = 'sessions'"
      >
        Sessions &amp; Env Secrets ({{ sessionWs.sessions.length }} · {{ sessionWs.environments.length }})
      </button>
    </div>
  </div>

  <div v-if="activeTab === 'scope'" class="split-h">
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

  <div v-else-if="activeTab === 'routing' && routing" class="split-h">
    <section class="panel">
      <div class="panel-head">
        <span>Shared Upstream Routes &amp; DNS (Proxy · Replay · Automate · Scanner)</span>
        <label class="check-label">
          <input
            type="checkbox"
            :checked="routing.tls_trust.verify_upstream_certs"
            @change="
              saveRouting({
                ...routing,
                tls_trust: {
                  ...routing.tls_trust,
                  verify_upstream_certs: ($event.target as HTMLInputElement).checked,
                },
              })
            "
          />
          Verify Upstream TLS Certs
        </label>
      </div>
      <form class="toolbar" style="border-radius: 0; border-inline: 0; flex-wrap: wrap" @submit.prevent="addRouteRule">
        <input v-model="rtHostPat" class="input mono" placeholder="Host glob (*)" style="width: 110px" />
        <select v-model="rtKind" class="select">
          <option value="http_proxy">HTTP CONNECT</option>
          <option value="https_proxy">HTTPS (TLS) Proxy</option>
          <option value="socks5">SOCKS5</option>
          <option value="direct">Direct</option>
        </select>
        <input v-if="rtKind !== 'direct'" v-model="rtProxyHost" class="input mono" placeholder="Proxy host" style="width: 115px" />
        <input v-if="rtKind !== 'direct'" v-model.number="rtProxyPort" type="number" class="input mono" placeholder="Port" style="width: 68px" />
        <select v-if="rtKind !== 'direct'" v-model="rtAuthMode" class="select">
          <option value="none">No Auth</option>
          <option value="basic">Basic / UserPass</option>
        </select>
        <input v-if="rtAuthMode === 'basic'" v-model="rtUser" class="input mono" placeholder="User" style="width: 80px" />
        <input v-if="rtAuthMode === 'basic'" v-model="rtPass" type="password" class="input mono" placeholder="Pass" style="width: 80px" />
        <button type="submit" class="btn btn-primary">+ Route</button>
      </form>
      <div class="panel-body form-grid" style="overflow: auto">
        <table class="grid">
          <thead>
            <tr>
              <th>Host Pattern</th>
              <th>Kind</th>
              <th>Proxy</th>
              <th>Auth</th>
              <th></th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="r in routing.routes" :key="r.id">
              <td class="mono">{{ r.host_pattern }}</td>
              <td class="mono">{{ r.kind }}</td>
              <td class="mono">{{ r.proxy_host ? `${r.proxy_host}:${r.proxy_port}` : "direct" }}</td>
              <td class="mono muted">{{ r.proxy_auth_mode }}</td>
              <td><button type="button" class="btn btn-danger" @click="removeRouteRule(r.id)">Del</button></td>
            </tr>
            <tr v-if="!routing.routes.length">
              <td colspan="5" class="empty-state">All targets connect directly (no upstream proxy routes).</td>
            </tr>
          </tbody>
        </table>

        <div class="mono muted" style="font-size: 11px; margin-top: 8px">DNS OVERRIDES (HOST → CONNECT IP)</div>
        <form class="form-row" @submit.prevent="addDnsOverride">
          <input v-model="dnsHostPat" class="input mono" placeholder="api.target.local" style="flex: 1" />
          <input v-model="dnsIp" class="input mono" placeholder="127.0.0.1" style="width: 130px" />
          <button type="submit" class="btn">+ DNS</button>
        </form>
        <table v-if="routing.dns_overrides.length" class="grid">
          <tbody>
            <tr v-for="(d, idx) in routing.dns_overrides" :key="idx">
              <td class="mono">{{ d.host_pattern }}</td>
              <td class="mono">→ {{ d.connect_ip }}</td>
              <td><button type="button" class="btn btn-danger" @click="removeDnsOverride(idx)">Del</button></td>
            </tr>
          </tbody>
        </table>

        <div class="mono muted" style="font-size: 11px; margin-top: 8px">TLS PASS-THROUGH (OPAQUE — NO MITM)</div>
        <form class="form-row" @submit.prevent="addPassthrough">
          <input v-model="ptHostPat" class="input mono" placeholder="pinned.bank.local" style="flex: 1" />
          <input v-model.number="ptPort" type="number" class="input mono" placeholder="Port (opt)" style="width: 90px" />
          <button type="submit" class="btn">+ Pass-Through</button>
        </form>
        <table v-if="routing.tls_passthrough.length" class="grid">
          <tbody>
            <tr v-for="(p, idx) in routing.tls_passthrough" :key="idx">
              <td class="mono">{{ p.host_pattern }}:{{ p.port ?? "*" }}</td>
              <td class="muted">opaque tunnel</td>
              <td><button type="button" class="btn btn-danger" @click="removePassthrough(idx)">Del</button></td>
            </tr>
          </tbody>
        </table>
      </div>
    </section>

    <section class="panel">
      <div class="panel-head">
        <span>Proxy Listeners ({{ listeners.length }}) &amp; Root CA</span>
        <button type="button" class="btn" @click="rotateCa">Rotate Root CA</button>
      </div>
      <div v-if="caInfo" class="toolbar mono" style="border-radius: 0; border-inline: 0; font-size: 11px">
        <span>CA SHA-256: {{ caInfo.sha256_fingerprint.slice(0, 24) }}…</span>
        <span class="pill">{{ caInfo.cached_leaf_count }} cached leaf cert(s)</span>
      </div>
      <form class="toolbar" style="border-radius: 0; border-inline: 0; flex-wrap: wrap" @submit.prevent="addListener">
        <input v-model="lName" class="input" placeholder="Name" style="width: 115px" />
        <input v-model="lAddr" class="input mono" placeholder="127.0.0.1:8082" style="width: 130px" />
        <input v-model="lRedirHost" class="input mono" placeholder="Redirect host (opt)" style="width: 130px" />
        <input v-model.number="lRedirPort" type="number" class="input mono" placeholder="Port" style="width: 68px" />
        <label class="check-label"><input v-model="lInvisible" type="checkbox" /> Invisible</label>
        <label class="check-label"><input v-model="lRedirTls" type="checkbox" /> TLS</label>
        <button type="submit" class="btn btn-primary">+ Listener</button>
      </form>
      <div class="table-wrap">
        <table class="grid">
          <thead>
            <tr>
              <th>ID</th>
              <th>Listen</th>
              <th>Mode</th>
              <th>Redirect Target</th>
              <th></th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="l in listeners" :key="l.id">
              <td class="mono">{{ l.name }}</td>
              <td class="mono">{{ l.listen_addr }}</td>
              <td class="mono muted">{{ l.invisible_mode ? "invisible" : "explicit" }}</td>
              <td class="mono muted">
                {{ l.redirect_host ? `${l.redirect_tls ? "https://" : "http://"}${l.redirect_host}:${l.redirect_port ?? ""}` : "-" }}
              </td>
              <td>
                <button v-if="l.id !== 'primary'" type="button" class="btn btn-danger" @click="delListener(l.id)">Stop</button>
              </td>
            </tr>
          </tbody>
        </table>
      </div>
    </section>
  </div>

  <div v-else-if="activeTab === 'sessions'" class="split-h">
    <section class="panel">
      <div class="panel-head">
        <span>Isolated Session / Identity Profiles ({{ sessionWs.sessions.length }})</span>
        <span class="muted">Secrets &amp; cookies redacted in API/UI views</span>
      </div>
      <form class="toolbar" style="border-radius: 0; border-inline: 0; flex-wrap: wrap" @submit.prevent="addSessionProfile">
        <input v-model="sessName" class="input mono" placeholder="Identity name" style="width: 115px" />
        <input v-model="sessAuthHdr" class="input mono" placeholder="Header (e.g. Authorization)" style="width: 145px" />
        <input v-model="sessAuthVal" class="input mono" placeholder="Bearer {{access_token}}" style="flex: 1" />
        <button type="submit" class="btn btn-primary">+ Session</button>
      </form>
      <div class="table-wrap">
        <table class="grid">
          <thead>
            <tr>
              <th>ID / Name</th>
              <th>Cookies</th>
              <th>Auth Headers</th>
              <th>Vars</th>
              <th></th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="s in sessionWs.sessions" :key="s.id">
              <td class="mono">{{ s.name }} <span class="muted">({{ s.id }})</span></td>
              <td class="mono muted">{{ s.cookie_jar.cookies.length }}</td>
              <td class="mono">{{ s.auth_headers.map((h) => h.name).join(", ") || "-" }}</td>
              <td class="mono muted">{{ s.vars.length }}</td>
              <td><button type="button" class="btn btn-danger" @click="removeSessionProfile(s.id)">Del</button></td>
            </tr>
            <tr v-if="!sessionWs.sessions.length">
              <td colspan="5" class="empty-state">No session profiles yet. Create one above or via `spidertron sessions set-json`.</td>
            </tr>
          </tbody>
        </table>
      </div>
    </section>

    <section class="panel">
      <div class="panel-head">
        <span>Environment Variables &amp; Secrets ({{ sessionWs.environments.length }})</span>
        <span class="muted">Precedence: Session vars &gt; higher-priority Env</span>
      </div>
      <form class="toolbar" style="border-radius: 0; border-inline: 0; flex-wrap: wrap" @submit.prevent="addEnvVar">
        <input v-model="envName" class="input mono" placeholder="Env name" style="width: 110px" />
        <input v-model="envKey" class="input mono" placeholder="Var key" style="width: 120px" />
        <input v-model="envVal" :type="envSecret ? 'password' : 'text'" class="input mono" placeholder="Value" style="flex: 1" />
        <label class="check-label"><input v-model="envSecret" type="checkbox" /> Secret</label>
        <button type="submit" class="btn btn-primary">+ Var</button>
      </form>
      <div class="table-wrap">
        <table class="grid">
          <thead>
            <tr>
              <th>Environment</th>
              <th>Key</th>
              <th>Value</th>
              <th>Secret</th>
            </tr>
          </thead>
          <tbody>
            <template v-for="env in sessionWs.environments" :key="env.id">
              <tr v-for="v in env.vars" :key="`${env.id}-${v.key}`">
                <td class="mono">{{ env.name }} (p={{ env.priority }})</td>
                <td class="mono">{{ v.key }}</td>
                <td class="mono muted">{{ v.value }}</td>
                <td class="mono">{{ v.is_secret ? "YES (redacted)" : "no" }}</td>
              </tr>
            </template>
            <tr v-if="!sessionWs.environments.length">
              <td colspan="4" class="empty-state">No environments defined. Reference vars with <code>&#123;&#123;key&#125;&#125;</code>.</td>
            </tr>
          </tbody>
        </table>
      </div>
    </section>
  </div>
</template>

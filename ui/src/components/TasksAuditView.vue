<script setup lang="ts">
import { basisDescription, basisLabel } from "../attribution";
import { computed, ref, watch } from "vue";
import { formatTime, SpidertronClient } from "../api";
import type { ActionRecord, QuickScanJobRecord, TaskRecord } from "../types";

const props = defineProps<{
  client: SpidertronClient;
  projectId: string;
  tasks: TaskRecord[];
  jobs?: QuickScanJobRecord[];
  activeTaskId: string | null;
}>();

const emit = defineEmits<{
  (e: "refresh-tasks"): void;
  (e: "activate-task", taskId: string | null): void;
  (e: "notify", msg: string): void;
}>();

const title = ref("");
const assignee = ref("fabian");
const externalRef = ref("");
const description = ref("");

const actions = ref<ActionRecord[]>([]);
const filterActor = ref("");
const filterTask = ref("");

async function loadActions() {
  if (!props.projectId) return;
  const qs = new URLSearchParams();
  if (filterActor.value.trim()) qs.set("actor_name", filterActor.value.trim());
  if (filterTask.value) qs.set("task_id", filterTask.value);
  qs.set("limit", "250");
  actions.value = await props.client.get<ActionRecord[]>(
    `/api/projects/${props.projectId}/actions?${qs.toString()}`
  );
}

watch(() => props.projectId, loadActions, { immediate: true });

async function createTask() {
  if (!title.value.trim()) return;
  const created = await props.client.post<TaskRecord>(`/api/projects/${props.projectId}/tasks`, {
    title: title.value.trim(),
    description: description.value.trim(),
    assignee: assignee.value.trim(),
    external_ref: externalRef.value.trim(),
    activate: true,
  });
  title.value = "";
  description.value = "";
  externalRef.value = "";
  emit("notify", `Created & activated task '${created.title}'`);
  emit("refresh-tasks");
  emit("activate-task", created.id);
  await loadActions();
}

async function setTaskStatus(tid: string, status: string) {
  await props.client.patch(`/api/projects/${props.projectId}/tasks/${tid}`, { status });
  emit("refresh-tasks");
  await loadActions();
}

const STATUSES = ["open", "in_progress", "done"];
const statusOptions = (current: string) => (STATUSES.includes(current) ? STATUSES : [...STATUSES, current]);

// Unfinished work first, newest first within each group.
const orderedTasks = computed(() => {
  const rank = (t: TaskRecord) => (t.status === "in_progress" ? 0 : t.status === "open" ? 1 : 2);
  return [...props.tasks].sort((a, b) => rank(a) - rank(b) || b.created_at_ms - a.created_at_ms);
});
const counts = computed(() => ({
  open: props.tasks.filter((t) => t.status === "open").length,
  running: props.tasks.filter((t) => t.status === "in_progress").length,
}));

const expandedTask = ref("");
const isScanTask = (t: TaskRecord) => t.external_ref.startsWith("scan:");
function jobFor(t: TaskRecord): QuickScanJobRecord | undefined {
  return isScanTask(t) ? props.jobs?.find((job) => job.id === t.external_ref.slice(5)) : undefined;
}

interface AuditItem {
  exchange: string;
  checks: number;
  skipped: number;
  probes: number;
  findings: number;
  status: string;
}
// One row per audited request: the checks run against it, the probes sent and what was found.
function auditItems(job: QuickScanJobRecord): AuditItem[] {
  const items = new Map<string, AuditItem>();
  for (const check of job.audit_check_coverage ?? []) {
    let item = items.get(check.baseline_exchange_id);
    if (!item) {
      item = { exchange: check.baseline_exchange_id, checks: 0, skipped: 0, probes: 0, findings: 0, status: "done" };
      items.set(check.baseline_exchange_id, item);
    }
    item.checks += 1;
    item.probes += check.probe_exchange_ids.length;
    item.findings += check.finding_ids.length;
    if (check.status !== "completed") {
      item.skipped += 1;
      if (check.status !== "skipped") item.status = check.status;
    }
  }
  return [...items.values()].reverse();
}

defineExpose({ reloadActions: loadActions });
</script>

<template>
  <div class="split-h">
    <section class="panel">
      <div class="panel-head">
        <span>Project Tasks ({{ tasks.length }}) · {{ counts.running }} running · {{ counts.open }} queued</span>
        <span class="muted">Crawls and audits appear here on their own</span>
      </div>
      <form class="toolbar" style="border-radius: 0; border-inline: 0" @submit.prevent="createTask">
        <input v-model="title" class="input" placeholder="Task title (e.g. Check /api/orders IDOR)" style="flex: 1" />
        <input v-model="assignee" class="input mono" placeholder="Assignee" style="width: 95px" />
        <input v-model="externalRef" class="input mono" placeholder="Ref (GH-12)" style="width: 95px" />
        <button type="submit" class="btn btn-primary">Create Task</button>
      </form>
      <div class="table-wrap">
        <table class="grid">
          <thead>
            <tr>
              <th>Title</th>
              <th>Assignee</th>
              <th>Ref</th>
              <th>Status</th>
              <th>Active</th>
            </tr>
          </thead>
          <tbody>
            <template v-for="t in orderedTasks" :key="t.id">
            <tr :class="{ selected: t.id === activeTaskId }">
              <td>
                <strong>{{ t.title }}</strong>
                <div v-if="t.description" class="muted" style="white-space: normal; overflow-wrap: anywhere">{{ t.description }}</div>
                <div class="mono muted">
                  {{ isScanTask(t) ? "scan job" : t.id.slice(0, 8) }}
                  <button
                    v-if="t.id.endsWith('-audit') && jobFor(t)"
                    type="button"
                    class="btn"
                    style="margin-left: 6px; padding: 0 6px"
                    :aria-expanded="expandedTask === t.id"
                    @click="expandedTask = expandedTask === t.id ? '' : t.id"
                  >
                    {{ expandedTask === t.id ? "Hide" : "Show" }} audit items
                  </button>
                </div>
              </td>
              <td class="mono">{{ t.assignee }}</td>
              <td class="mono muted">{{ isScanTask(t) ? t.external_ref.slice(5, 13) : t.external_ref || "-" }}</td>
              <td>
                <span v-if="isScanTask(t)" class="pill mono" :class="t.status === 'done' ? 'ok' : t.status === 'in_progress' || t.status === 'open' ? '' : 'warn'">{{ t.status }}</span>
                <select
                  v-else
                  class="select"
                  :value="t.status"
                  @change="setTaskStatus(t.id, ($event.target as HTMLSelectElement).value)"
                >
                  <option v-for="s in statusOptions(t.status)" :key="s" :value="s">{{ s }}</option>
                </select>
              </td>
              <td>
                <button
                  type="button"
                  class="btn"
                  :class="t.id === activeTaskId ? 'btn-mint' : ''"
                  @click="emit('activate-task', t.id === activeTaskId ? null : t.id)"
                >
                  {{ t.id === activeTaskId ? "Active" : "Set Active" }}
                </button>
              </td>
            </tr>
            <tr v-if="expandedTask === t.id && jobFor(t)">
              <td colspan="5" style="padding: 0">
                <table class="grid" aria-label="Audit items">
                  <thead>
                    <tr><th>Audited request</th><th>Checks</th><th>Probes sent</th><th>Findings</th><th>Status</th></tr>
                  </thead>
                  <tbody>
                    <tr v-for="item in auditItems(jobFor(t)!).slice(0, 200)" :key="item.exchange">
                      <td class="mono">{{ item.exchange.slice(0, 8) }}</td>
                      <td class="mono">{{ item.checks }}<span v-if="item.skipped" class="muted"> ({{ item.skipped }} skipped)</span></td>
                      <td class="mono">{{ item.probes }}</td>
                      <td class="mono">{{ item.findings }}</td>
                      <td class="mono">{{ item.status }}</td>
                    </tr>
                    <tr v-for="p in jobFor(t)!.passive_check_coverage ?? []" :key="p.check_id">
                      <td class="mono">{{ p.check_id }} (passive)</td>
                      <td class="mono">{{ p.responses_inspected }} responses</td>
                      <td class="mono">0</td>
                      <td class="mono">{{ p.findings_created }}</td>
                      <td class="mono">{{ jobFor(t)!.status === "running" ? "in_progress" : "done" }}</td>
                    </tr>
                    <tr v-if="!auditItems(jobFor(t)!).length && !(jobFor(t)!.passive_check_coverage ?? []).length">
                      <td colspan="5" class="empty-state">No audit item has started yet.</td>
                    </tr>
                    <tr v-if="auditItems(jobFor(t)!).length > 200">
                      <td colspan="5" class="muted">Showing the latest 200 of {{ auditItems(jobFor(t)!).length }} audited requests.</td>
                    </tr>
                  </tbody>
                </table>
              </td>
            </tr>
            </template>
            <tr v-if="!tasks.length">
              <td colspan="5" class="empty-state">No tasks in this project yet.</td>
            </tr>
          </tbody>
        </table>
      </div>
    </section>

    <section class="panel">
      <div class="panel-head">
        <span>Named Attribution Audit Ledger ({{ actions.length }})</span>
        <button type="button" class="btn" @click="loadActions">Refresh</button>
      </div>
      <form class="toolbar" style="border-radius: 0; border-inline: 0" @submit.prevent="loadActions">
        <input v-model="filterActor" class="input mono" placeholder="Filter actor (e.g. fabian)" style="flex: 1" />
        <select v-model="filterTask" class="select" style="max-width: 170px">
          <option value="">Any Task</option>
          <option v-for="t in tasks" :key="t.id" :value="t.id">{{ t.title }}</option>
        </select>
        <button type="submit" class="btn btn-primary">Filter</button>
      </form>
      <div class="table-wrap">
        <table class="grid">
          <thead>
            <tr>
              <th>Time</th>
              <th>Actor</th>
              <th>Kind</th>
              <th>Action</th>
              <th>Summary</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="a in actions" :key="a.id">
              <td class="mono muted">{{ formatTime(a.created_at_ms) }}</td>
              <td class="mono">{{ a.actor_name }}</td>
              <td class="mono muted">
                {{ a.actor_kind }}
                <span
                  v-if="typeof a.details?.attribution_basis === 'string'"
                  class="tree-tag"
                  :title="basisDescription(a.details.attribution_basis as string)"
                >{{ basisLabel(a.details.attribution_basis as string) }}</span>
              </td>
              <td class="mono">{{ a.action_type }}</td>
              <td>{{ a.summary }}</td>
            </tr>
            <tr v-if="!actions.length">
              <td colspan="5" class="empty-state">No recorded actions match the filter.</td>
            </tr>
          </tbody>
        </table>
      </div>
    </section>
  </div>
</template>

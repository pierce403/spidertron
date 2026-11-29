<script setup lang="ts">
import { ref, watch } from "vue";
import { formatTime, SpidertronClient } from "../api";
import type { ActionRecord, TaskRecord } from "../types";

const props = defineProps<{
  client: SpidertronClient;
  projectId: string;
  tasks: TaskRecord[];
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

defineExpose({ reloadActions: loadActions });
</script>

<template>
  <div class="split-h">
    <section class="panel">
      <div class="panel-head">
        <span>Project Tasks ({{ tasks.length }})</span>
        <span class="muted">Link agent &amp; operator requests to work items</span>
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
            <tr v-for="t in tasks" :key="t.id" :class="{ selected: t.id === activeTaskId }">
              <td><strong>{{ t.title }}</strong><div class="mono muted">{{ t.id.slice(0, 8) }}</div></td>
              <td class="mono">{{ t.assignee }}</td>
              <td class="mono muted">{{ t.external_ref || "-" }}</td>
              <td>
                <select
                  class="select"
                  :value="t.status"
                  @change="setTaskStatus(t.id, ($event.target as HTMLSelectElement).value)"
                >
                  <option value="open">open</option>
                  <option value="in_progress">in_progress</option>
                  <option value="done">done</option>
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
              <td class="mono muted">{{ a.actor_kind }}</td>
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

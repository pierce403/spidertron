<script setup lang="ts">
defineProps<{
  version: string;
  revision: string;
  compiledUtc: string;
  nodeId: string;
  autoUpdateEnabled: boolean | null;
}>();
</script>

<template>
  <dl class="build-info">
    <div>
      <dt>Version</dt>
      <dd><strong>v{{ version }}</strong></dd>
    </div>
    <div>
      <dt>Commit</dt>
      <dd>{{ revision }}</dd>
    </div>
    <div>
      <dt>Built</dt>
      <dd>{{ compiledUtc }}</dd>
    </div>
    <div>
      <dt>Node ID</dt>
      <dd>{{ nodeId }}</dd>
    </div>
    <div v-if="autoUpdateEnabled !== null">
      <dt>Auto-update</dt>
      <dd>{{ autoUpdateEnabled ? "Enabled" : "Disabled" }}</dd>
    </div>
  </dl>
</template>

<style scoped>
.build-info {
  margin: 0;
  font-size: 1rem;
  line-height: 1.5;
}

.build-info > div {
  display: flex;
  flex-wrap: wrap;
  align-items: baseline;
  column-gap: 1rem;
  padding-block: 0.45rem;
  border-top: 1px solid var(--line);
}

dt {
  flex: 0 1 7rem;
  color: var(--muted);
}

dd {
  flex: 1 1 18rem;
  min-width: 0;
  margin: 0;
  overflow-wrap: anywhere;
  font-family: var(--font-mono);
}
</style>

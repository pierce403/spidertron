<script setup lang="ts" generic="T extends { node: { id: string } }">
import { computed, nextTick, onBeforeUnmount, onMounted, ref } from "vue";

const props = defineProps<{ rows: T[] }>();
const viewport = ref<HTMLElement | null>(null);
const scrollTop = ref(0);
const height = ref(0);
const rowHeight = 28;
const overscan = 4;
const focus = ref<{ index: number; id: string } | null>(null);
let observer: ResizeObserver | undefined;

function measure() {
  if (viewport.value) {
    height.value = viewport.value.clientHeight;
    scrollTop.value = viewport.value.scrollTop;
  }
}

onMounted(() => {
  if (!viewport.value) return;
  observer = new ResizeObserver(measure);
  observer.observe(viewport.value);
  measure();
});
onBeforeUnmount(() => observer?.disconnect());

const focusedIndex = computed(() => {
  const last = focus.value;
  if (!last) return -1;
  if (props.rows[last.index]?.node.id === last.id) return last.index;
  return props.rows.findIndex(row => row.node.id === last.id);
});

const visibleIndices = computed(() => {
  const count = props.rows.length;
  const top = Math.min(scrollTop.value, Math.max(0, count * rowHeight - height.value));
  const first = Math.max(0, Math.floor(top / rowHeight) - overscan);
  const end = Math.min(count, Math.ceil((top + height.value) / rowHeight) + overscan);
  const indices = Array.from({ length: end - first }, (_, offset) => first + offset);
  // Keep the last focused row mounted when scrolling while its context menu is open.
  const pinned = focusedIndex.value;
  if (pinned >= 0 && pinned < first) indices.unshift(pinned);
  if (pinned >= end && pinned < count) indices.push(pinned);
  return indices;
});

function trackFocus(event: FocusEvent) {
  const item = event.target instanceof Element && event.target.closest<HTMLElement>("[data-row-index]");
  if (!item) return;
  const index = Number(item.dataset.rowIndex);
  focus.value = { index, id: props.rows[index].node.id };
}

async function moveFocus(event: KeyboardEvent) {
  const element = viewport.value;
  if (!element || !(event.target instanceof HTMLElement) || event.target.getAttribute("role") !== "treeitem") return;
  const index = focusedIndex.value;
  if (index < 0) return;
  const page = Math.max(1, Math.floor(height.value / rowHeight));
  let next: number;
  switch (event.key) {
    case "ArrowDown": next = index + 1; break;
    case "ArrowUp": next = index - 1; break;
    case "PageDown": next = index + page; break;
    case "PageUp": next = index - page; break;
    case "Home": next = 0; break;
    case "End": next = props.rows.length - 1; break;
    default: return;
  }
  event.preventDefault();
  next = Math.max(0, Math.min(next, props.rows.length - 1));
  const top = next * rowHeight;
  if (top < element.scrollTop) element.scrollTop = top;
  else if (top + rowHeight > element.scrollTop + height.value) element.scrollTop = top + rowHeight - height.value;
  measure();
  await nextTick();
  element.querySelector<HTMLElement>(`[data-row-index="${next}"] [role="treeitem"]`)?.focus({ preventScroll: true });
}
</script>

<template>
  <div ref="viewport" class="tree-list" role="tree" aria-label="Target Site Map"
       @scroll.passive="measure" @focusin="trackFocus" @keydown="moveFocus">
    <div v-if="rows.length" role="none" class="tree-space" :style="{ height: rows.length * rowHeight + 'px' }">
      <div v-for="index in visibleIndices" :key="rows[index].node.id" role="none" class="tree-position"
           :data-row-index="index" :style="{ top: index * rowHeight + 'px', height: rowHeight + 'px' }">
        <slot :row="rows[index]" />
      </div>
    </div>
    <slot v-else name="empty" />
  </div>
</template>

<style scoped>
.tree-space { position: relative; }
.tree-position { position: absolute; inset-inline: 0; }
.tree-position :deep(.tree-row) { height: 100%; }
</style>

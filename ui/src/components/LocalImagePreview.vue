<script setup lang="ts">
import { computed, ref } from "vue";

defineProps<{ src: string }>();

const sizes = ["fit", "25", "50", "100", "200", "400"] as const;
type Zoom = (typeof sizes)[number];
const zoom = ref<Zoom>("fit");
const dimensions = ref<{ width: number; height: number } | null>(null);

function imageLoaded(event: Event) {
  const image = event.target as HTMLImageElement;
  dimensions.value = { width: image.naturalWidth, height: image.naturalHeight };
}

function changeZoom(event: Event) {
  const choice = sizes.find(size => size === (event.target as HTMLSelectElement).value);
  if (choice) zoom.value = choice;
}

const imageStyle = computed(() => {
  if (zoom.value === "fit" || !dimensions.value) return { maxWidth: "100%" };
  return { width: `${Math.max(1, Math.round(dimensions.value.width * Number(zoom.value) / 100))}px`, maxWidth: "none" };
});
</script>

<template>
  <div class="image-tools">
    <label class="mono">Zoom
      <select :value="zoom" class="select" aria-label="Image zoom" :disabled="!dimensions" @change="changeZoom">
        <option v-for="size in sizes" :key="size" :value="size">{{ size === "fit" ? "Fit" : `${size}%` }}</option>
      </select>
    </label>
    <span v-if="dimensions" class="muted mono">{{ dimensions.width }} × {{ dimensions.height }} px</span>
  </div>
  <div class="image-viewport" tabindex="0" role="region" aria-label="Image preview, scroll to pan">
    <img :src="src" :style="imageStyle" alt="Local image preview" @load="imageLoaded" />
  </div>
</template>

<style scoped>
.image-tools {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 10px;
  margin-bottom: 8px;
}
.image-viewport {
  max-height: 60vh;
  overflow: auto;
  border: 1px solid var(--line);
}
.image-viewport img {
  display: block;
  height: auto;
  image-rendering: pixelated;
}
</style>

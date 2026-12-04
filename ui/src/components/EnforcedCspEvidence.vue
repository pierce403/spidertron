<script setup lang="ts">
import type { EnforcedCspChecks } from "../types";

defineProps<{ checks: EnforcedCspChecks }>();
const labels = {
  empty_csp: "Empty enforced policy",
  csp_allows_unsafe_inline_script: "Explicit allowance for arbitrary inline scripts",
} as const;
</script>

<template>
  <details class="enforced-csp-evidence">
    <summary>Enforced CSP checks</summary>
    <ul>
      <li v-for="(label, rule) in labels" :key="rule">
        {{ label }} · {{ checks[rule] === null ? 'Not applicable' : checks[rule] ? 'Signal detected' : 'No signal' }}
      </li>
    </ul>
  </details>
</template>

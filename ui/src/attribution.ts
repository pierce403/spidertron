import type { AttributionBasis } from "./types";

// How an exchange's actor was established. The source column says how traffic entered
// Spidertron; this says whether the actor name can be believed.
const LABELS: Record<AttributionBasis, string> = {
  unknown: "unknown",
  unauthenticated: "unauthenticated",
  proxy_claim: "claimed",
  operator_claim: "operator claim",
  agent_token: "verified agent",
  proxy_credential: "verified agent (proxy)",
  rejected_credential: "rejected credential",
};

const DESCRIPTIONS: Record<AttributionBasis, string> = {
  unknown: "Recorded before Spidertron kept the attribution basis, or by a path that does not state one.",
  unauthenticated: "No credential was presented. Proxy traffic like this is recorded as 'unattributed', whoever sent it.",
  proxy_claim: "A proxy client named itself with Proxy-Authorization: Basic actor:task. Nothing was verified.",
  operator_claim: "An operator credential made the call and named this actor (header, --actor, or the default 'operator').",
  agent_token: "Bound to the paired agent's own API token. Headers naming someone else are ignored.",
  proxy_credential: "Bound to the paired agent's own token, presented as the proxy password.",
  rejected_credential: "A Spidertron credential was presented to the proxy but did not verify (unknown, revoked, expired or not granted this project).",
};

export function basisOf(value: string | null | undefined): AttributionBasis {
  return value && value in LABELS ? (value as AttributionBasis) : "unknown";
}

export function basisLabel(value: string | null | undefined): string {
  return LABELS[basisOf(value)];
}

export function basisDescription(value: string | null | undefined): string {
  return DESCRIPTIONS[basisOf(value)];
}

/** Whether the actor is bound to a verified credential rather than claimed. */
export function basisVerified(value: string | null | undefined): boolean {
  const basis = basisOf(value);
  return basis === "agent_token" || basis === "proxy_credential";
}

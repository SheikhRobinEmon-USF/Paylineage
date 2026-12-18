"use client";

import { ShieldCheck, ShieldQuestion, ShieldX } from "lucide-react";
import { when } from "./format";
import { Pill } from "./primitives";
import type { OwnershipView } from "./types";

const LABEL: Record<OwnershipView["status"], string> = {
  attested: "Ownership attested (simulated)",
  missing: "Ownership attestation missing",
  expired: "Ownership attestation expired",
  mismatch: "Ownership mismatch",
  revoked: "Ownership attestation revoked",
  invalid: "Ownership attestation invalid",
  not_required: "Pre-gate account, existing rules",
};

/** Display only. The server recomputes ownership facts for every decision; this pill never grants anything. */
export function OwnershipPill({ o }: { o: OwnershipView | undefined }) {
  if (!o) return null;
  const tone = o.status === "attested" ? "allow" : o.status === "not_required" ? "neutral" : o.status === "missing" || o.status === "expired" ? "hold" : "deny";
  const icon = o.status === "attested" ? <ShieldCheck size={12} aria-hidden /> : tone === "hold" || tone === "neutral" ? <ShieldQuestion size={12} aria-hidden /> : <ShieldX size={12} aria-hidden />;
  const expires = o.expires_at_ms ? new Date(o.expires_at_ms).toISOString() : null;
  const title = [
    o.source ? `Source: ${o.source} (simulated)` : null,
    o.verifier_id ? `Verifier: ${o.verifier_id}` : null,
    o.legal_entity_id ? `Legal entity: ${o.legal_entity_id}` : null,
    expires ? `Expires: ${when(expires)}` : null,
    o.revoked_reason ? `Revoked: ${o.revoked_reason}` : null,
  ].filter(Boolean).join("\n");
  return (
    <span title={title || undefined} data-testid="ownership-pill" data-status={o.status}>
      <Pill tone={tone} icon={icon}>{LABEL[o.status]}</Pill>
    </span>
  );
}

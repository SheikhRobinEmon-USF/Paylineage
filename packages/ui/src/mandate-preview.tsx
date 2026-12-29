"use client";

import { digest } from "@paylineage/canonical";
import type { PolicyRuntime } from "@paylineage/policy-runtime";
import { type FormEvent, useState } from "react";
import { money } from "./format";
import { BASE, NOW_MS, PRESETS, buildInput } from "./lab-model";
import { Banner, Button, DecisionBadge, Panel } from "./primitives";
import { useEnv } from "./shell";
import type { AgentView, MandateView } from "./types";

const FIXTURES = [
  { id: "M01", label: "Recurring supplies", amount: 1_200_000, preset: "L1" },
  { id: "M02", label: "Maintenance invoice", amount: 1_600_000, preset: "L1" },
  { id: "M03", label: "Packaging order", amount: 2_000_000, preset: "L1" },
  { id: "M04", label: "Replacement inventory", amount: 2_400_000, preset: "L1" },
  { id: "M05", label: "Equipment order", amount: 5_200_000, preset: "L1" },
  { id: "M06", label: "Bulk purchase", amount: 6_000_000, preset: "L1" },
  { id: "M07", label: "Account outside supplier master", amount: 1_800_000, preset: "S2" },
  { id: "M08", label: "Duplicate invoice", amount: 1_200_000, preset: "S3" },
] as const;

async function replay(
  policy: PolicyRuntime, agent: AgentView, current: MandateView,
  perProposal: number, daily: number, referenceTime: number,
) {
  const baseline = {
    mandate_id: current.id,
    version: current.version,
    agent_id: agent.id,
    permitted_operations: current.permitted_operations,
    forbidden_operations: current.forbidden_operations,
    supplier_scope: current.supplier_scope,
    per_proposal_ceiling_minor: current.per_proposal_ceiling_minor,
    daily_ceiling_minor: current.daily_ceiling_minor,
    approver_role: current.approver_role,
    second_approver_above_minor: current.second_approver_above_minor,
    not_before_ms: Date.parse(current.not_before ?? ""),
    expires_at_ms: Date.parse(current.expires_at ?? ""),
    revoked: current.revoked_at !== null,
  };
  const candidate = {
    ...baseline,
    version: current.version + 1,
    per_proposal_ceiling_minor: perProposal,
    daily_ceiling_minor: daily,
  };
  return Promise.all(FIXTURES.map(async (fixture) => {
    const preset = PRESETS.find(({ id }) => id === fixture.preset);
    if (!preset) throw new Error(`Missing Attack Lab fixture ${fixture.preset}`);
    const { input, record } = await buildInput({ ...BASE, ...preset.c }, fixture.amount);
    const evaluate = async (mandate: typeof baseline) => {
      const simulatedRecord = {
        ...record, payment_id: fixture.id, invoice_id: `INV-${fixture.id}`,
        mandate_version: mandate.version, agent_id: agent.id, policy_sha256: policy.sha256,
      };
      const result = policy.evaluate({
        ...input, now_ms: referenceTime,
        payment: {
          ...input.payment, mandate,
          agent: { agent_id: agent.id, signature_valid: agent.active },
          record: {
            ...input.payment.record, payment_id: simulatedRecord.payment_id, invoice_id: simulatedRecord.invoice_id,
            mandate_version: mandate.version, digest: await digest(simulatedRecord),
          },
        },
      });
      if (result.policyVersion === "unknown") throw new Error("The policy could not evaluate this preview.");
      return result;
    };
    const [before, after] = await Promise.all([evaluate(baseline), evaluate(candidate)]);
    const outcome = before.decision !== "allow" && after.decision === "allow" ? "Newly allowed"
      : before.decision === "allow" && after.decision !== "allow" ? "Newly blocked" : "Unchanged eligibility";
    return { ...fixture, before, after, outcome };
  }));
}

function toMinor(value: string): number {
  const match = /^(\d+)(?:\.(\d{1,2}))?$/.exec(value.trim());
  if (!match) throw new Error("Enter a nonnegative USD amount with up to two decimal places.");
  const minor = BigInt(match[1]!) * 100n + BigInt((match[2] ?? "").padEnd(2, "0"));
  if (minor > BigInt(Number.MAX_SAFE_INTEGER)) throw new Error("The amount exceeds the policy’s supported range.");
  return Number(minor);
}

export function MandateImpactPreview({ agent, current, policy, policyError }: {
  agent: AgentView; current: MandateView; policy: PolicyRuntime | null; policyError: string | null;
}) {
  const { source } = useEnv();
  const [proposalText, setProposalText] = useState(String(current.per_proposal_ceiling_minor / 100));
  const [dailyText, setDailyText] = useState(String(current.daily_ceiling_minor / 100));
  const [result, setResult] = useState<{ rows: Awaited<ReturnType<typeof replay>>; perProposal: number; daily: number; sha: string } | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function run(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!policy || policyError || busy) return;
    setBusy(true);
    setError(null);
    setResult(null);
    try {
      const perProposal = toMinor(proposalText);
      const daily = toMinor(dailyText);
      const at = source.mode === "demo" ? Math.max(NOW_MS, Date.parse(current.not_before ?? "")) : Date.now();
      const rows = await replay(policy, agent, current, perProposal, daily, at);
      setResult({ rows, perProposal, daily, sha: policy.sha256 });
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  const fieldClass = "rounded-md border border-line-strong bg-surface px-2 py-1.5 text-[13px]";
  return (
    <Panel className="mt-4" title="Agent Mandate Change Impact Preview">
      <p className="mb-3 text-[12.5px] text-muted">
        Replay eight fictional proposals against mandate v{current.version} and draft limits. Each proposal is tested
        independently with an empty daily ledger. This preview checks proposal-stage eligibility.
      </p>
      <form onSubmit={run} className="grid items-end gap-2 sm:grid-cols-[1fr_1fr_auto]">
        <label className="flex flex-col gap-1 text-[12px]">
          Proposed per-payment limit (USD)
          <input className={fieldClass} inputMode="decimal" value={proposalText} maxLength={20} required
            disabled={busy} onChange={(e) => { setProposalText(e.target.value); setResult(null); }} />
        </label>
        <label className="flex flex-col gap-1 text-[12px]">
          Proposed daily limit (USD)
          <input className={fieldClass} inputMode="decimal" value={dailyText} maxLength={20} required
            disabled={busy} onChange={(e) => { setDailyText(e.target.value); setResult(null); }} />
        </label>
        <Button type="submit" variant="primary" isDisabled={!policy || !!policyError || busy}>
          {busy ? "Evaluating…" : "Preview mandate change"}
        </Button>
      </form>
      {(error || policyError) && <div className="mt-3"><Banner tone="deny">{error || policyError}</Banner></div>}
      {result && (
        <div className="mt-4">
          <div role="status" className="grid gap-2 sm:grid-cols-3">
            {(["Newly allowed", "Newly blocked", "Unchanged eligibility"] as const).map((outcome) => {
              const rows = result.rows.filter((row) => row.outcome === outcome);
              return (
                <div key={outcome} className="rounded-md border border-line bg-surface-2 p-2">
                  <div className="text-[12px] text-muted">{outcome}</div>
                  <div className="font-semibold">{rows.length} · {money(rows.reduce((sum, row) => sum + row.amount, 0))}</div>
                </div>
              );
            })}
          </div>
          <p className="my-2 text-[12px] text-muted">
            Per payment {money(current.per_proposal_ceiling_minor)} → {money(result.perProposal)}.
            Daily {money(current.daily_ceiling_minor)} → {money(result.daily)}.
            Policy <span className="num" title={result.sha}>{result.sha.slice(0, 12)}</span>.
          </p>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-[12px]" aria-label="Mandate preview fixture decisions">
              <thead><tr>{["Fixture", "Payment value", "Current decision", "Draft decision", "Impact"].map((name) =>
                <th key={name} className="p-2 text-muted" scope="col">{name}</th>)}</tr></thead>
              <tbody>
                {result.rows.map((row) => (
                  <tr key={row.id} className="border-t border-line align-top">
                    <th scope="row" className="p-2 font-medium">{row.id} · {row.label}</th>
                    <td className="whitespace-nowrap p-2">{money(row.amount)}</td>
                    {[row.before, row.after].map((decision, index) => (
                      <td key={index} className="p-2">
                        <DecisionBadge decision={decision.decision} />
                        {decision.reasons.length > 0 && <p className="mt-1 text-muted">{decision.reasons.join(", ")}</p>}
                      </td>
                    ))}
                    <td className="p-2">{row.outcome}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <p className="mt-2 text-[12px] text-muted">Approvals and permits are still required. A new mandate version makes payment records bound to an older version stale.</p>
        </div>
      )}
    </Panel>
  );
}

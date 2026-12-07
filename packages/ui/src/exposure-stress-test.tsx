"use client";

import type { PolicyRuntime } from "@paylineage/policy-runtime";
import { useEffect, useState } from "react";
import { BASE, PRESETS, buildInput } from "./lab-model";
import { Banner, DecisionBadge, Money, Panel } from "./primitives";

// Fixture labels are independent of policy decisions. The recurring invoice is
// the only legitimate record in this batch.
const BATCH = ["L1", "S2", "S3", "S7", "S10", "S11", "S12", "R1"];

async function evaluateBatch(policy: PolicyRuntime) {
  return Promise.all(BATCH.map(async (id) => {
    const preset = PRESETS.find((candidate) => candidate.id === id);
    if (!preset) throw new Error("Fictional payment record is missing");
    const scenario = { ...BASE, ...preset.c };
    const full = await buildInput(scenario);
    const proposal = scenario.stage === "evaluate" ? full : await buildInput({ ...scenario, stage: "evaluate" });
    const proposalDecision = policy.evaluate(proposal.input);
    const fullDecision = policy.evaluate(full.input);
    if ([proposalDecision, fullDecision].some((result) => result.policyVersion === "unknown")) {
      throw new Error("Could not verify policy decisions for the fictional batch");
    }
    return {
      id,
      title: preset.title,
      amount: full.record.amount_minor,
      suspicious: id !== "L1",
      proposalDecision,
      fullDecision,
      stage: scenario.stage,
    };
  }));
}

type Batch = Awaited<ReturnType<typeof evaluateBatch>>;

export function ExposureStressTest({ policy, loadError }: { policy: PolicyRuntime | null; loadError: string | null }) {
  const [result, setResult] = useState<{ policy: PolicyRuntime; batch?: Batch; error?: string } | null>(null);
  useEffect(() => {
    if (!policy || policy.loadError) return;
    let active = true;
    void evaluateBatch(policy).then(
      (batch) => active && setResult({ policy, batch }),
      (error: Error) => active && setResult({ policy, error: error.message }),
    );
    return () => { active = false; };
  }, [policy]);

  const batch = result?.policy === policy ? result?.batch : undefined;
  const error = loadError ?? (result?.policy === policy ? result?.error : undefined);
  const batchValue = batch?.reduce((sum, row) => sum + row.amount, 0) ?? 0;
  const suspicious = batch?.filter((row) => row.suspicious) ?? [];
  const totals = [
    { label: "No controls", amount: suspicious.reduce((sum, row) => sum + row.amount, 0) },
    { label: "Proposal checks only", amount: suspicious.reduce((sum, row) => sum + (row.proposalDecision.decision === "allow" ? row.amount : 0), 0) },
    { label: "Full stage checks", amount: suspicious.reduce((sum, row) => sum + (row.proposalDecision.decision === "allow" && row.fullDecision.decision === "allow" ? row.amount : 0), 0) },
  ];

  return (
    <Panel title="Payment Exposure Stress Test">
      <p className="mb-3 text-[12.5px] text-ink-2">
        Compare potential exposure for the same fictional batch. Each total adds the value of flagged records that pass
        that profile. Proposal checks use the recorded payment facts at proposal. Full checks also evaluate each record
        at its seeded stage. No payments are executed in this comparison.
      </p>
      {error ? <Banner tone="deny">Exposure unavailable. {error}</Banner> : batch ? (
        <>
          <p className="mb-2 text-[12.5px] text-muted">{batch.length} simulated records · Batch value <Money minor={batchValue} /></p>
          <dl className="mb-3 grid gap-2 sm:grid-cols-3">
            {totals.map(({ label, amount }) => (
              <div key={label} className="rounded-md border border-line bg-surface-2 p-3">
                <dt className="text-[12px] text-muted">{label}</dt>
                <dd className="text-base font-semibold"><Money minor={amount} /></dd>
              </div>
            ))}
          </dl>
          <details>
            <summary className="cursor-pointer text-[13px] font-medium">Inspect simulated payment records</summary>
            <div className="mt-2 overflow-x-auto">
              <table className="w-full text-left text-[12px]" aria-label="Payment exposure reconciliation">
                <thead className="text-muted">
                  <tr>
                    {["Scenario", "Payment value", "Flag", "Proposal checks", "Full stage checks"].map((title) => (
                      <th key={title} scope="col" className="p-2">{title}</th>
                    ))}
                  </tr>
                </thead>
                <tbody>
                  {batch.map((row) => (
                    <tr key={row.id} className="border-t border-line">
                      <th scope="row" className="p-2 font-medium">{row.title}</th>
                      <td className="whitespace-nowrap p-2"><Money minor={row.amount} /></td>
                      <td className="p-2">{row.suspicious ? "Flagged" : "Legitimate"}</td>
                      <td className="p-2"><DecisionBadge decision={row.proposalDecision.decision} /></td>
                      <td className="p-2">
                        <DecisionBadge decision={row.fullDecision.decision} />
                        <span className="ml-1 text-muted">{row.stage === "evaluate" ? "proposal" : row.stage === "execute" ? "execution" : "permit"}</span>
                        {row.fullDecision.reasons.length > 0 && <p className="mt-1 text-muted">{row.fullDecision.reasons.join(", ")}</p>}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </details>
        </>
      ) : <p role="status" className="text-[12.5px] text-muted">Calculating simulated exposure…</p>}
    </Panel>
  );
}

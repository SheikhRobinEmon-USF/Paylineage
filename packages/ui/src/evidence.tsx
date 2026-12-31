"use client";

import { CircleCheck, CircleDashed, CircleMinus, CircleX, Download } from "lucide-react";
import { Fragment, useEffect, useState } from "react";
import { when } from "./format";
import { Banner, Button, Panel, Pill, type Tone } from "./primitives";
import { useEnv } from "./shell";
import type { ControlEvidence, ControlEvidenceReport, EvidenceStatus, PaymentEvidence } from "./types";

const LABEL: Record<EvidenceStatus, string> = {
  present: "Evidence present",
  missing: "Evidence missing",
  invalid: "Evidence invalid",
  not_applicable: "Not applicable",
};
const TONE_OF: Record<EvidenceStatus, Tone> = { present: "allow", missing: "hold", invalid: "deny", not_applicable: "neutral" };
const ICON: Record<EvidenceStatus, typeof CircleCheck> = { present: CircleCheck, missing: CircleDashed, invalid: CircleX, not_applicable: CircleMinus };

function StatusPill({ c }: { c: ControlEvidence }) {
  const Icon = ICON[c.status];
  return (
    <span data-testid="evidence-status" data-status={c.status}>
      <Pill tone={TONE_OF[c.status]} icon={<Icon size={12} aria-hidden />}>{LABEL[c.status]}</Pill>
    </span>
  );
}

function download(report: ControlEvidenceReport) {
  const blob = new Blob([JSON.stringify(report, null, 2)], { type: "application/json" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = `paylineage-control-evidence-${report.generated_at_ms}.json`;
  a.click();
  URL.revokeObjectURL(url);
}

function Detail({ p }: { p: PaymentEvidence }) {
  return (
    <div className="grid gap-2 py-2 sm:grid-cols-2 xl:grid-cols-3">
      {p.controls.map((c) => (
        <div key={c.control_id} className="rounded-md border border-line p-2 text-[12px]">
          <div className="flex flex-wrap items-center gap-1.5">
            <span className="font-medium">{c.control_id} {c.name}</span>
            <StatusPill c={c} />
          </div>
          {c.evidence.length > 0 && (
            <ul className="mt-1.5 flex flex-col gap-0.5">
              {c.evidence.map((e) => (
                <li key={`${e.event_id}-${e.seq}`} className="num text-[11.5px] text-ink-2">#{e.seq} {e.kind} <span className="text-muted">{when(e.at)}</span></li>
              ))}
            </ul>
          )}
          {c.missing.length > 0 && <div className="mt-1.5 text-[11.5px] text-hold-ink">Missing: {c.missing.join("; ")}</div>}
          {c.note && <div className="mt-1 text-[11.5px] text-muted">{c.note}</div>}
        </div>
      ))}
    </div>
  );
}

/** Display only. The report is computed by the backend from the audit chain; it never changes authorization. */
export function ControlEvidencePanel() {
  const { source, version } = useEnv();
  const [r, setR] = useState<ControlEvidenceReport | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [open, setOpen] = useState<string | null>(null);
  useEffect(() => {
    source.controlEvidence().then(setR, (e: Error) => setErr(e.message));
  }, [source, version]);
  if (err) return <div className="mb-4"><Banner tone="hold">Control evidence is not available for your role: {err}</Banner></div>;
  if (!r) return <div className="mb-4 text-[13px] text-muted">Loading control evidence…</div>;
  const t = r.totals;
  return (
    <Panel
      className="mb-4"
      title={<span>Control evidence coverage <span className="num ml-1 text-muted">{t.present} of {t.applicable} controls ({t.coverage_pct}%)</span></span>}
      actions={<Button onPress={() => download(r)}><Download size={14} aria-hidden /> Export JSON evidence report</Button>}
    >
      <div className="mb-3 flex flex-col gap-2">
        <Banner tone="hold">{r.disclaimer}</Banner>
        {source.mode === "demo" && <p className="text-[11.5px] text-muted">Recorded from the Python backend when this demo was built. Actions you take here are not added to it.</p>}
      </div>
      <div className="mb-3 grid gap-2 sm:grid-cols-3 xl:grid-cols-5">
        {r.controls.map((c) => {
          const s = t.per_control[c.control_id];
          return (
            <div key={c.control_id} className="rounded-md border border-line p-2" title={c.requirement}>
              <div className="text-[11.5px] text-muted">{c.control_id} · {c.invariant}</div>
              <div className="text-[13px] font-medium">{c.name}</div>
              <div className="num mt-1 text-[12px]">{s?.present ?? 0} of {s?.applicable ?? 0} with evidence</div>
              {(s?.missing ?? 0) + (s?.invalid ?? 0) > 0 && <div className="num text-[11.5px] text-hold-ink">{s?.missing ?? 0} missing, {s?.invalid ?? 0} invalid</div>}
            </div>
          );
        })}
      </div>
      <div className="overflow-x-auto">
        <table className="w-full min-w-[760px] text-[12.5px]">
          <caption className="sr-only">Control evidence by payment</caption>
          <thead>
            <tr className="border-b border-line text-left text-[11.5px] text-muted">
              <th scope="col" className="px-2 py-2 font-medium">Payment</th>
              {r.controls.map((c) => <th key={c.control_id} scope="col" className="px-2 py-2 font-medium">{c.name}</th>)}
              <th scope="col" className="px-2 py-2 text-right font-medium">Coverage</th>
            </tr>
          </thead>
          <tbody>
            {r.payments.map((p) => (
              <Fragment key={p.payment_id}>
                <tr className="border-b border-line align-top">
                  <th scope="row" className="px-2 py-1.5 text-left font-normal">
                    <button type="button" className="text-left text-brand underline-offset-2 hover:underline" aria-expanded={open === p.payment_id} onClick={() => setOpen(open === p.payment_id ? null : p.payment_id)}>
                      <span className="num">{p.invoice_number ?? p.payment_id.slice(-8)}</span>
                    </button>
                    <div className="text-[11px] text-muted">{p.state.replace(/_/g, " ")}</div>
                  </th>
                  {p.controls.map((c) => <td key={c.control_id} className="px-2 py-1.5"><StatusPill c={c} /></td>)}
                  <td className="num px-2 py-1.5 text-right">{p.coverage.present} of {p.coverage.applicable}</td>
                </tr>
                {open === p.payment_id && (
                  <tr className="border-b border-line">
                    <td colSpan={r.controls.length + 2} className="px-2"><Detail p={p} /></td>
                  </tr>
                )}
              </Fragment>
            ))}
          </tbody>
        </table>
      </div>
      <p className="mt-2 text-[11.5px] text-muted">Whether a control applies comes from the payment and execution records, never from the audit events, so a deleted event cannot hide a control. Missing or inconsistent evidence is never counted as passed.</p>
    </Panel>
  );
}

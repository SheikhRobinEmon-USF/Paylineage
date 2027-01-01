"use client";

import { CircleCheck, CircleDashed, CircleHelp, CircleX, Copy, Download, Landmark } from "lucide-react";
import { useEffect, useState } from "react";
import { money, when } from "./format";
import { Banner, Button, Panel, Pill, Stat, type Tone } from "./primitives";
import { PageHeader, useEnv } from "./shell";
import type { ReconDisposition, ReconException, ReconOutcome, ReconciliationReport } from "./types";

const LABEL: Record<ReconOutcome, string> = {
  matched: "Matched",
  mismatch: "Mismatch",
  duplicate: "Duplicate",
  missing: "Missing",
  pending: "Pending",
  unrecognized: "Unrecognized",
};
const TONE: Record<ReconOutcome, Tone> = {
  matched: "allow",
  mismatch: "deny",
  duplicate: "deny",
  missing: "hold",
  pending: "neutral",
  unrecognized: "deny",
};
const ICON: Record<ReconOutcome, typeof CircleCheck> = {
  matched: CircleCheck,
  mismatch: CircleX,
  duplicate: Copy,
  missing: CircleDashed,
  pending: CircleDashed,
  unrecognized: CircleHelp,
};
const DISPOSITIONS: { value: ReconDisposition; label: string }[] = [
  { value: "bank_error_confirmed", label: "Bank error confirmed" },
  { value: "funds_recovered", label: "Funds recovered" },
  { value: "duplicate_recalled", label: "Duplicate recalled" },
  { value: "written_off", label: "Written off" },
];

const FIELD: Record<string, string> = {
  amount_minor: "amount",
  currency: "currency",
  beneficiary_fingerprint: "beneficiary",
  bank_reference: "bank reference",
  end_to_end_reference: "end-to-end reference",
  "value_date before execution": "value date before execution",
};
const fields = (d: string[]) => d.map((x) => FIELD[x] ?? x).join(", ");

function Outcome({ o }: { o: ReconOutcome }) {
  const Icon = ICON[o];
  return (
    <span data-testid="recon-outcome" data-outcome={o}>
      <Pill tone={TONE[o]} icon={<Icon size={12} aria-hidden />}>{LABEL[o]}</Pill>
    </span>
  );
}

function download(r: ReconciliationReport) {
  const blob = new Blob([JSON.stringify(r, null, 2)], { type: "application/json" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = `paylineage-reconciliation-${r.generated_at_ms}.json`;
  a.click();
  URL.revokeObjectURL(url);
}

function minutes(m: number | null): string {
  if (m === null) return "none resolved";
  return m < 90 ? `${m} min` : `${(m / 60).toFixed(1)} h`;
}

function Resolve({ x, onDone }: { x: ReconException; onDone: () => void }) {
  const { source } = useEnv();
  const [disposition, setDisposition] = useState<ReconDisposition>("bank_error_confirmed");
  const [note, setNote] = useState("");
  const [err, setErr] = useState<string | null>(null);
  if (!source.resolveReconciliation) return null;
  const submit = () => {
    setErr(null);
    source.resolveReconciliation!(x.record_id, disposition, note).then(onDone, (e: Error) => setErr(e.message));
  };
  return (
    <div className="flex flex-wrap items-center gap-1.5">
      <label className="sr-only" htmlFor={`d-${x.record_id}`}>Disposition</label>
      <select id={`d-${x.record_id}`} className="rounded border border-line bg-surface px-1.5 py-1 text-[12px]" value={disposition} onChange={(e) => setDisposition(e.target.value as ReconDisposition)}>
        {DISPOSITIONS.map((d) => <option key={d.value} value={d.value}>{d.label}</option>)}
      </select>
      <label className="sr-only" htmlFor={`n-${x.record_id}`}>Note</label>
      <input id={`n-${x.record_id}`} className="w-40 rounded border border-line bg-surface px-1.5 py-1 text-[12px]" placeholder="Note" value={note} onChange={(e) => setNote(e.target.value)} />
      <Button onPress={submit} isDisabled={note.trim().length < 3}>Resolve</Button>
      {err && <span className="text-[11.5px] text-deny-ink">{err}</span>}
    </div>
  );
}

/** Display only. The backend reconciles against signed statements; nothing here changes authorization. */
export function Reconciliation() {
  const { source, version, me, refresh } = useEnv();
  const [r, setR] = useState<ReconciliationReport | null>(null);
  const [err, setErr] = useState<string | null>(null);
  useEffect(() => {
    source.reconciliation().then(setR, (e: Error) => setErr(e.message));
  }, [source, version]);
  const header = <PageHeader title="Reconciliation" question="Did the bank settle exactly what was authorized? Signed statements from the simulated bank, matched to executions." actions={r ? <Button onPress={() => download(r)}><Download size={14} aria-hidden /> Export JSON</Button> : undefined} />;
  if (err) return <div>{header}<Banner tone="hold">Reconciliation is not available for your role: {err}</Banner></div>;
  if (!r) return <div>{header}<p className="text-[13px] text-muted">Loading reconciliation…</p></div>;
  const t = r.totals;
  const unmatched = Object.entries(t.unmatched_settlement_minor);
  const canResolve = source.mode !== "demo" && (me?.roles.includes("analyst") ?? false);
  const byPayment = new Map(r.payments.map((p) => [p.payment_id, p]));
  return (
    <div>
      {header}
      <div className="mb-3 flex flex-col gap-2">
        <Banner tone="hold" icon={<Landmark size={15} aria-hidden />}>{r.disclaimer}</Banner>
        {r.integrity.length > 0 && <Banner tone="deny">Integrity problems: {r.integrity.join("; ")}</Banner>}
        {source.mode === "demo" && <p className="text-[11.5px] text-muted">Recorded from the Python backend when this demo was built.</p>}
      </div>
      <div className="mb-4 grid gap-2 sm:grid-cols-2 xl:grid-cols-4">
        <Stat label="Reconciliation coverage" value={`${t.coverage_pct}%`} hint={`${t.matched} of ${t.executed} executed payments matched`} tone={t.matched === t.executed ? "allow" : "hold"} />
        <Stat label="Unmatched settlement value" value={unmatched.length ? unmatched.map(([c, v]) => money(v, c)).join(", ") : money(0)} hint={`${t.unrecognized_lines} unrecognized, ${t.duplicate} duplicate, ${t.mismatch} mismatched`} tone={unmatched.length ? "deny" : "allow"} />
        <Stat label="Open exceptions" value={String(t.open_exceptions)} hint={`${t.missing} missing, ${t.pending} pending within ${r.settlement_days} days`} tone={t.open_exceptions ? "deny" : "allow"} />
        <Stat label="Median resolution time" value={minutes(t.median_resolution_minutes)} hint={`${t.resolved_exceptions} resolved`} />
      </div>

      <Panel className="mb-4" dense title="Settlement reconciliation">
        <div className="overflow-x-auto">
          <table className="w-full min-w-[720px] text-[12.5px]">
            <caption className="sr-only">Authorized payments and bank settlements</caption>
            <thead>
              <tr className="border-b border-line text-left text-[11.5px] text-muted">
                <th scope="col" className="px-3 py-2 font-medium">Payment</th>
                <th scope="col" className="px-3 py-2 text-right font-medium">Authorized</th>
                <th scope="col" className="px-3 py-2 text-right font-medium">Settled</th>
                <th scope="col" className="px-3 py-2 font-medium">Status</th>
                <th scope="col" className="px-3 py-2 font-medium">Differences</th>
              </tr>
            </thead>
            <tbody>
              {r.payments.map((p) => (
                <tr key={p.payment_id} className="border-b border-line">
                  <th scope="row" className="px-3 py-1.5 text-left font-normal">
                    <span className="num">{p.invoice_number ?? p.payment_id.slice(-8)}</span>
                    <div className="num text-[11px] text-muted">{p.bank_reference} · executed {p.executed_on}</div>
                  </th>
                  <td className="num px-3 py-1.5 text-right">{money(p.authorized_minor, p.currency)}</td>
                  <td className="num px-3 py-1.5 text-right">{p.settled_minor === null ? "none" : money(p.settled_minor, p.currency)}</td>
                  <td className="px-3 py-1.5"><Outcome o={p.outcome} /></td>
                  <td className="px-3 py-1.5 text-[11.5px] text-ink-2">{fields(p.differences) || (p.line_ids.length > 1 ? `${p.line_ids.length} bank lines` : "")}</td>
                </tr>
              ))}
              {r.lines.filter((l) => l.outcome === "unrecognized").map((l) => (
                <tr key={l.line_id} className="border-b border-line last:border-0">
                  <th scope="row" className="px-3 py-1.5 text-left font-normal">
                    <span className="text-muted">No authorized payment</span>
                    <div className="num text-[11px] text-muted">{l.bank_reference} · value {l.value_date}</div>
                  </th>
                  <td className="num px-3 py-1.5 text-right text-muted">none</td>
                  <td className="num px-3 py-1.5 text-right">{money(l.amount_minor, l.currency)}</td>
                  <td className="px-3 py-1.5"><Outcome o="unrecognized" /></td>
                  <td className="px-3 py-1.5 text-[11.5px] text-ink-2">{l.note}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Panel>

      <Panel className="mb-4" dense title="Exceptions">
        {r.exceptions.length === 0 ? (
          <p className="px-3 py-2 text-[12.5px] text-muted">No exceptions recorded.</p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full min-w-[720px] text-[12.5px]">
              <caption className="sr-only">Reconciliation exceptions</caption>
              <thead>
                <tr className="border-b border-line text-left text-[11.5px] text-muted">
                  <th scope="col" className="px-3 py-2 font-medium">Exception</th>
                  <th scope="col" className="px-3 py-2 font-medium">Payment</th>
                  <th scope="col" className="px-3 py-2 text-right font-medium">Bank amount</th>
                  <th scope="col" className="px-3 py-2 font-medium">Raised</th>
                  <th scope="col" className="px-3 py-2 font-medium">Resolution</th>
                </tr>
              </thead>
              <tbody>
                {r.exceptions.map((x) => (
                  <tr key={x.record_id} className="border-b border-line last:border-0 align-top">
                    <td className="px-3 py-1.5"><Outcome o={x.outcome} />{!x.current && <div className="mt-1 text-[11px] text-muted">Superseded by a later statement</div>}</td>
                    <td className="num px-3 py-1.5">{x.payment_id ? (byPayment.get(x.payment_id)?.invoice_number ?? x.payment_id.slice(-8)) : "none"}</td>
                    <td className="num px-3 py-1.5 text-right">{money(x.amount_minor, x.currency ?? "USD")}</td>
                    <td className="num px-3 py-1.5 text-muted">{when(x.raised_at)}</td>
                    <td className="px-3 py-1.5">
                      {x.resolved_at ? (
                        <span className="text-[12px]">{DISPOSITIONS.find((d) => d.value === x.disposition)?.label} <span className="num text-muted">{when(x.resolved_at)}</span></span>
                      ) : canResolve && x.current ? (
                        <Resolve x={x} onDone={refresh} />
                      ) : (
                        <span className="text-[12px] text-hold-ink">Open</span>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Panel>

      <Panel dense title="Statements">
        <ul className="flex flex-col">
          {r.statements.map((s) => (
            <li key={s.statement_id} className="flex flex-wrap items-center gap-2 border-b border-line px-3 py-1.5 text-[12.5px] last:border-0">
              <span className="num">{s.statement_id}</span>
              <span className="text-muted">{s.period_from} to {s.period_to}, {s.line_count} lines, key <span className="num">{s.key_id}</span></span>
              <Pill tone={s.verified ? "allow" : "deny"}>{s.verified ? "Signature verified" : "Does not verify"}</Pill>
            </li>
          ))}
          {r.statements.length === 0 && <li className="px-3 py-2 text-[12.5px] text-muted">No statements imported yet.</li>}
        </ul>
      </Panel>
      <p className="mt-2 text-[11.5px] text-muted">Every report verifies each stored statement again against the configured bank key. Resolving an exception records a disposition. It never turns an exception into a match.</p>
    </div>
  );
}

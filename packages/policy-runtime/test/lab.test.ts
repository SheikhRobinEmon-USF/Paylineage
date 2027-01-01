/**
 * The Attack Lab builds policy inputs in the browser. Every preset and every
 * ownership option must pass the input schema (never POLICY_ERROR) and the
 * ownership gate (ADR-017) must decide as the backend does. Display only.
 */
import { readFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { beforeAll, describe, expect, it } from "vitest";
import { BASE, type LabCase, type OwnershipCase, PRESETS, buildInput } from "../../ui/src/lab-model.ts";
import { createPolicyRuntime, type PolicyArtifacts, type PolicyRuntime } from "../src/index.ts";

const policyDir = resolve(import.meta.dirname, "../../../policy");
const read = (p: string): unknown => JSON.parse(readFileSync(join(policyDir, p), "utf8"));

let rt: PolicyRuntime;
beforeAll(async () => {
  rt = await createPolicyRuntime({
    wasm: readFileSync(join(policyDir, "dist/policy.wasm")),
    expectedSha256: readFileSync(join(policyDir, "dist/policy.sha256"), "utf8").split(/\s+/)[0] ?? "",
    inputSchema: read("schema/input.v1.json") as object,
    outputSchema: read("schema/output.v1.json") as object,
    reasonCodes: read("schema/reason_codes.v1.json") as PolicyArtifacts["reasonCodes"],
  });
});

async function decide(c: Partial<LabCase>) {
  const { input } = await buildInput({ ...BASE, ...c });
  return rt.evaluate(input);
}

describe("attack lab inputs", () => {
  it.each(PRESETS.map((p) => [p.id, p] as const))("preset %s is schema valid", async (_id, p) => {
    const d = await decide(p.c);
    expect(d.reasons).not.toContain("POLICY_ERROR");
    expect(d.reasons).not.toContain("INPUT_INVALID");
  });

  it("L1 with a valid attestation is allowed", async () => {
    expect((await decide({})).decision).toBe("allow");
  });

  const cases: [OwnershipCase, string, string][] = [
    ["mismatch", "deny", "OWNERSHIP_MISMATCH"],
    ["revoked", "deny", "OWNERSHIP_ATTESTATION_REVOKED"],
    ["bad_signature", "deny", "OWNERSHIP_ATTESTATION_INVALID"],
    ["missing", "hold", "OWNERSHIP_ATTESTATION_MISSING"],
    ["expired", "hold", "OWNERSHIP_ATTESTATION_EXPIRED"],
  ];
  it.each(cases)("test_I2_ownership_%s_blocks", async (o, decision, code) => {
    const d = await decide({ ownership: o });
    expect(d.decision).toBe(decision);
    expect(d.reasons).toContain(code);
  });

  it("test_I4_ownership_revoked_after_permit_blocks_execution", async () => {
    const d = await decide({ stage: "execute", approval: "valid", ownership: "revoked" });
    expect(d.decision).toBe("deny");
    expect(d.reasons).toContain("OWNERSHIP_ATTESTATION_REVOKED");
  });

  it("pre-gate account follows the existing rules", async () => {
    expect((await decide({ ownership: "pre_gate" })).decision).toBe("allow");
  });
});

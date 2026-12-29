"use client";

import { type PolicyRuntime, createPolicyRuntime, precompiledValidators } from "@paylineage/policy-runtime";
import { useEffect, useState } from "react";
import reasonCodes from "../../../policy/schema/reason_codes.v1.json";
import { useEnv } from "./shell";

export function useBrowserPolicy(enabled = true): { rt: PolicyRuntime | null; error: string | null } {
  const { source, policy } = useEnv();
  const [rt, setRt] = useState<PolicyRuntime | null>(null);
  const [error, setError] = useState<string | null>(null);
  useEffect(() => {
    if (!enabled || !policy) return;
    let alive = true;
    void source.policyWasm().then(async ({ bytes }) => {
      const r = await createPolicyRuntime({ wasm: bytes, expectedSha256: policy.sha256, validators: precompiledValidators, reasonCodes: reasonCodes as never });
      if (!alive) return;
      setRt(r);
      setError(r.loadError);
    }).catch((e: Error) => alive && setError(e.message));
    return () => {
      alive = false;
    };
  }, [source, policy, enabled]);
  return { rt, error };
}

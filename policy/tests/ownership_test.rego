package paylineage_test

import rego.v1

# Independent ownership attestation (ADR-017).

ben(own_overrides) := object.union(
	payment.beneficiary,
	{"ownership": object.union(ownership, own_overrides)},
)

# object.union merges nested objects, so removing a key needs the whole input rebuilt.
pay_ben(b) := object.union(
	object.remove(base, ["payment"]),
	{"payment": object.union(object.remove(payment, ["beneficiary"]), {"beneficiary": b})},
)

steward(own) := onb({
	"action": "steward_approve",
	"actor_id": "u-stw-1",
	"actor_roles": ["steward"],
	"ownership": own,
})

# ---------- payment ----------

test_I2_valid_attestation_allows if {
	decided(pay({}), "allow")
}

test_I2_missing_attestation_holds if {
	b := object.union(payment.beneficiary, {"ownership": null})
	d := eval(pay({"beneficiary": b}))
	d.decision == "hold"
	d.reasons == ["OWNERSHIP_ATTESTATION_MISSING"]
}

test_I2_owner_mismatch_denies if {
	d := eval(pay({"beneficiary": ben({"result": "owner_mismatch"})}))
	d.decision == "deny"
	d.reasons == ["OWNERSHIP_MISMATCH"]
}

test_I2_no_record_denies if {
	d := eval(pay({"beneficiary": ben({"result": "no_record"})}))
	d.reasons == ["OWNERSHIP_MISMATCH"]
}

test_I8_unknown_result_denies if {
	has(pay({"beneficiary": ben({"result": "probably_fine"})}), "OWNERSHIP_MISMATCH")
	decided(pay({"beneficiary": ben({"result": "probably_fine"})}), "deny")
}

test_I9_bad_signature_denies if {
	d := eval(pay({"beneficiary": ben({"signature_valid": false})}))
	d.decision == "deny"
	d.reasons == ["OWNERSHIP_ATTESTATION_INVALID"]
}

test_I9_unknown_schema_or_source_denies if {
	has(pay({"beneficiary": ben({"schema": "other.v9"})}), "OWNERSHIP_ATTESTATION_INVALID")
	has(pay({"beneficiary": ben({"source": "invoice"})}), "OWNERSHIP_ATTESTATION_INVALID")
}

test_I2_attestation_for_other_account_denies if {
	has(pay({"beneficiary": ben({"account_id": "acct-other"})}), "OWNERSHIP_ATTESTATION_INVALID")
}

test_I2_attestation_for_other_supplier_denies if {
	has(pay({"beneficiary": ben({"supplier_id": "sup-other"})}), "OWNERSHIP_ATTESTATION_INVALID")
}

test_I2_legal_entity_changed_since_attestation_denies if {
	has(pay({"beneficiary": ben({"expected_legal_entity_id": "REG-OTHER-9"})}), "OWNERSHIP_ATTESTATION_INVALID")
}

test_I2_no_legal_entity_on_record_denies if {
	has(
		pay({"beneficiary": ben({"legal_entity_id": "REG-X", "expected_legal_entity_id": null})}),
		"OWNERSHIP_ATTESTATION_INVALID",
	)
}

test_I2_fingerprint_mismatch_denies if {
	has(pay({"beneficiary": ben({"expected_account_fingerprint": "acct_fp_2"})}), "OWNERSHIP_ATTESTATION_INVALID")
}

test_I9_attestation_from_the_future_denies if {
	has(pay({"beneficiary": ben({"verified_at_ms": now_ms + 3600000})}), "OWNERSHIP_ATTESTATION_INVALID")
}

test_clock_skew_within_tolerance_allows if {
	decided(pay({"beneficiary": ben({"verified_at_ms": now_ms + 60000})}), "allow")
}

test_I4_expired_attestation_holds if {
	d := eval(pay({"beneficiary": ben({"expires_at_ms": now_ms})}))
	d.decision == "hold"
	d.reasons == ["OWNERSHIP_ATTESTATION_EXPIRED"]
}

test_I4_attestation_older_than_max_age_holds if {
	o := {"verified_at_ms": now_ms - (181 * day_ms), "expires_at_ms": now_ms + day_ms}
	has(pay({"beneficiary": ben(o)}), "OWNERSHIP_ATTESTATION_EXPIRED")
}

test_I4_revoked_attestation_denies if {
	d := eval(pay({"beneficiary": ben({"revoked": true})}))
	d.decision == "deny"
	d.reasons == ["OWNERSHIP_ATTESTATION_REVOKED"]
}

test_I8_revoked_flag_missing_fails_closed if {
	b := object.union(
		object.remove(payment.beneficiary, ["ownership"]),
		{"ownership": object.remove(ownership, ["revoked"])},
	)
	decided(pay_ben(b), "deny")
}

test_I4_revoked_after_approval_denies_permit if {
	has(permit_stage({"beneficiary": ben({"revoked": true})}), "OWNERSHIP_ATTESTATION_REVOKED")
	decided(permit_stage({"beneficiary": ben({"revoked": true})}), "deny")
}

test_I4_expired_before_execute_blocks if {
	decided(execute_stage({"beneficiary": ben({"expires_at_ms": now_ms - 1})}), "hold")
}

test_existing_account_follows_existing_rules if {
	b := object.union(payment.beneficiary, {"ownership_required": false, "ownership": null})
	decided(pay({"beneficiary": b}), "allow")
}

test_existing_account_still_needs_verified_status if {
	b := object.union(payment.beneficiary, {"ownership_required": false, "ownership": null, "status": "pending"})
	has(pay({"beneficiary": b}), "BENEFICIARY_NOT_VERIFIED")
}

test_I8_missing_requirement_flag_fails_closed if {
	d := eval(pay_ben(object.remove(payment.beneficiary, ["ownership_required"])))
	d.decision == "deny"
	"POLICY_UNDEFINED" in d.reasons
}

test_I8_non_boolean_requirement_flag_fails_closed if {
	b := object.union(payment.beneficiary, {"ownership_required": "no"})
	decided(pay({"beneficiary": b}), "deny")
}

test_several_problems_reported_together if {
	d := eval(pay({"beneficiary": ben({"result": "owner_mismatch", "revoked": true, "signature_valid": false})}))
	d.reasons == ["OWNERSHIP_ATTESTATION_INVALID", "OWNERSHIP_ATTESTATION_REVOKED", "OWNERSHIP_MISMATCH"]
}

# ---------- onboarding: steward approval ----------

test_I2_steward_approves_with_valid_attestation if {
	decided(steward(ownership), "allow")
}

test_I2_steward_cannot_approve_without_attestation if {
	d := eval(steward(null))
	d.decision == "deny"
	d.reasons == ["EVIDENCE_MISSING", "OWNERSHIP_ATTESTATION_MISSING"]
}

test_I2_steward_cannot_approve_on_mismatch if {
	d := eval(steward(object.union(ownership, {"result": "owner_mismatch"})))
	d.reasons == ["OWNERSHIP_MISMATCH"]
}

test_I4_steward_cannot_approve_on_expired if {
	d := eval(steward(object.union(ownership, {"expires_at_ms": now_ms - 1})))
	d.reasons == ["EVIDENCE_MISSING", "OWNERSHIP_ATTESTATION_EXPIRED"]
}

test_I2_steward_cannot_approve_other_account if {
	inp := onb({
		"action": "steward_approve",
		"actor_id": "u-stw-1",
		"actor_roles": ["steward"],
		"account_id": "acct-acme-2",
	})
	has(inp, "OWNERSHIP_ATTESTATION_INVALID")
}

test_steward_approval_of_pre_gate_case_follows_existing_rules if {
	inp := onb({
		"action": "steward_approve",
		"actor_id": "u-stw-1",
		"actor_roles": ["steward"],
		"ownership_required": false,
		"ownership": null,
	})
	decided(inp, "allow")
}

test_I8_steward_approval_without_flag_fails_closed if {
	full := steward(ownership)
	inp := object.union(
		object.remove(full, ["onboarding"]),
		{"onboarding": object.remove(full.onboarding, ["ownership_required"])},
	)
	d := eval(inp)
	d.decision == "deny"
	"POLICY_UNDEFINED" in d.reasons
}

test_other_actions_ignore_ownership if {
	decided(onb({"ownership": null}), "allow")
}

# ---------- onboarding: requesting and revoking ----------

test_verifier_requests_attestation if {
	inp := onb({"action": "request_ownership_attestation", "actor_id": "u-ver-2", "verification": null})
	decided(inp, "allow")
}

test_steward_requests_attestation if {
	inp := onb({
		"action": "request_ownership_attestation",
		"actor_id": "u-stw-1",
		"actor_roles": ["steward"],
		"verification": null,
	})
	decided(inp, "allow")
}

test_I7_requester_cannot_request_attestation_for_own_case if {
	inp := onb({
		"action": "request_ownership_attestation",
		"actor_id": "u-ap-1",
		"actor_roles": ["verifier"],
		"verification": null,
	})
	has(inp, "SOD_VIOLATION")
}

test_I7_ap_specialist_cannot_request_attestation if {
	inp := onb({
		"action": "request_ownership_attestation",
		"actor_id": "u-ap-2",
		"actor_roles": ["ap_specialist"],
		"verification": null,
	})
	has(inp, "ROLE_REQUIRED")
}

test_steward_revokes_attestation if {
	inp := onb({
		"action": "revoke_ownership_attestation",
		"actor_id": "u-stw-1",
		"actor_roles": ["steward"],
		"verification": null,
	})
	decided(inp, "allow")
}

test_agent_role_cannot_revoke if {
	inp := onb({
		"action": "revoke_ownership_attestation",
		"actor_id": "u-ap-2",
		"actor_roles": ["ap_specialist"],
		"verification": null,
	})
	has(inp, "ROLE_REQUIRED")
}

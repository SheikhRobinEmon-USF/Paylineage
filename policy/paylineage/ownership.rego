# Independent account ownership attestation (ADR-017; I2, I4, I8, I9).
#
# A new or changed bank account is payable only with a current attestation from
# an independent ownership source. The server verifies the Ed25519 signature
# against a separately configured key and passes facts read from the signed
# payload. These rules compare them with the supplier master as it is now.
# Accounts confirmed before the gate existed carry ownership_required = false
# and follow the existing rules. A missing flag fails every gate.
package paylineage

import rego.v1

ownership_hold_codes := {"OWNERSHIP_ATTESTATION_MISSING", "OWNERSHIP_ATTESTATION_EXPIRED"}

# Signed by a trusted key, in the expected format, from an accepted source.
_own_signed(w) if {
	w.signature_valid == true
	w.schema == cfg.ownership_attestation_schema
	w.source in cfg.ownership_sources
}

# Describes exactly this supplier, account, legal entity and account fingerprint.
_own_bound(w, supplier_id, account_id) if {
	w.supplier_id == supplier_id
	w.account_id == account_id
	w.expected_legal_entity_id != null
	w.legal_entity_id == w.expected_legal_entity_id
	w.account_fingerprint == w.expected_account_fingerprint
	w.verified_at_ms <= now + cfg.ownership_clock_skew_ms
}

_own_fresh(w) if {
	now < w.expires_at_ms
	now - w.verified_at_ms <= cfg.ownership_attestation_max_age_ms
}

_own_match(w) if {
	w.result == "owner_match"
}

_own_live(w) if {
	w.revoked == false
}

ownership_ok(w, supplier_id, account_id) if {
	w != null
	_own_signed(w)
	_own_bound(w, supplier_id, account_id)
	_own_fresh(w)
	_own_match(w)
	_own_live(w)
}

ownership_codes(w, _, _) := {"OWNERSHIP_ATTESTATION_MISSING"} if {
	w == null
}

ownership_codes(w, supplier_id, account_id) := codes if {
	w != null
	codes := {c |
		some c in {
			"OWNERSHIP_ATTESTATION_INVALID",
			"OWNERSHIP_MISMATCH",
			"OWNERSHIP_ATTESTATION_EXPIRED",
			"OWNERSHIP_ATTESTATION_REVOKED",
		}
		_own_fails(w, supplier_id, account_id, c)
	}
}

_own_fails(w, _, _, "OWNERSHIP_ATTESTATION_INVALID") if {
	not _own_signed(w)
}

_own_fails(w, supplier_id, account_id, "OWNERSHIP_ATTESTATION_INVALID") if {
	not _own_bound(w, supplier_id, account_id)
}

_own_fails(w, _, _, "OWNERSHIP_MISMATCH") if {
	not _own_match(w)
}

_own_fails(w, _, _, "OWNERSHIP_ATTESTATION_EXPIRED") if {
	not _own_fresh(w)
}

_own_fails(w, _, _, "OWNERSHIP_ATTESTATION_REVOKED") if {
	not _own_live(w)
}

# ---------- payment: the beneficiary account ----------

_ben_needs_ownership if {
	p.beneficiary != null
	p.beneficiary.ownership_required == true
}

_ben_ownership_codes := ownership_codes(
	p.beneficiary.ownership,
	p.record.supplier_id,
	p.record.beneficiary_account_id,
) if {
	_ben_needs_ownership
}

payment_hold contains c if {
	some c in _ben_ownership_codes
	c in ownership_hold_codes
}

payment_deny contains c if {
	some c in _ben_ownership_codes
	not c in ownership_hold_codes
}

beneficiary_ownership_ok if {
	p.beneficiary.ownership_required == false
}

beneficiary_ownership_ok if {
	p.beneficiary.ownership_required == true
	ownership_ok(p.beneficiary.ownership, p.record.supplier_id, p.record.beneficiary_account_id)
}

# ---------- onboarding: the steward activates an account ----------

_onb_needs_ownership if {
	o.action == "steward_approve"
	o.ownership_required == true
}

_onb_ownership_codes := ownership_codes(o.ownership, o.supplier_id, o.account_id) if {
	_onb_needs_ownership
}

# Onboarding has no holds: every problem refuses the approval.
onboarding_deny contains c if {
	some c in _onb_ownership_codes
}

onboarding_deny contains "EVIDENCE_MISSING" if {
	some c in _onb_ownership_codes
	c in ownership_hold_codes
}

ownership_gate if {
	o.action != "steward_approve"
}

ownership_gate if {
	o.action == "steward_approve"
	o.ownership_required == false
}

ownership_gate if {
	_onb_needs_ownership
	ownership_ok(o.ownership, o.supplier_id, o.account_id)
}

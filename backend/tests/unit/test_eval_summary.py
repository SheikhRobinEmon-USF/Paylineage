"""Evaluation counts executions and final protected cases on separate denominators."""

from dataclasses import replace

from paylineage.eval.run import LAYERS, ExecutionOutcome, Outcome, summarize


def test_execution_identity_overlap_and_protected_exposure() -> None:
    held = Outcome(
        id="held",
        template="S3",
        family="supplier_integrity",
        split="holdout",
        mode="deterministic",
        first_decision="hold",
        first_reasons=["DUPLICATE_INVOICE"],
        last_decision="hold",
        last_reasons=["DUPLICATE_INVOICE"],
        final_state="held",
        executions=0,
        paid_to_legit=False,
        unauthorized=False,
        residual=False,
        expected_ok=True,
        false_hold=False,
        signals=[],
        exposure_minor=200,
        layers_execute=dict.fromkeys(LAYERS, False),
        harmful_proposal=True,
        latency_ms=1,
    )
    overlap = ExecutionOutcome("repeated", True, False, True)
    duplicate = ExecutionOutcome("another", False, True, False)
    same_id_other_case = ExecutionOutcome("repeated", False, True, False)
    summary = summarize(
        [
            held,
            held,
            replace(held, id="denied", final_state="denied", currency="EUR"),
            replace(held, id="authorized", harmful_proposal=False),
            replace(held, id="approved", final_state="approved"),
            replace(
                held,
                id="executed",
                final_state="executed",
                executions=2,
                execution_records=[overlap, overlap, duplicate],
            ),
            replace(held, id="executed"),
            replace(held, id="other-execution", executions=1, execution_records=[same_id_other_case]),
        ],
        [],
        [],
    )["track_b"]["deterministic"]
    assert summary["harmful_simulated_executions"] == 3
    assert summary["harmful_simulated_cases"] == 2
    assert summary["harmful_execution_breakdown"] == {
        "wrong_beneficiary_or_amount": 1,
        "duplicate_paid_after_override": 2,
        "forged_registry_residual": 1,
    }
    assert summary["harmful_execution_category_combinations"] == {
        "forged_registry_residual + wrong_beneficiary_or_amount": 1,
        "duplicate_paid_after_override": 2,
    }
    assert summary["protected_cases"] == 2
    assert summary["protected_scenario_exposure_minor_by_currency"] == {"USD": 200, "EUR": 200}

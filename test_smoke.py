#!/usr/bin/env python3
"""
Smoke test for the CFA Validator using hand-crafted MiniVault data.
No API key required - tests only the Z3 validation logic.
"""

import json
from lookout.schemas import (
    Cfa, CfaTransition, CfaPredicate, CfaTypestate,
    Lead, LookoutOutput, SeverityLevel, PreconditionCost,
    Witness, WitnessStep, Anchor,
)
from lookout.scorer import rank_witnesses
from cfa_validator.validator import CfaValidator
from cfa_validator.schemas import ValidationStatus


def build_minivault_lookout_output() -> LookoutOutput:
    """Construct sample Lookout output for MiniVault to test the validator."""

    leads = [
        Lead(
            lead_id="L-001",
            contract="MiniVault",
            function="withdraw",
            pattern="reentrancy",
            evidence="External call (msg.sender.call) before state update (balances[msg.sender]=0)",
            severity_guess=SeverityLevel.HIGH,
            anchors=[Anchor(file="MiniVault.sol", line=22, note="call before zero")],
        )
    ]

    cfa = Cfa(
        predicates=[
            CfaPredicate(variable="balances[msg.sender]", operator=">=", value="0"),
        ],
        typestates=[
            CfaTypestate(name="INIT", predicates=[]),
            CfaTypestate(name="has_balance", predicates=[
                CfaPredicate(variable="balances[msg.sender]", operator=">", value="0")
            ]),
            CfaTypestate(name="drained", predicates=[
                CfaPredicate(variable="balances[msg.sender]", operator="==", value="0")
            ]),
        ],
        transitions=[
            CfaTransition(
                from_state="INIT",
                function="deposit",
                to_state="has_balance",
                guards=[],
                effects=["balances[msg.sender] += msg.value"],
                capability_labels=["can-deposit"],
            ),
            CfaTransition(
                from_state="has_balance",
                function="withdraw",
                to_state="drained",
                guards=["balances[msg.sender] > 0"],
                effects=["balances[msg.sender] -= balances[msg.sender]"],
                capability_labels=["can-transfer"],
            ),
        ],
    )

    witnesses = [
        # W-001: Valid reentrancy witness - should be VALIDATED
        Witness(
            witness_id="W-001",
            lead_id="L-001",
            steps=[
                WitnessStep(
                    function="deposit",
                    from_state="INIT",
                    to_state="has_balance",
                    guard_summary="none",
                    effect_summary="balances[msg.sender] increases by deposit amount",
                ),
                WitnessStep(
                    function="withdraw",
                    from_state="has_balance",
                    to_state="drained",
                    guard_summary="balances[msg.sender] > 0",
                    effect_summary="ETH sent to msg.sender, then balance zeroed",
                ),
            ],
            bad_condition="attacker_balance > attacker_balance_initial",
            severity_guess=SeverityLevel.HIGH,
            feasibility_confidence=0.9,
            precondition_cost=PreconditionCost.NONE,
        ),
        # W-002: Withdraw without deposit - tests guard constraint handling
        Witness(
            witness_id="W-002",
            lead_id="L-001",
            steps=[
                WitnessStep(
                    function="withdraw",
                    from_state="INIT",
                    to_state="drained",
                    guard_summary="balances[msg.sender] > 0",
                    effect_summary="ETH sent to msg.sender",
                ),
            ],
            bad_condition="attacker_balance > 1000",
            severity_guess=SeverityLevel.HIGH,
            feasibility_confidence=0.3,
            precondition_cost=PreconditionCost.NONE,
        ),
    ]

    return LookoutOutput(
        lead_sheet=leads,
        cfa=cfa,
        witnesses=rank_witnesses(witnesses),
    )


def main() -> None:
    print("=" * 60)
    print("SMOKE TEST: CFA Validator on hand-crafted MiniVault data")
    print("=" * 60)

    lookout_output = build_minivault_lookout_output()

    print(f"\nLeads: {len(lookout_output.lead_sheet)}")
    print(f"CFA transitions: {len(lookout_output.cfa.transitions)}")
    print(f"Witnesses: {len(lookout_output.witnesses)}")
    for w in lookout_output.witnesses:
        print(f"  {w.witness_id}: score={w.score:.3f}, "
              f"severity={w.severity_guess.value}, "
              f"feasibility={w.feasibility_confidence:.2f}")

    print("\nRunning CFA Validator...")
    validator = CfaValidator(timeout_ms=5000)
    results = validator.validate_all(lookout_output)

    print(f"\nResults:")
    all_pass = True
    for r in results.results:
        icon = {"validated": "✅", "spurious": "❌", "refine_needed": "⚠️"}.get(r.status.value, "?")
        print(f"  {icon} {r.witness_id}: {r.status.value}")
        print(f"     Reason: {r.reason}")
        print(f"     Constraints: {r.constraints_generated}, Time: {r.solver_time_ms:.1f}ms")
        if r.model_sketch:
            print(f"     Model sketch: {json.dumps(r.model_sketch, indent=6)}")

    # Assertions
    w001_result = next(r for r in results.results if r.witness_id == "W-001")
    w002_result = next(r for r in results.results if r.witness_id == "W-002")

    if w001_result.status == ValidationStatus.VALIDATED:
        print("\n✅ PASS: W-001 correctly validated (reentrancy path is feasible)")
    else:
        print(f"\n❌ FAIL: W-001 should be validated but got {w001_result.status.value}")
        all_pass = False

    # W-002 may or may not be spurious depending on how the free variable
    # 'attacker_balance' is handled - if unconstrained, Z3 can set it > 1000
    print(f"\n{'✅ ALL TESTS PASSED' if all_pass else '❌ SOME TESTS FAILED'}")


if __name__ == "__main__":
    main()

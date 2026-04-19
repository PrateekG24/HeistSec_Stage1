#!/usr/bin/env python3
"""
CLI entry point for the combined Lookout + CFA Validator pipeline.

Usage:
    python run_pipeline.py <path_to_solidity_file> [--output-dir <dir>] [--model <model>]
"""

import argparse
import json
import logging
import sys
from pathlib import Path

from cfa_validator.schemas import ValidationStatus
from cfa_validator.validator import CfaValidator
from lookout.agent import LookoutAgent
from lookout.schemas import LookoutOutput


def main() -> None:
    parser = argparse.ArgumentParser(
        description="HeistSec Pipeline: Lookout + CFA Validator",
    )
    parser.add_argument(
        "solidity_file",
        type=str,
        help="Path to the Solidity (.sol) file to analyze",
    )
    parser.add_argument(
        "--output-dir", "-d",
        type=str,
        default="output",
        help="Directory for output files (default: ./output)",
    )
    parser.add_argument(
        "--model", "-m",
        type=str,
        default=None,
        help="Override OpenAI model (default: gpt-4o)",
    )
    parser.add_argument(
        "--env-file",
        type=str,
        default=None,
        help="Path to .env file (default: auto-detect)",
    )
    parser.add_argument(
        "--timeout", "-t",
        type=int,
        default=10000,
        help="Z3 solver timeout in milliseconds (default: 10000)",
    )
    parser.add_argument(
        "--verbose", "-v",
        action="store_true",
        help="Enable debug logging",
    )

    args = parser.parse_args()

    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )

    sol_path = Path(args.solidity_file)
    if not sol_path.exists():
        print(f"Error: file not found: {sol_path}", file=sys.stderr)
        sys.exit(1)

    out_dir = Path(args.output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    # Phase 1: Lookout Agent
    print("=" * 60)
    print("PHASE 1: LOOKOUT AGENT (LLM-based)")
    print("=" * 60)

    agent = LookoutAgent(model=args.model, env_path=args.env_file)
    lookout_result = agent.analyze_file(sol_path)

    lookout_path = out_dir / "lookout_output.json"
    lookout_path.write_text(
        lookout_result.model_dump_json(indent=2), encoding="utf-8"
    )
    print(f"  Lookout output saved to: {lookout_path}")
    print(f"  Leads: {len(lookout_result.lead_sheet)}")
    print(f"  CFA transitions: {len(lookout_result.cfa.transitions)}")
    print(f"  Witnesses: {len(lookout_result.witnesses)}")

    if not lookout_result.witnesses:
        print("\n  No witnesses generated - nothing to validate.")
        sys.exit(0)

    print(f"\n  Top-ranked witnesses:")
    for w in lookout_result.witnesses[:5]:
        print(f"    {w.witness_id} | score={w.score:.3f} | "
              f"severity={w.severity_guess.value} | "
              f"feasibility={w.feasibility_confidence:.2f} | "
              f"bad_condition: {w.bad_condition}")

    # Phase 2: CFA Validator
    print()
    print("=" * 60)
    print("PHASE 2: CFA VALIDATOR (Z3-based)")
    print("=" * 60)

    validator = CfaValidator(timeout_ms=args.timeout)
    validator_result = validator.validate_all(lookout_result)

    validator_path = out_dir / "validator_output.json"
    validator_path.write_text(
        validator_result.model_dump_json(indent=2), encoding="utf-8"
    )
    print(f"  Validator output saved to: {validator_path}")

    # Phase 3: Filter validated witnesses
    validated_ids = {
        r.witness_id
        for r in validator_result.results
        if r.status == ValidationStatus.VALIDATED
    }

    validated_witnesses = [
        w for w in lookout_result.witnesses if w.witness_id in validated_ids
    ]

    # Build final output with only validated witnesses
    final_output = LookoutOutput(
        lead_sheet=lookout_result.lead_sheet,
        cfa=lookout_result.cfa,
        witnesses=validated_witnesses,
        contract_source=lookout_result.contract_source,
    )

    final_path = out_dir / "validated_witnesses.json"
    final_path.write_text(
        final_output.model_dump_json(indent=2), encoding="utf-8"
    )

    # Summary
    print()
    print("=" * 60)
    print("PIPELINE SUMMARY")
    print("=" * 60)
    print(f"  Contract:            {sol_path.name}")
    print(f"  Leads found:         {len(lookout_result.lead_sheet)}")
    print(f"  CFA transitions:     {len(lookout_result.cfa.transitions)}")
    print(f"  Witnesses generated: {len(lookout_result.witnesses)}")
    print(f"  Validated:           {validator_result.validated_count}")
    print(f"  Spurious:            {validator_result.spurious_count}")
    print(f"  Refine needed:       {validator_result.refine_needed_count}")
    print()

    for r in validator_result.results:
        status_icon = {
            ValidationStatus.VALIDATED: "✅",
            ValidationStatus.SPURIOUS: "❌",
            ValidationStatus.REFINE_NEEDED: "⚠️",
        }.get(r.status, "?")
        model_info = ""
        if r.model_sketch:
            model_info = f" | model_sketch keys: {list(r.model_sketch.keys())}"
        print(f"  {status_icon} {r.witness_id} [{r.lead_id}]: "
              f"{r.status.value} ({r.solver_time_ms:.1f}ms, "
              f"{r.constraints_generated} constraints){model_info}")
        print(f"       {r.reason[:100]}")

    if validated_witnesses:
        print(f"\n  ✅ {len(validated_witnesses)} validated witness(es) ready for "
              f"downstream agents (Mastermind, etc.)")
        print(f"  Saved to: {final_path}")
    else:
        print(f"\n  ⚠️ No validated witnesses. Consider refining the analysis.")


if __name__ == "__main__":
    main()

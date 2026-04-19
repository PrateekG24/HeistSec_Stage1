#!/usr/bin/env python3
"""
CLI entry point for the CFA Validator.

Usage:
    python run_validator.py <lookout_output.json> [--output <output.json>] [--timeout <ms>]
"""

import argparse
import json
import logging
import sys
from pathlib import Path

from cfa_validator.schemas import ValidationStatus
from cfa_validator.validator import CfaValidator
from lookout.schemas import LookoutOutput


def main() -> None:
    parser = argparse.ArgumentParser(
        description="HeistSec CFA Validator — Z3-based symbolic feasibility check",
    )
    parser.add_argument(
        "lookout_json",
        type=str,
        help="Path to Lookout output JSON file",
    )
    parser.add_argument(
        "--output", "-o",
        type=str,
        default=None,
        help="Path to write validation results JSON (default: stdout)",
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

    json_path = Path(args.lookout_json)
    if not json_path.exists():
        print(f"Error: file not found: {json_path}", file=sys.stderr)
        sys.exit(1)

    raw = json.loads(json_path.read_text(encoding="utf-8"))
    lookout_output = LookoutOutput.model_validate(raw)

    print(f"Loaded {len(lookout_output.witnesses)} witnesses from {json_path.name}")

    validator = CfaValidator(timeout_ms=args.timeout)
    results = validator.validate_all(lookout_output)

    output_json = results.model_dump_json(indent=2)

    if args.output:
        out_path = Path(args.output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(output_json, encoding="utf-8")
        print(f"Validation results written to {out_path}")
    else:
        print(output_json)

    # Summary
    print(f"\n--- CFA Validator Summary ---")
    print(f"Total witnesses:   {results.total_witnesses}")
    print(f"  Validated:       {results.validated_count}")
    print(f"  Spurious:        {results.spurious_count}")
    print(f"  Refine needed:   {results.refine_needed_count}")

    for r in results.results:
        status_icon = {
            ValidationStatus.VALIDATED: "✅",
            ValidationStatus.SPURIOUS: "❌",
            ValidationStatus.REFINE_NEEDED: "⚠️",
        }.get(r.status, "?")
        print(f"  {status_icon} {r.witness_id}: {r.status.value} — {r.reason[:80]}")


if __name__ == "__main__":
    main()

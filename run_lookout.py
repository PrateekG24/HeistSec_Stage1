#!/usr/bin/env python3
"""
CLI entry point for the Lookout agent.

Usage:
    python run_lookout.py <path_to_solidity_file> [--output <output.json>] [--model <model>]
"""

import argparse
import json
import logging
import sys
from pathlib import Path

from lookout.agent import LookoutAgent


def main() -> None:
    parser = argparse.ArgumentParser(
        description="HeistSec Lookout Agent — static lead extraction via LLM",
    )
    parser.add_argument(
        "solidity_file",
        type=str,
        help="Path to the Solidity (.sol) file to analyze",
    )
    parser.add_argument(
        "--output", "-o",
        type=str,
        default=None,
        help="Path to write JSON output (default: stdout)",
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

    agent = LookoutAgent(
        model=args.model,
        env_path=args.env_file,
    )

    print(f"Analyzing {sol_path.name} ...")
    result = agent.analyze_file(sol_path)

    output_json = result.model_dump_json(indent=2)

    if args.output:
        out_path = Path(args.output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(output_json, encoding="utf-8")
        print(f"Output written to {out_path}")
    else:
        print(output_json)

    # Summary
    print(f"\n--- Lookout Summary ---")
    print(f"Leads found:       {len(result.lead_sheet)}")
    print(f"CFA transitions:   {len(result.cfa.transitions)}")
    print(f"Witnesses:         {len(result.witnesses)}")
    if result.witnesses:
        top = result.witnesses[0]
        print(f"Top witness:       {top.witness_id} (score={top.score:.3f}, "
              f"severity={top.severity_guess.value})")


if __name__ == "__main__":
    main()

"""
Lookout Agent - LLM-based static lead extraction module.

Analyzes Solidity contracts to extract vulnerability leads,
build a Capability-Flow Automaton (CFA), and generate ranked
witness paths. Uses the OpenAI API (gpt-4o by default).
"""

from __future__ import annotations

import json
import logging
import os
import re
from pathlib import Path
from typing import Any

from dotenv import load_dotenv
from openai import OpenAI

from lookout.prompts import LOOKOUT_SYSTEM_PROMPT, build_user_prompt
from lookout.schemas import LookoutOutput, Witness
from lookout.scorer import rank_witnesses

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

_DEFAULT_MODEL = "gpt-4o"
_MAX_TOKENS = 8192
_TEMPERATURE = 0.2  # low temperature for structured, deterministic output


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _strip_markdown_fences(text: str) -> str:
    """Remove ```json ... ``` wrappers if present."""
    text = text.strip()
    # Remove ```json ... ``` or ``` ... ```
    pattern = r"^```(?:json)?\s*\n?(.*?)\n?\s*```$"
    match = re.match(pattern, text, re.DOTALL)
    if match:
        return match.group(1).strip()
    return text


def _parse_llm_response(raw_text: str) -> dict[str, Any]:
    """Parse the raw API response text into a Python dict."""
    cleaned = _strip_markdown_fences(raw_text)
    try:
        return json.loads(cleaned)
    except json.JSONDecodeError as exc:
        logger.error("Failed to parse LLM JSON response: %s", exc)
        logger.debug("Raw response:\n%s", raw_text)
        raise ValueError(
            f"Invalid JSON in response. Error: {exc}\n"
            f"First 500 chars:\n{raw_text[:500]}"
        ) from exc


# ---------------------------------------------------------------------------
# Lookout Agent class
# ---------------------------------------------------------------------------

class LookoutAgent:
    """
    LLM-based Lookout agent.

    Usage:
        agent = LookoutAgent()                  # reads OPENAI_API_KEY from .env
        result = agent.analyze("pragma solidity ^0.8.0; ...")
        print(result.model_dump_json(indent=2))
    """

    def __init__(
        self,
        api_key: str | None = None,
        model: str | None = None,
        env_path: str | Path | None = None,
    ):
        # Load environment variables
        if env_path:
            load_dotenv(env_path)
        else:
            load_dotenv()  # auto-find .env

        self.api_key = api_key or os.getenv("OPENAI_API_KEY", "")
        if not self.api_key:
            raise EnvironmentError(
                "OPENAI_API_KEY not found. Set it in your .env file or pass it directly."
            )

        self.model = model or os.getenv("OPENAI_MODEL", _DEFAULT_MODEL)
        self.client = OpenAI(api_key=self.api_key)

    # -----------------------------------------------------------------------
    # Core analysis
    # -----------------------------------------------------------------------

    def analyze(
        self,
        solidity_source: str,
        *,
        abi_json: str | None = None,
        bytecode: str | None = None,
        storage_layout: str | None = None,
        rank: bool = True,
    ) -> LookoutOutput:
        """
        Analyze a Solidity contract and return structured Lookout output.

        Parameters
        ----------
        solidity_source : str
            The full Solidity source code.
        abi_json, bytecode, storage_layout : str | None
            Optional supplementary artifacts.
        rank : bool
            If True, score and rank witnesses after parsing.

        Returns
        -------
        LookoutOutput
            Parsed and (optionally) ranked Lookout output.
        """
        user_prompt = build_user_prompt(
            solidity_source,
            abi_json=abi_json,
            bytecode=bytecode,
            storage_layout=storage_layout,
        )

        logger.info("Sending contract to %s for analysis...", self.model)

        response = self.client.chat.completions.create(
            model=self.model,
            messages=[
                {"role": "system", "content": LOOKOUT_SYSTEM_PROMPT},
                {"role": "user", "content": user_prompt},
            ],
            max_tokens=_MAX_TOKENS,
            temperature=_TEMPERATURE,
        )

        raw_text = response.choices[0].message.content or ""
        logger.debug("Raw LLM response length: %d chars", len(raw_text))

        parsed = _parse_llm_response(raw_text)

        # Validate and parse the response
        output = LookoutOutput.model_validate(parsed)

        # Store source for downstream reference
        output.contract_source = solidity_source

        # Score and rank witnesses
        if rank and output.witnesses:
            output.witnesses = rank_witnesses(output.witnesses)

        logger.info(
            "Lookout finished: %d leads, %d CFA transitions, %d witnesses",
            len(output.lead_sheet),
            len(output.cfa.transitions),
            len(output.witnesses),
        )

        return output

    # -----------------------------------------------------------------------
    # Convenience: analyze from file
    # -----------------------------------------------------------------------

    def analyze_file(
        self,
        solidity_path: str | Path,
        **kwargs: Any,
    ) -> LookoutOutput:
        """Read a .sol file and analyze it."""
        path = Path(solidity_path)
        if not path.exists():
            raise FileNotFoundError(f"Solidity file not found: {path}")
        source = path.read_text(encoding="utf-8")
        return self.analyze(source, **kwargs)

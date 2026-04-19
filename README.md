# HeistSec - Stage 1: Lookout Agent & CFA Validator

> Static-first exploit hypothesis generation for Solidity smart contracts using LLM-driven lead extraction and Z3-based symbolic validation.

This repository implements **Stage 1** of the [HeistSec](https://github.com/PrateekG24/HeistSec_Stage1) multi-agent exploit generation framework - the **Lookout Agent** and **CFA Validator** - as described in the paper *"HeistSec: Coordinated Exploit Generation via Multi-Agent LLM Systems for Solidity"*.

---

## Overview

HeistSec is a multi-agent system that generates and validates exploit hypotheses for Solidity smart contracts. Stage 1 covers the first two components of the pipeline:

```
Solidity Source (.sol)
        │
        ▼
┌───────────────────┐
│   Lookout Agent    │  ← LLM-based
│  (Lead Extraction  │
│   + CFA + Witness) │
└────────┬──────────┘
         │
         ▼
┌───────────────────┐
│   CFA Validator    │  ← Deterministic (Z3 SMT Solver)
│  (Symbolic         │
│   Feasibility)     │
└────────┬──────────┘
         │
         ▼
   Validated Witnesses
   (ready for downstream agents)
```

### Lookout Agent

The Lookout performs static analysis by sending the contract source to an LLM and extracting:

- **Lead Sheet** - Up to 5 ranked vulnerability leads (reentrancy, access-control, integer overflow, flash-loan vectors, etc.), each with provenance anchors linking back to exact source lines.
- **Capability-Flow Automaton (CFA)** - A compact intermediate representation modeling the contract as a directed graph of typestates connected by function transitions, with guards and symbolic effects.
- **Witness Paths** - Candidate attack sequences through the CFA that may reach a "bad" (security-violating) state.

Witnesses are ranked using a weighted scoring formula:

```
score(w) = α·S(w) + β·F(w) − γ·C(w)
```

where `S` = severity (High=1.0, Medium=0.6, Low=0.3), `F` = feasibility confidence ∈ [0,1], `C` = precondition cost penalty (none=0.0, moderate=0.15, heavy=0.30), with defaults α=0.6, β=0.4, γ=1.0.

### CFA Validator

The CFA Validator is a **fully deterministic, non-LLM** module that checks each witness path for symbolic feasibility using Z3:

1. Creates symbolic state snapshots (`state_0` … `state_k`) with versioned Z3 integer variables
2. Encodes each transition's **guards** as Z3 constraints
3. Encodes each transition's **effects** as equality constraints connecting consecutive steps
4. Adds **frame axioms** - unchanged variables carry forward automatically
5. Asserts the final **bad condition** (violation predicate)
6. Checks **SAT / UNSAT / UNKNOWN**

| Result | Meaning | Action |
|--------|---------|--------|
| **SAT** → `validated` | Path is symbolically feasible; model sketch with concrete values extracted | Passed to downstream agents |
| **UNSAT** → `spurious` | Guards/effects contradict the bad condition | Filtered out |
| **UNKNOWN** → `refine_needed` | Solver timeout or undecidable | Returned for refinement |

---

## Project Structure

```
HeistSec_Stage1/
├── lookout/
│   ├── agent.py          # LookoutAgent - LLM interaction + JSON parsing
│   ├── prompts.py        # System & user prompt templates
│   ├── schemas.py        # Pydantic models: Lead, CFA, Witness, etc.
│   └── scorer.py         # Witness scoring & ranking logic
├── cfa_validator/
│   ├── validator.py      # CfaValidator - Z3 symbolic feasibility checker
│   └── schemas.py        # ValidationResult, ValidatorOutput models
├── examples/
│   └── contracts/        # Sample Solidity contracts for testing
├── run_lookout.py        # CLI: run Lookout agent only
├── run_validator.py      # CLI: run CFA Validator only
├── run_pipeline.py       # CLI: full Lookout → Validator pipeline
├── test_smoke.py         # Smoke test (no API key needed)
├── requirements.txt      # Python dependencies
└── .env                  # API key config (not tracked)
```

---

## Setup

### Prerequisites

- Python 3.10+
- An OpenAI API key (for the Lookout agent)

### Installation

```bash
# Clone the repository
git clone https://github.com/PrateekG24/HeistSec_Stage1.git
cd HeistSec_Stage1

# Install dependencies
pip install -r requirements.txt
```

### Configuration

Create a `.env` file in the project root:

```env
OPENAI_API_KEY="sk-your-api-key-here"

# Optional: override the default model (gpt-4o)
# OPENAI_MODEL=gpt-4o
```

---

## Usage

### Smoke Test (No API Key Required)

Verify the Z3 validator works using hand-crafted MiniVault data:

```bash
python test_smoke.py
```

### Run the Full Pipeline

```bash
# Analyze a Solidity contract end-to-end
python run_pipeline.py examples/contracts/06.sol -d output/

# With verbose logging
python run_pipeline.py examples/contracts/06.sol -d output/ -v

# Custom model and Z3 timeout
python run_pipeline.py examples/contracts/06.sol -d output/ -m gpt-4o -t 15000
```

### Run Individual Stages

```bash
# Lookout only - extract leads, CFA, and witnesses
python run_lookout.py examples/contracts/06.sol -o output/lookout.json

# CFA Validator only - validate witnesses from Lookout output
python run_validator.py output/lookout.json -o output/validation.json
```

### Pipeline Outputs

| File | Contents |
|------|----------|
| `lookout_output.json` | Full Lookout result (leads + CFA + all witnesses) |
| `validator_output.json` | CFA Validator results for each witness |
| `validated_witnesses.json` | Only validated witnesses (ready for downstream agents) |

### Python API

```python
from lookout.agent import LookoutAgent
from cfa_validator.validator import CfaValidator

# Phase 1: Lookout
agent = LookoutAgent()  # reads OPENAI_API_KEY from .env
result = agent.analyze_file("examples/contracts/06.sol")

# Phase 2: CFA Validator
validator = CfaValidator(timeout_ms=10000)
validation = validator.validate_all(result)

for r in validation.results:
    print(f"{r.witness_id}: {r.status.value} - {r.reason}")
```

---

## Example Output

Running on a vulnerable FlashLoanPool contract:

```
============================================================
PIPELINE SUMMARY
============================================================
  Contract:            05_FlashLoanPool.sol
  Leads found:         5
  CFA transitions:     3
  Witnesses generated: 3
  Validated:           2
  Spurious:            0
  Refine needed:       1

  ✅ W-001 [L-001]: validated (14.7ms, 6 constraints)
  ✅ W-002 [L-002]: validated (3.5ms, 6 constraints)
  ⚠️ W-003 [L-003]: refine_needed (0.3ms, 0 constraints)
```

---

## Dependencies

| Package | Purpose |
|---------|---------|
| `openai` ≥ 1.30.0 | LLM API for the Lookout agent |
| `pydantic` ≥ 2.5.0 | Schema validation for all data models |
| `z3-solver` ≥ 4.12.0 | SMT solver for symbolic feasibility checking |
| `python-dotenv` ≥ 1.0.0 | Environment variable management |

---

## Architecture Context

This is **Stage 1** of the full HeistSec pipeline. The complete system (as described in the paper) includes four additional downstream agents:

| Agent | Role | Stage |
|-------|------|-------|
| **Lookout** | Lead extraction + CFA + witness generation | ✅ Stage 1 |
| **CFA Validator** | Z3 symbolic feasibility checking | ✅ Stage 1 |
| **Mastermind** | Exploit plan synthesis from validated witnesses | Stage 2 |
| **Security Guard** | Counter-analysis against contract defenses | Stage 2 |
| **Safecracker** | Arbitration + Attempt Spec generation | Stage 2 |
| **Getaway Driver** | Sandboxed Foundry test execution | Stage 2 |
| **Crew Boss** | Final verdict (confirm / retry / drop) | Stage 2 |

Validated witnesses from Stage 1 serve as the input to the Mastermind in Stage 2.

---



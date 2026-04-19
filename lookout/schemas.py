"""
Pydantic data models for the Lookout agent output:
Lead Sheet entries, CFA components, and Witness paths.
"""

from __future__ import annotations

from enum import Enum
from typing import Any, Optional

from pydantic import BaseModel, Field, field_validator


# ---------------------------------------------------------------------------
# Enums
# ---------------------------------------------------------------------------

class SeverityLevel(str, Enum):
    HIGH = "High"
    MEDIUM = "Medium"
    LOW = "Low"


class PreconditionCost(str, Enum):
    NONE = "none"
    MODERATE = "moderate"
    HEAVY = "heavy"


# ---------------------------------------------------------------------------
# Provenance anchor - links each claim back to source code
# ---------------------------------------------------------------------------

class Anchor(BaseModel):
    """Deterministic provenance anchor (file:line, bytecode offset, slot)."""
    file: Optional[str] = None
    line: Optional[int] = None
    bytecode_offset: Optional[str] = None
    storage_slot: Optional[str] = None
    note: Optional[str] = None


# ---------------------------------------------------------------------------
# Lead Sheet
# ---------------------------------------------------------------------------

class Lead(BaseModel):
    """A single vulnerability lead identified by the Lookout."""
    lead_id: str = Field(..., description="Unique lead identifier, e.g. L-001")
    contract: str = Field(..., description="Contract name")
    function: str = Field(..., description="Target function name")
    pattern: str = Field(
        ...,
        description="Vulnerability pattern, e.g. 'reentrancy', 'access-control'",
    )
    evidence: str = Field(..., description="Supporting evidence from the contract")
    severity_guess: SeverityLevel = SeverityLevel.MEDIUM
    anchors: list[Anchor] = Field(default_factory=list)


# ---------------------------------------------------------------------------
# CFA components
# ---------------------------------------------------------------------------

class CfaPredicate(BaseModel):
    """A predicate over storage or local variables."""
    variable: str = Field(..., description="e.g. balances[msg.sender]")
    operator: str = Field(..., description="e.g. >, >=, ==, !=, <, <=")
    value: str = Field(..., description="e.g. 0, amount, address(0)")
    anchor: Optional[Anchor] = None


class CfaTypestate(BaseModel):
    """A meaningful combination of predicates (abstract program phase)."""
    name: str = Field(..., description="e.g. 'user_has_deposited'")
    predicates: list[Any] = Field(default_factory=list)

    @field_validator("predicates", mode="before")
    @classmethod
    def _coerce_predicates(cls, v: Any) -> list[dict[str, Any]]:
        """Accept only dict entries; drop integer/string index references."""
        if not isinstance(v, list):
            return []
        return [item for item in v if isinstance(item, dict)]


class CfaTransition(BaseModel):
    """One public/external function modelled as a CFA edge."""
    from_state: str = Field(..., description="Source typestate name")
    function: str = Field(..., description="Function that triggers the transition")
    to_state: str = Field(..., description="Destination typestate name")
    guards: list[str] = Field(
        default_factory=list,
        description="Guard expressions, e.g. ['balances[msg.sender] >= amount']",
    )
    effects: list[str] = Field(
        default_factory=list,
        description="Symbolic effect expressions, e.g. ['balances[msg.sender] -= amount']",
    )
    capability_labels: list[str] = Field(
        default_factory=list,
        description="High-level capability labels, e.g. ['can-transfer']",
    )
    anchors: list[Anchor] = Field(default_factory=list)


class Cfa(BaseModel):
    """Capability-Flow Automaton - the Lookout's core intermediate representation."""
    predicates: list[CfaPredicate] = Field(default_factory=list)
    typestates: list[CfaTypestate] = Field(default_factory=list)
    transitions: list[CfaTransition] = Field(default_factory=list)


# ---------------------------------------------------------------------------
# Witness paths
# ---------------------------------------------------------------------------

class WitnessStep(BaseModel):
    """One step in a witness path (references a CFA transition)."""
    function: str = Field(..., description="Function called at this step")
    from_state: str = Field(..., description="State before this call")
    to_state: str = Field(..., description="State after this call")
    guard_summary: str = Field(default="", description="Human-readable guard summary")
    effect_summary: str = Field(default="", description="Human-readable effect summary")


class Witness(BaseModel):
    """A candidate attack path through the CFA."""
    witness_id: str = Field(..., description="Unique witness identifier, e.g. W-001")
    lead_id: str = Field(..., description="Lead this witness is attached to")
    steps: list[WitnessStep] = Field(default_factory=list)
    bad_condition: str = Field(
        ...,
        description="The violation predicate at the end of the path",
    )
    severity_guess: SeverityLevel = SeverityLevel.MEDIUM
    feasibility_confidence: float = Field(
        0.5, ge=0.0, le=1.0, description="Confidence that the path is feasible"
    )
    precondition_cost: PreconditionCost = PreconditionCost.NONE
    score: float = Field(0.0, description="Computed ranking score (populated by scorer)")
    anchors: list[Anchor] = Field(default_factory=list)


# ---------------------------------------------------------------------------
# Top-level Lookout output
# ---------------------------------------------------------------------------

class LookoutOutput(BaseModel):
    """Complete output of the Lookout agent."""
    lead_sheet: list[Lead] = Field(default_factory=list)
    cfa: Cfa = Field(default_factory=Cfa)
    witnesses: list[Witness] = Field(default_factory=list)
    contract_source: Optional[str] = Field(
        None, description="Original Solidity source (for downstream reference)"
    )

"""
Pydantic data models for CFA Validator results.
"""

from __future__ import annotations

from enum import Enum
from typing import Any, Optional

from pydantic import BaseModel, Field


class ValidationStatus(str, Enum):
    VALIDATED = "validated"
    SPURIOUS = "spurious"
    REFINE_NEEDED = "refine_needed"


class ValidationResult(BaseModel):
    """Result of validating a single witness path with Z3."""
    witness_id: str = Field(..., description="ID of the witness that was checked")
    lead_id: str = Field(..., description="Lead ID the witness belongs to")
    status: ValidationStatus = Field(
        ..., description="validated | spurious | refine_needed"
    )
    model_sketch: Optional[dict[str, Any]] = Field(
        None,
        description=(
            "Concrete variable assignments from the SAT model "
            "(only present when status == validated)"
        ),
    )
    reason: str = Field(
        "", description="Human-readable explanation of the result"
    )
    constraints_generated: int = Field(
        0, description="Number of Z3 constraints generated"
    )
    solver_time_ms: float = Field(
        0.0, description="Wall-clock time the solver spent (milliseconds)"
    )


class ValidatorOutput(BaseModel):
    """Aggregated output of the CFA Validator over all witnesses."""
    results: list[ValidationResult] = Field(default_factory=list)
    total_witnesses: int = 0
    validated_count: int = 0
    spurious_count: int = 0
    refine_needed_count: int = 0

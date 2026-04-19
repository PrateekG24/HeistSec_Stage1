"""
Witness scoring and ranking logic.

score(w) = α·S(w) + β·F(w) − γ·C(w)

Defaults: α = 0.6, β = 0.4, γ = 1.0
S(w): High=1.0, Medium=0.6, Low=0.3
F(w): feasibility_confidence ∈ [0,1]
C(w): none=0.0, moderate=0.15, heavy=0.30

Score is re-normalized to [0, 1].
Tie-breaking: lower precondition cost, then higher feasibility.
"""

from __future__ import annotations

from lookout.schemas import PreconditionCost, SeverityLevel, Witness

# ---------------------------------------------------------------------------
# Mapping tables
# ---------------------------------------------------------------------------

SEVERITY_VALUE: dict[SeverityLevel, float] = {
    SeverityLevel.HIGH: 1.0,
    SeverityLevel.MEDIUM: 0.6,
    SeverityLevel.LOW: 0.3,
}

PRECONDITION_PENALTY: dict[PreconditionCost, float] = {
    PreconditionCost.NONE: 0.00,
    PreconditionCost.MODERATE: 0.15,
    PreconditionCost.HEAVY: 0.30,
}

# Default weighting coefficients
DEFAULT_ALPHA = 0.6
DEFAULT_BETA = 0.4
DEFAULT_GAMMA = 1.0


def compute_score(
    witness: Witness,
    alpha: float = DEFAULT_ALPHA,
    beta: float = DEFAULT_BETA,
    gamma: float = DEFAULT_GAMMA,
) -> float:
    """
    Compute the normalized ranking score for a witness path.

    Returns a float in [0, 1].
    """
    s = SEVERITY_VALUE.get(witness.severity_guess, 0.6)
    f = witness.feasibility_confidence
    c = PRECONDITION_PENALTY.get(witness.precondition_cost, 0.0)

    raw = alpha * s + beta * f - gamma * c

    # Theoretical bounds for normalization
    raw_max = alpha * 1.0 + beta * 1.0 - gamma * 0.0   # best case
    raw_min = alpha * 0.3 + beta * 0.0 - gamma * 0.30   # worst case

    if raw_max == raw_min:
        return 0.5

    normalized = (raw - raw_min) / (raw_max - raw_min)
    return max(0.0, min(1.0, normalized))


def rank_witnesses(
    witnesses: list[Witness],
    alpha: float = DEFAULT_ALPHA,
    beta: float = DEFAULT_BETA,
    gamma: float = DEFAULT_GAMMA,
) -> list[Witness]:
    """
    Score each witness and return a sorted list (highest score first).

    Tie-breaking: lower precondition cost, then higher feasibility.
    """
    precondition_order = {
        PreconditionCost.NONE: 0,
        PreconditionCost.MODERATE: 1,
        PreconditionCost.HEAVY: 2,
    }

    for w in witnesses:
        w.score = compute_score(w, alpha, beta, gamma)

    return sorted(
        witnesses,
        key=lambda w: (
            -w.score,
            precondition_order.get(w.precondition_cost, 1),
            -w.feasibility_confidence,
        ),
    )

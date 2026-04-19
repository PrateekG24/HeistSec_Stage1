"""
CFA Validator - deterministic, Z3-based symbolic feasibility checker.

Given a witness path w = (f1, f2, ..., fk) produced by the Lookout,
the validator:
  1. Creates symbolic state snapshots (state_0 ... state_k)
  2. Encodes each transition's guards as Z3 constraints
  3. Encodes each transition's effects as Z3 equality constraints
  4. Encodes the final bad_condition as a Z3 assertion
  5. Checks SAT/UNSAT/UNKNOWN

Results:
  - SAT  →  validated  (+ model sketch with concrete values)
  - UNSAT  →  spurious
  - UNKNOWN / timeout  →  refine_needed

This module uses NO LLM calls - it is fully deterministic.
"""

from __future__ import annotations

import logging
import re
import time
from typing import Any

import z3

from cfa_validator.schemas import ValidationResult, ValidationStatus, ValidatorOutput
from lookout.schemas import Cfa, CfaTransition, LookoutOutput, Witness, WitnessStep

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

_SOLVER_TIMEOUT_MS = 10_000  # 10 seconds per witness


# ---------------------------------------------------------------------------
# Expression parser - converts Solidity-style expressions to Z3
# ---------------------------------------------------------------------------

class SymbolicContext:
    """
    Manages symbolic variables across steps.

    Variables are integers (Z3 IntSort) keyed by (canonical_name, step_index).
    Example: balances_msg_sender at step 2 → "balances_msg_sender__2"
    """

    def __init__(self) -> None:
        self._vars: dict[str, z3.ArithRef] = {}
        self._all_canonical_names: set[str] = set()

    @staticmethod
    def canonicalize(name: str) -> str:
        """
        Convert a Solidity-style variable reference to a canonical Z3 name.

        Examples:
          balances[msg.sender]  →  balances_msg_sender
          owner                 →  owner
          amount                →  amount
          address(this).balance →  address_this_balance
        """
        canon = name.strip()
        # Replace [ ] ( ) . with underscores
        canon = re.sub(r"[\[\]\(\)\.]", "_", canon)
        # Collapse multiple underscores
        canon = re.sub(r"_+", "_", canon)
        # Strip leading/trailing underscores
        canon = canon.strip("_")
        return canon

    def get_var(self, name: str, step: int) -> z3.ArithRef:
        """Get or create a Z3 integer variable for `name` at `step`."""
        canon = self.canonicalize(name)
        self._all_canonical_names.add(canon)
        key = f"{canon}__{step}"
        if key not in self._vars:
            self._vars[key] = z3.Int(key)
        return self._vars[key]

    def get_all_canonical_names(self) -> set[str]:
        return set(self._all_canonical_names)

    def get_all_vars(self) -> dict[str, z3.ArithRef]:
        return dict(self._vars)


# ---------------------------------------------------------------------------
# Expression tokenizer & parser
# ---------------------------------------------------------------------------

# Supported comparison operators
_CMP_OPS = {">=": ">=", "<=": "<=", "==": "==", "!=": "!=", ">": ">", "<": "<"}

# Supported arithmetic operators
_ARITH_OPS = {"+", "-", "*"}


def _tokenize(expr: str) -> list[str]:
    """
    Tokenize a Solidity-style expression into atomic tokens.

    Handles identifiers (including [] and . notation), numbers, operators.
    """
    tokens: list[str] = []
    i = 0
    expr = expr.strip()

    while i < len(expr):
        # Skip whitespace
        if expr[i].isspace():
            i += 1
            continue

        # Two-character operators
        if i + 1 < len(expr) and expr[i : i + 2] in _CMP_OPS:
            tokens.append(expr[i : i + 2])
            i += 2
            continue

        # Single-character operators
        if expr[i] in "+-*><":
            tokens.append(expr[i])
            i += 1
            continue

        # Assignment operators: -=, +=, =
        if i + 1 < len(expr) and expr[i : i + 2] in ("+=", "-="):
            tokens.append(expr[i : i + 2])
            i += 2
            continue

        if expr[i] == "=":
            tokens.append("=")
            i += 1
            continue

        # Parentheses
        if expr[i] in "()":
            tokens.append(expr[i])
            i += 1
            continue

        # Numbers (including hex)
        if expr[i].isdigit():
            j = i
            if expr[i] == "0" and i + 1 < len(expr) and expr[i + 1] in "xX":
                j += 2
                while j < len(expr) and (expr[j].isdigit() or expr[j] in "abcdefABCDEF"):
                    j += 1
            else:
                while j < len(expr) and expr[j].isdigit():
                    j += 1
            tokens.append(expr[i:j])
            i = j
            continue

        # Identifiers (may include [], ., a-zA-Z, _, digits)
        if expr[i].isalpha() or expr[i] == "_":
            j = i
            bracket_depth = 0
            while j < len(expr):
                c = expr[j]
                if c == "[":
                    bracket_depth += 1
                    j += 1
                elif c == "]":
                    bracket_depth -= 1
                    j += 1
                    if bracket_depth == 0 and j < len(expr) and expr[j] not in ".[":
                        break
                elif bracket_depth > 0:
                    j += 1
                elif c.isalnum() or c in "_." or c == "(" or c == ")":
                    j += 1
                else:
                    break
            tokens.append(expr[i:j])
            i = j
            continue

        # Skip anything else
        i += 1

    return tokens


def _parse_value(token: str, ctx: SymbolicContext, step: int) -> z3.ArithRef:
    """
    Convert a single token (number or variable name) to a Z3 expression.
    """
    token = token.strip()
    # Boolean constants
    if token.lower() == "true":
        return z3.IntVal(1)
    if token.lower() == "false":
        return z3.IntVal(0)
    # Numeric literal
    try:
        val = int(token, 0)  # handles 0x prefix
        return z3.IntVal(val)
    except ValueError:
        pass
    # Variable reference
    return ctx.get_var(token, step)


def _build_arith_expr(
    tokens: list[str], ctx: SymbolicContext, step: int
) -> z3.ArithRef:
    """
    Build a Z3 arithmetic expression from tokens.
    Supports +, -, * with left-to-right evaluation (no precedence - keeps it simple).
    """
    if not tokens:
        return z3.IntVal(0)

    result = _parse_value(tokens[0], ctx, step)
    i = 1
    while i < len(tokens):
        if i + 1 >= len(tokens):
            break
        op = tokens[i]
        rhs = _parse_value(tokens[i + 1], ctx, step)
        if op == "+":
            result = result + rhs
        elif op == "-":
            result = result - rhs
        elif op == "*":
            result = result * rhs
        else:
            break  # unknown operator, stop
        i += 2

    return result


# ---------------------------------------------------------------------------
# Guard constraint builder
# ---------------------------------------------------------------------------

def parse_guard(
    guard_expr: str, ctx: SymbolicContext, step: int
) -> z3.BoolRef | None:
    """
    Parse a guard expression like "balances[msg.sender] >= amount"
    into a Z3 boolean constraint.

    Returns None if the expression cannot be parsed.
    """
    guard_expr = guard_expr.strip()

    # Strip require(...) or if(...) wrapper
    for wrapper in ("require", "assert"):
        if guard_expr.startswith(f"{wrapper}(") and guard_expr.endswith(")"):
            guard_expr = guard_expr[len(wrapper) + 1 : -1].strip()

    # Find the comparison operator
    for op_str in sorted(_CMP_OPS.keys(), key=len, reverse=True):
        # Avoid matching inside identifiers; use a split approach
        parts = _split_on_operator(guard_expr, op_str)
        if parts:
            lhs_tokens = _tokenize(parts[0])
            rhs_tokens = _tokenize(parts[1])
            lhs = _build_arith_expr(lhs_tokens, ctx, step)
            rhs = _build_arith_expr(rhs_tokens, ctx, step)
            return _apply_cmp(lhs, rhs, op_str)

    logger.warning("Could not parse guard expression: %s", guard_expr)
    return None


def _split_on_operator(expr: str, op: str) -> tuple[str, str] | None:
    """Split expression on a comparison operator, respecting brackets."""
    bracket_depth = 0
    paren_depth = 0
    i = 0
    while i < len(expr):
        c = expr[i]
        if c == "[":
            bracket_depth += 1
        elif c == "]":
            bracket_depth -= 1
        elif c == "(":
            paren_depth += 1
        elif c == ")":
            paren_depth -= 1
        elif bracket_depth == 0 and paren_depth == 0:
            if expr[i : i + len(op)] == op:
                # Make sure we don't match a longer operator
                # e.g., don't match '>' inside '>='
                if len(op) == 1 and i + 1 < len(expr) and expr[i + 1] == "=":
                    i += 1
                    continue
                lhs = expr[:i].strip()
                rhs = expr[i + len(op) :].strip()
                if lhs and rhs:
                    return (lhs, rhs)
        i += 1
    return None


def _apply_cmp(
    lhs: z3.ArithRef, rhs: z3.ArithRef, op: str
) -> z3.BoolRef:
    """Apply a comparison operator."""
    if op == ">=":
        return lhs >= rhs
    elif op == "<=":
        return lhs <= rhs
    elif op == "==":
        return lhs == rhs
    elif op == "!=":
        return lhs != rhs
    elif op == ">":
        return lhs > rhs
    elif op == "<":
        return lhs < rhs
    else:
        raise ValueError(f"Unknown comparison operator: {op}")


# ---------------------------------------------------------------------------
# Effect constraint builder
# ---------------------------------------------------------------------------

def parse_effect(
    effect_expr: str,
    ctx: SymbolicContext,
    current_step: int,
    next_step: int,
) -> z3.BoolRef | None:
    """
    Parse an effect expression like "balances[msg.sender] -= amount"
    into a Z3 constraint connecting current_step and next_step.

    Supported forms:
      variable = expr          →  var@next == expr@current
      variable += expr         →  var@next == var@current + expr@current
      variable -= expr         →  var@next == var@current - expr@current
      variable = variable + 1  →  var@next == var@current + 1

    Returns None if the expression cannot be parsed.
    """
    effect_expr = effect_expr.strip()

    # Try compound assignment operators first
    for compound_op in ("+=", "-="):
        parts = _split_on_assignment(effect_expr, compound_op)
        if parts:
            lhs_name = parts[0].strip()
            rhs_tokens = _tokenize(parts[1])
            lhs_next = ctx.get_var(lhs_name, next_step)
            lhs_curr = ctx.get_var(lhs_name, current_step)
            rhs_val = _build_arith_expr(rhs_tokens, ctx, current_step)
            if compound_op == "+=":
                return lhs_next == lhs_curr + rhs_val
            else:  # -=
                return lhs_next == lhs_curr - rhs_val

    # Try simple assignment: variable = expression
    parts = _split_on_assignment(effect_expr, "=")
    if parts:
        lhs_name = parts[0].strip()
        rhs_tokens = _tokenize(parts[1])
        lhs_next = ctx.get_var(lhs_name, next_step)
        rhs_val = _build_arith_expr(rhs_tokens, ctx, current_step)
        return lhs_next == rhs_val

    logger.warning("Could not parse effect expression: %s", effect_expr)
    return None


def _split_on_assignment(expr: str, op: str) -> tuple[str, str] | None:
    """Split on an assignment operator (=, +=, -=), respecting brackets."""
    bracket_depth = 0
    i = 0
    while i < len(expr):
        c = expr[i]
        if c == "[":
            bracket_depth += 1
        elif c == "]":
            bracket_depth -= 1
        elif bracket_depth == 0:
            if expr[i : i + len(op)] == op:
                # For '=', make sure we're not matching '==', '!=', '>=', '<='
                if op == "=":
                    if i > 0 and expr[i - 1] in "!<>+=-":
                        i += 1
                        continue
                    if i + 1 < len(expr) and expr[i + 1] == "=":
                        i += 1
                        continue
                lhs = expr[:i].strip()
                rhs = expr[i + len(op) :].strip()
                if lhs and rhs:
                    return (lhs, rhs)
        i += 1
    return None


# ---------------------------------------------------------------------------
# Bad condition parser
# ---------------------------------------------------------------------------

def _parse_value_with_step_resolution(
    token: str,
    ctx: SymbolicContext,
    initial_step: int,
    final_step: int,
) -> z3.ArithRef:
    """
    Like _parse_value but resolves _initial/_final/_0 suffixes to the
    correct step index.
    """
    token = token.strip()

    # Boolean constants
    if token.lower() == "true":
        return z3.IntVal(1)
    if token.lower() == "false":
        return z3.IntVal(0)

    # Numeric literal
    try:
        return z3.IntVal(int(token, 0))
    except ValueError:
        pass

    # Resolve step suffix
    if token.endswith("_initial"):
        return ctx.get_var(token[: -len("_initial")], initial_step)
    if token.endswith("_0"):
        return ctx.get_var(token[:-2], initial_step)
    if token.endswith("_final"):
        return ctx.get_var(token[: -len("_final")], final_step)

    # Default: final step
    return ctx.get_var(token, final_step)


def _build_arith_expr_bad_cond(
    tokens: list[str],
    ctx: SymbolicContext,
    initial_step: int,
    final_step: int,
) -> z3.ArithRef:
    """
    Build a Z3 arithmetic expression from tokens, resolving _initial/_final
    suffixes per-token.
    """
    if not tokens:
        return z3.IntVal(0)

    result = _parse_value_with_step_resolution(
        tokens[0], ctx, initial_step, final_step
    )
    i = 1
    while i < len(tokens):
        if i + 1 >= len(tokens):
            break
        op = tokens[i]
        rhs = _parse_value_with_step_resolution(
            tokens[i + 1], ctx, initial_step, final_step
        )
        if op == "+":
            result = result + rhs
        elif op == "-":
            result = result - rhs
        elif op == "*":
            result = result * rhs
        else:
            break
        i += 2

    return result


def parse_bad_condition(
    bad_cond: str,
    ctx: SymbolicContext,
    initial_step: int,
    final_step: int,
) -> z3.BoolRef | None:
    """
    Parse the bad condition (violation predicate) at the end of a witness path.

    Each side of the comparison is tokenized and parsed as a full arithmetic
    expression, so "balanceAfter < balanceBefore + fee" correctly produces
    two separate Z3 variables plus addition, rather than treating the right
    side as a single composite name.

    Variables with suffixes like "_initial", "_0", or "_final" are mapped to
    the corresponding step; unsuffixed variables default to final_step.

    Examples:
      "attacker_balance > attacker_balance_initial"
      "balanceAfter < balanceBefore + fee"
      "owner == attacker"
      "privileged == true"
    """
    bad_cond = bad_cond.strip()

    # Find comparison operator and split
    for op_str in sorted(_CMP_OPS.keys(), key=len, reverse=True):
        parts = _split_on_operator(bad_cond, op_str)
        if parts:
            lhs_tokens = _tokenize(parts[0].strip())
            rhs_tokens = _tokenize(parts[1].strip())

            lhs_val = _build_arith_expr_bad_cond(
                lhs_tokens, ctx, initial_step, final_step
            )
            rhs_val = _build_arith_expr_bad_cond(
                rhs_tokens, ctx, initial_step, final_step
            )

            return _apply_cmp(lhs_val, rhs_val, op_str)

    logger.warning("Could not parse bad condition: %s", bad_cond)
    return None


# ---------------------------------------------------------------------------
# CFA Validator - main class
# ---------------------------------------------------------------------------

class CfaValidator:
    """
    Deterministic Z3-based validator for CFA witness paths.

    Usage:
        validator = CfaValidator()
        output = validator.validate_all(lookout_output)
        for r in output.results:
            print(r.witness_id, r.status, r.reason)
    """

    def __init__(self, timeout_ms: int = _SOLVER_TIMEOUT_MS):
        self.timeout_ms = timeout_ms

    # -------------------------------------------------------------------
    # Validate a single witness
    # -------------------------------------------------------------------

    def validate_witness(
        self, witness: Witness, cfa: Cfa
    ) -> ValidationResult:
        """
        Check symbolic feasibility of a single witness path against the CFA.

        Returns a ValidationResult with status validated/spurious/refine_needed.
        """
        logger.info("Validating witness %s (lead %s) ...", witness.witness_id, witness.lead_id)
        start_time = time.perf_counter()

        ctx = SymbolicContext()
        solver = z3.Solver()
        solver.set("timeout", self.timeout_ms)

        constraints_count = 0
        num_steps = len(witness.steps)

        if num_steps == 0:
            return ValidationResult(
                witness_id=witness.witness_id,
                lead_id=witness.lead_id,
                status=ValidationStatus.SPURIOUS,
                reason="Witness has no steps.",
            )

        # Build a lookup: function name → CFA transition(s)
        transition_map: dict[str, list[CfaTransition]] = {}
        for t in cfa.transitions:
            transition_map.setdefault(t.function, []).append(t)

        # ----- Step 1: Encode guards and effects for each step -----
        unparsed_guards: list[str] = []
        unparsed_effects: list[str] = []

        for i, step in enumerate(witness.steps):
            # Find matching CFA transition(s)
            matching_transitions = transition_map.get(step.function, [])

            # Collect guards and effects from matching transitions
            guards: list[str] = []
            effects: list[str] = []

            for t in matching_transitions:
                if t.from_state == step.from_state and t.to_state == step.to_state:
                    guards.extend(t.guards)
                    effects.extend(t.effects)

            # If no exact match found, use any transition with same function name
            if not guards and not effects:
                for t in matching_transitions:
                    guards.extend(t.guards)
                    effects.extend(t.effects)

            # Encode guards at step i
            for guard_expr in guards:
                constraint = parse_guard(guard_expr, ctx, step=i)
                if constraint is not None:
                    solver.add(constraint)
                    constraints_count += 1
                else:
                    unparsed_guards.append(guard_expr)

            # Encode effects: connect step i → step i+1
            for effect_expr in effects:
                constraint = parse_effect(effect_expr, ctx, current_step=i, next_step=i + 1)
                if constraint is not None:
                    solver.add(constraint)
                    constraints_count += 1
                else:
                    unparsed_effects.append(effect_expr)

        # ----- Step 2: Frame axioms - unchanged variables carry forward -----
        all_vars = ctx.get_all_canonical_names()
        for i in range(num_steps):
            for var_name in all_vars:
                key_curr = f"{var_name}__{i}"
                key_next = f"{var_name}__{i + 1}"
                # Only add frame axiom if the next-step variable wasn't
                # already constrained by an effect
                if key_next not in ctx.get_all_vars():
                    # Variable not modified → carry forward
                    curr_var = ctx.get_var(var_name, i)
                    next_var = ctx.get_var(var_name, i + 1)
                    solver.add(next_var == curr_var)
                    constraints_count += 1

        # ----- Step 3: Encode bad condition at final step -----
        bad_constraint = parse_bad_condition(
            witness.bad_condition,
            ctx,
            initial_step=0,
            final_step=num_steps,
        )
        if bad_constraint is not None:
            solver.add(bad_constraint)
            constraints_count += 1
        else:
            elapsed = (time.perf_counter() - start_time) * 1000
            return ValidationResult(
                witness_id=witness.witness_id,
                lead_id=witness.lead_id,
                status=ValidationStatus.REFINE_NEEDED,
                reason=f"Could not parse bad_condition: {witness.bad_condition}",
                constraints_generated=constraints_count,
                solver_time_ms=elapsed,
            )

        # ----- Step 4: Add non-negativity constraints for balance-like vars -----
        # (optional heuristic - balances should be >= 0)
        for var_name in all_vars:
            if "balance" in var_name.lower():
                for step_idx in range(num_steps + 1):
                    v = ctx.get_var(var_name, step_idx)
                    solver.add(v >= 0)
                    constraints_count += 1

        # ----- Step 5: Solve -----
        logger.debug(
            "Witness %s: %d constraints, solving...", witness.witness_id, constraints_count
        )

        check_result = solver.check()
        elapsed = (time.perf_counter() - start_time) * 1000

        if check_result == z3.sat:
            model = solver.model()
            model_sketch = self._extract_model_sketch(model, ctx)
            return ValidationResult(
                witness_id=witness.witness_id,
                lead_id=witness.lead_id,
                status=ValidationStatus.VALIDATED,
                model_sketch=model_sketch,
                reason="All guards, effects, and bad condition are satisfiable.",
                constraints_generated=constraints_count,
                solver_time_ms=elapsed,
            )

        elif check_result == z3.unsat:
            return ValidationResult(
                witness_id=witness.witness_id,
                lead_id=witness.lead_id,
                status=ValidationStatus.SPURIOUS,
                reason=(
                    "The guard/effect constraints contradict the bad condition. "
                    "This witness path is infeasible."
                ),
                constraints_generated=constraints_count,
                solver_time_ms=elapsed,
            )

        else:  # z3.unknown
            return ValidationResult(
                witness_id=witness.witness_id,
                lead_id=witness.lead_id,
                status=ValidationStatus.REFINE_NEEDED,
                reason=(
                    f"Solver returned UNKNOWN (possibly timed out after "
                    f"{self.timeout_ms}ms). Consider simplifying the witness."
                ),
                constraints_generated=constraints_count,
                solver_time_ms=elapsed,
            )

    # -------------------------------------------------------------------
    # Validate all witnesses in a LookoutOutput
    # -------------------------------------------------------------------

    def validate_all(self, lookout_output: LookoutOutput) -> ValidatorOutput:
        """Validate every witness in the Lookout output."""
        results: list[ValidationResult] = []
        for witness in lookout_output.witnesses:
            result = self.validate_witness(witness, lookout_output.cfa)
            results.append(result)

        validated = sum(1 for r in results if r.status == ValidationStatus.VALIDATED)
        spurious = sum(1 for r in results if r.status == ValidationStatus.SPURIOUS)
        refine = sum(1 for r in results if r.status == ValidationStatus.REFINE_NEEDED)

        return ValidatorOutput(
            results=results,
            total_witnesses=len(results),
            validated_count=validated,
            spurious_count=spurious,
            refine_needed_count=refine,
        )

    # -------------------------------------------------------------------
    # Extract model sketch
    # -------------------------------------------------------------------

    @staticmethod
    def _extract_model_sketch(
        model: z3.ModelRef, ctx: SymbolicContext
    ) -> dict[str, Any]:
        """
        Extract a human-readable model sketch from a satisfying Z3 model.

        Groups variables by step for readability.
        """
        sketch: dict[str, Any] = {}
        for key, var in ctx.get_all_vars().items():
            val = model.evaluate(var, model_completion=True)
            # Group by variable name (everything before the last "__N")
            parts = key.rsplit("__", 1)
            var_name = parts[0]
            step = int(parts[1]) if len(parts) == 2 else 0
            step_key = f"step_{step}"

            if step_key not in sketch:
                sketch[step_key] = {}

            # Convert Z3 value to Python int/str
            try:
                sketch[step_key][var_name] = val.as_long()
            except (AttributeError, Exception):
                sketch[step_key][var_name] = str(val)

        return sketch

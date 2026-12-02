"""Condition and function semantics (Section 3.2 of the report).

Record-level binding: every condition of a function is evaluated against the SAME
evidence record, and the function holds in a context if at least one record of the
context satisfies it. Conditions are folded strictly left to right with the
preceding condition's connector (no operator precedence), exactly as in v1.

Operator semantics on a record r and field name x (values compared after strip and
case folding):
  missing field          -> every operator is False (including the NOT_ forms)
  EQUALS v               -> some value of x equals v
  NOT_EQUALS v           -> x is present and no value equals v
  CONTAINS s             -> some value of x contains s
  NOT_CONTAINS s         -> x is present and no value contains s
  IN [v...]              -> some value of x is in the list
  NOT_IN [v...]          -> x is present and no value is in the list
  REGEX p                -> some value of x matches p (search, not full match)
  EXISTS                 -> x is present with at least one non-empty value
Because each operator is evaluated on one record, the NOT_ forms negate a property
of that record, never the absence of a property in the whole context. This keeps
rule satisfaction monotone in the context (Lemma 1).
"""
from __future__ import annotations

import re
from functools import lru_cache
from typing import Iterable, Optional, Tuple

from .model import Condition, Function, Record


def _norm(s: str) -> str:
    return s.strip().casefold()


@lru_cache(maxsize=4096)
def _compile(pattern: str):
    return re.compile(pattern, re.IGNORECASE)


def eval_condition(c: Condition, rec: Record) -> bool:
    vals: Optional[Tuple[str, ...]] = rec.get(c.field)
    if vals is None:
        return False
    nv = [_norm(v) for v in vals]
    op = c.op
    if op == "EXISTS":
        return any(v for v in nv)
    if op in ("IN", "NOT_IN"):
        target = {_norm(str(x)) for x in (c.value or [])}
        hit = any(v in target for v in nv)
        return hit if op == "IN" else not hit
    if op == "REGEX":
        rx = _compile(str(c.value))
        return any(rx.search(v) for v in vals)
    t = _norm(str(c.value))
    if op == "EQUALS":
        return any(v == t for v in nv)
    if op == "NOT_EQUALS":
        return not any(v == t for v in nv)
    if op == "CONTAINS":
        return any(t in v for v in nv)
    if op == "NOT_CONTAINS":
        return not any(t in v for v in nv)
    raise ValueError(f"unknown operator {op}")


def eval_function_on_record(f: Function, rec: Record) -> bool:
    """Left fold: ((q1 o1 q2) o2 q3) ... ; an empty function is False."""
    if not f.conditions:
        return False
    acc = eval_condition(f.conditions[0], rec)
    for prev, cur in zip(f.conditions, f.conditions[1:]):
        val = eval_condition(cur, rec)
        if prev.next_op == "AND":
            acc = acc and val
        elif prev.next_op == "OR":
            acc = acc or val
        else:
            raise ValueError(f"unknown connector {prev.next_op}")
    return acc


def witnesses(f: Function, records: Iterable[Record]):
    return [r for r in records if eval_function_on_record(f, r)]

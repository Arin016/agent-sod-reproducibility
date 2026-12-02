"""Core data model for the reference evaluator.

Everything here mirrors Section 3 of the report: evidence records, scopes, agents,
principals, rules and the snapshot that a run evaluates. The model is plain data;
evaluation lives in engine.py and lifecycle in lifecycle.py.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, FrozenSet, Mapping, Optional, Tuple

# ---------------------------------------------------------------------------
# Scopes. A scope maps a dimension to a set of allowed values. TOP (None) means
# "no constraint". A dimension absent from a scope also means "any value".
# EMPTY is the empty scope: it overlaps with nothing.
# ---------------------------------------------------------------------------

Scope = Optional[Mapping[str, FrozenSet[str]]]
TOP: Scope = None


class _Empty:
    def __repr__(self) -> str:  # pragma: no cover - debugging aid
        return "EMPTY"


EMPTY = _Empty()


def scope_meet(a, b):
    """Intersection of two scopes (TOP is the identity, EMPTY absorbs)."""
    if a is EMPTY or b is EMPTY:
        return EMPTY
    if a is None:
        return b
    if b is None:
        return a
    out: Dict[str, FrozenSet[str]] = dict(a)
    for dim, vals in b.items():
        if dim in out:
            inter = out[dim] & vals
            if not inter:
                return EMPTY
            out[dim] = inter
        else:
            out[dim] = vals
    return out


def parse_scope(raw) -> Tuple[Scope, bool]:
    """Parse a raw scope value.

    Returns (scope, well_formed). Missing scope is TOP and well formed. A malformed
    scope (wrong type, empty value list, non-string values) is treated as TOP and
    reported as not well formed, so the finding can be flagged (fail-closed for a
    detective control: an unreadable scope never suppresses a violation).
    """
    if raw is None:
        return TOP, True
    if not isinstance(raw, Mapping):
        return TOP, False
    out: Dict[str, FrozenSet[str]] = {}
    for dim, vals in raw.items():
        if not isinstance(dim, str) or not isinstance(vals, (list, tuple, set, frozenset)):
            return TOP, False
        vals = [v for v in vals]
        if not vals or not all(isinstance(v, str) for v in vals):
            return TOP, False
        out[dim] = frozenset(v.strip().lower() for v in vals)
    return (out if out else TOP), True


# ---------------------------------------------------------------------------
# Evidence records
# ---------------------------------------------------------------------------

AGENT_KINDS = ("tool", "knowledge", "connection", "credential", "edge")
PRINCIPAL_KINDS = ("entitlement",)


@dataclass(frozen=True)
class Record:
    """One normalized capability (agent side) or entitlement (principal side)."""

    id: str
    source: str            # agent id or principal id that owns the record
    kind: str              # one of AGENT_KINDS or PRINCIPAL_KINDS
    fields: Tuple[Tuple[str, Tuple[str, ...]], ...]  # sorted (name, values) pairs
    scope: Scope = TOP
    scope_well_formed: bool = True
    credential_mode: Optional[str] = None  # "USER" or "AGENT" for tools, else None

    def get(self, name: str) -> Optional[Tuple[str, ...]]:
        for k, v in self.fields:
            if k == name:
                return v
        return None


def make_record(id: str, source: str, kind: str, fields: Mapping[str, object],
                scope=None, credential_mode: Optional[str] = None) -> Record:
    norm = []
    for k, v in sorted(fields.items()):
        if v is None:
            continue
        vals = v if isinstance(v, (list, tuple, set, frozenset)) else [v]
        vals = tuple(str(x) for x in vals)
        if vals:
            norm.append((k, vals))
    sc, ok = parse_scope(scope)
    return Record(id=id, source=source, kind=kind, fields=tuple(norm), scope=sc,
                  scope_well_formed=ok, credential_mode=credential_mode)


# ---------------------------------------------------------------------------
# Agents and principals
# ---------------------------------------------------------------------------

@dataclass
class Agent:
    id: str
    owner: Optional[str]                     # principal id; None = unknown owner
    invokers: Optional[FrozenSet[str]]       # principal or group ids; None = unknown
    edges: Tuple[str, ...] = ()              # declared invocations (agent ids)
    attrs: Dict[str, FrozenSet[str]] = field(default_factory=dict)  # grouping attributes
    records: Tuple[Record, ...] = ()


@dataclass
class Principal:
    id: str
    records: Tuple[Record, ...] = ()
    as_of: Optional[float] = None            # epoch seconds of the entitlement read
    available: bool = True                   # False = identity source failed for this principal


# ---------------------------------------------------------------------------
# Rules
# ---------------------------------------------------------------------------

OPS = ("EQUALS", "NOT_EQUALS", "CONTAINS", "NOT_CONTAINS", "IN", "NOT_IN", "REGEX", "EXISTS")


@dataclass(frozen=True)
class Condition:
    field: str
    op: str
    value: object = None          # str, or list of str for IN / NOT_IN
    next_op: str = "AND"          # connector to the NEXT condition: AND | OR


@dataclass(frozen=True)
class Function:
    id: str
    conditions: Tuple[Condition, ...]


# Context types (Section 3). The first five are the v1 taxonomy; the last four are
# the closure contexts introduced to make the taxonomy complete (Theorem 1).
T_AGENT_ONLY = "AGENT_ONLY"
T_CHAIN = "CHAIN"
T_OWNER = "OWNER_COMPOSITE"
T_INVOKER = "INVOKER_COMPOSITE"
T_CROSS = "CROSS_AGENT"
T_OWNER_CHAIN = "OWNER_CHAIN"
T_INVOKER_CHAIN = "INVOKER_CHAIN"
T_PRINCIPAL = "PRINCIPAL_CLOSURE"
T_IDENTITY = "IDENTITY_CLOSURE"

V1_TYPES = (T_AGENT_ONLY, T_OWNER, T_INVOKER, T_CHAIN, T_CROSS)
ALL_TYPES = V1_TYPES + (T_OWNER_CHAIN, T_INVOKER_CHAIN, T_PRINCIPAL, T_IDENTITY)
GROUP_ATTRS = ("connection", "credential", "owner", "invoker")


@dataclass(frozen=True)
class Rule:
    id: str
    functions: Tuple[Function, ...]
    contexts: Tuple[str, ...]                 # context types the rule is evaluated in
    group_by: Optional[str] = None            # for CROSS_AGENT / IDENTITY_CLOSURE
    severity: str = "HIGH"
    cross_owner_only: bool = False            # CHAIN refinement: witness path must cross owners


@dataclass
class Snapshot:
    """One self-consistent input state for a run."""

    agents: Dict[str, Agent]
    principals: Dict[str, Principal]
    groups: Dict[str, FrozenSet[str]] = field(default_factory=dict)  # group id -> members
    now: float = 0.0
    freshness_seconds: Optional[float] = None    # max age of entitlement data; None = no limit
    inventory_complete: bool = True              # False = agent inventory itself is partial

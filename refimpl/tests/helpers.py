import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from agentsod.model import (Agent, Condition, Function, Principal, Rule, Snapshot,  # noqa: E402
                            make_record)


def op(value, field="operation", operator="EQUALS"):
    return Function(f"{field}:{operator}:{value}", (Condition(field, operator, value),))


def tool(aid, n, operation, scope=None, mode="AGENT", **extra):
    fields = {"operation": operation, **extra}
    return make_record(f"{aid}.{n}", aid, "tool", fields, scope=scope, credential_mode=mode)


def ent(pid, n, operation, scope=None):
    return make_record(f"{pid}.{n}", pid, "entitlement", {"operation": operation}, scope=scope)


def agent(aid, records=(), owner=None, invokers=frozenset(), edges=(), **attrs):
    return Agent(aid, owner, invokers if invokers is None else frozenset(invokers), tuple(edges),
                 {k: frozenset(v) for k, v in attrs.items()}, tuple(records))


def person(pid, records=(), available=True, as_of=None):
    return Principal(pid, tuple(records), as_of=as_of, available=available)


def snap(agents, principals=(), groups=None, **kw):
    return Snapshot({a.id: a for a in agents}, {p.id: p for p in principals}, groups or {}, **kw)


def rule(rid, ops, contexts, group_by=None, cross_owner_only=False):
    return Rule(rid, tuple(op(o) for o in ops), tuple(contexts), group_by=group_by,
                cross_owner_only=cross_owner_only)

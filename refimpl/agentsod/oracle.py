"""Brute-force oracle: the specification evaluated literally, for differential testing.

No bitmasks, no SCC condensation, no scope grouping: every context's evidence set is
materialized and every combination of witnesses is tried. Only usable on small inputs.
"""
from __future__ import annotations

import itertools
from typing import Dict, List, Optional, Set, Tuple

from .conditions import eval_function_on_record
from .engine import COMPLETE, PARTIAL, UNAVAILABLE, fingerprint, worst
from .model import (ALL_TYPES, EMPTY, T_AGENT_ONLY, T_CHAIN, T_CROSS, T_IDENTITY, T_INVOKER,
                    T_INVOKER_CHAIN, T_OWNER, T_OWNER_CHAIN, T_PRINCIPAL, Rule, Snapshot, scope_meet)


def _reach(s: Snapshot, a: str) -> Set[str]:
    seen: Set[str] = set()

    def go(x: str):
        if x in seen or x not in s.agents:
            return
        seen.add(x)
        for y in s.agents[x].edges:
            go(y)
    go(a)
    return seen


def _reach_partial(s: Snapshot, a: str) -> bool:
    return any(y not in s.agents for x in _reach(s, a) for y in s.agents[x].edges)


def _pstate(s: Snapshot, pid: Optional[str]) -> str:
    if pid is None or pid not in s.principals or not s.principals[pid].available:
        return UNAVAILABLE
    p = s.principals[pid]
    if s.freshness_seconds is not None and (p.as_of is None or s.now - p.as_of > s.freshness_seconds):
        return PARTIAL
    return COMPLETE


def _expand(s: Snapshot, raw) -> Tuple[Set[str], bool]:
    out, ok, seen = set(), True, set()

    def go(x):
        nonlocal ok
        if x in seen:
            return
        seen.add(x)
        if x in s.groups:
            for y in s.groups[x]:
                go(y)
        elif x in s.principals:
            out.add(x)
        else:
            ok = False
    for x in raw:
        go(x)
    return out, ok


def contexts(s: Snapshot, types: Set[str], attrs: Set[str]):
    """Yield (ctype, key, agent_ids, principal_ids, completeness)."""
    A = s.agents
    inv = {a: (None if A[a].invokers is None else _expand(s, A[a].invokers)) for a in A}
    out = []
    for a in A:
        ag = A[a]
        if T_AGENT_ONLY in types:
            out.append((T_AGENT_ONLY, a, {a}, set(), COMPLETE))
        if T_CHAIN in types and ag.edges:
            out.append((T_CHAIN, a, _reach(s, a), set(), PARTIAL if _reach_partial(s, a) else COMPLETE))
        for t, ch in ((T_OWNER, False), (T_OWNER_CHAIN, True)):
            if t in types and (ag.edges or not ch):
                st = _pstate(s, ag.owner)
                if st != UNAVAILABLE:
                    mem = _reach(s, a) if ch else {a}
                    k = worst(st, PARTIAL if ch and _reach_partial(s, a) else COMPLETE)
                    out.append((t, a, mem, {ag.owner}, k))
        for t, ch in ((T_INVOKER, False), (T_INVOKER_CHAIN, True)):
            if t in types and (ag.edges or not ch) and inv[a] is not None:
                for u in sorted(inv[a][0]):
                    st = _pstate(s, u)
                    if st != UNAVAILABLE:
                        mem = _reach(s, a) if ch else {a}
                        k = worst(st, PARTIAL if ch and _reach_partial(s, a) else COMPLETE)
                        out.append((t, f"{a}|{u}", mem, {u}, k))
    for attr in attrs:
        vals: Dict[str, Set[str]] = {}
        unc = False
        for a in A:
            if attr == "owner":
                vs = {A[a].owner} if A[a].owner else set()
                unc |= A[a].owner is None
            elif attr == "invoker":
                vs = inv[a][0] if inv[a] else set()
                unc |= inv[a] is None or not inv[a][1]
            else:
                vs = set(A[a].attrs.get(attr, ()))
            for v in vs:
                vals.setdefault(v, set()).add(a)
        for v, mem in vals.items():
            if len(mem) < 2:
                continue
            base = PARTIAL if unc else COMPLETE
            if T_CROSS in types:
                out.append((T_CROSS, f"{attr}={v}", set(mem), set(), base))
            if T_IDENTITY in types:
                allm = set().union(*(_reach(s, x) for x in mem))
                part = any(_reach_partial(s, x) for x in mem)
                out.append((T_IDENTITY, f"{attr}={v}", allm, set(), worst(base, PARTIAL if part else COMPLETE)))
    if T_PRINCIPAL in types:
        ctrl: Dict[str, Set[str]] = {}
        unc = False
        for a in A:
            if A[a].owner:
                ctrl.setdefault(A[a].owner, set()).add(a)
            else:
                unc = True
            if inv[a] is None or not inv[a][1]:
                unc = True
            for u in (inv[a][0] if inv[a] else ()):
                ctrl.setdefault(u, set()).add(a)
        for p, ags in ctrl.items():
            st = _pstate(s, p)
            if st == UNAVAILABLE:
                continue
            allm = set().union(*(_reach(s, x) for x in ags))
            part = any(_reach_partial(s, x) for x in ags)
            out.append((T_PRINCIPAL, p, allm, {p}, worst(st, PARTIAL if part else COMPLETE,
                                                        PARTIAL if unc else COMPLETE)))
    return out


def _matches(s: Snapshot, rule: Rule, ctype: str, agents: Set[str], principals: Set[str]) -> bool:
    if not rule.functions:
        return False
    recs = [r for a in agents for r in s.agents[a].records] + \
           [r for p in principals for r in s.principals[p].records]
    per = [[r for r in recs if eval_function_on_record(f, r)] for f in rule.functions]
    if any(not w for w in per):
        return False
    need_cross = rule.cross_owner_only and ctype in (T_CHAIN, T_OWNER_CHAIN, T_INVOKER_CHAIN)
    for combo in itertools.product(*per):
        acc = None
        for w in combo:
            acc = scope_meet(acc, w.scope)
            if acc is EMPTY:
                break
        if acc is EMPTY:
            continue
        if need_cross:
            owners = {s.agents[w.source].owner for w in combo if w.source in s.agents}
            if len(owners) < 2 and None not in owners:
                continue
        return True
    return False


def evaluate(s: Snapshot, rules: List[Rule]):
    """Returns {fingerprint: (rule_id, ctype, key, sources, completeness, status)}."""
    types = {t for r in rules for t in r.contexts}
    attrs = {r.group_by for r in rules if r.group_by and (T_CROSS in r.contexts or T_IDENTITY in r.contexts)}
    ctxs = contexts(s, types, attrs)
    found = []
    for r in rules:
        for (t, key, ag, pr, k) in ctxs:
            if t not in r.contexts:
                continue
            if t in (T_CROSS, T_IDENTITY) and not key.startswith((r.group_by or "") + "="):
                continue
            if _matches(s, r, t, ag, pr):
                found.append([r.id, t, key, frozenset(ag) | frozenset(pr), k])
    order = {t: i for i, t in enumerate(ALL_TYPES)}
    out = {}
    for f in found:
        rid, t, key, src, k = f
        status = "PRIMARY"
        for g in found:
            if g is f or g[0] != rid:
                continue
            gs = g[3]
            smaller = gs < src
            same_earlier = gs == src and (order[g[1]], g[2]) < (order[t], key)
            if smaller or same_earlier:
                status = "SUBSUMED"
                break
        out[fingerprint(rid, t, key)] = (rid, t, key, src, k, status)
    return out

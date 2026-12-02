"""Reference evaluator for the complete specification (Sections 3 to 5 of the report).

Pipeline for one run over one snapshot:
  1. compile   : evaluate every rule function once per distinct record -> bitmask
  2. closure   : invocation-graph SCCs, reachable-capability masks per agent
  3. contexts  : build every context of the nine types, with completeness
  4. match     : bitmask containment, then scope-witness search for candidates
  5. subsume   : mark findings explained by a strictly smaller context
The output carries findings with evidence, a coverage map (completeness per
context) used by the lifecycle to decide closure, and data-quality findings.
"""
from __future__ import annotations

import hashlib
import time
from collections import defaultdict, deque
from dataclasses import dataclass, field
from typing import Dict, FrozenSet, List, Optional, Sequence, Set, Tuple

from .conditions import eval_function_on_record
from .model import (ALL_TYPES, EMPTY, T_AGENT_ONLY, T_CHAIN, T_CROSS, T_IDENTITY, T_INVOKER,
                    T_INVOKER_CHAIN, T_OWNER, T_OWNER_CHAIN, T_PRINCIPAL, Record, Rule, Snapshot,
                    scope_meet)

COMPLETE, PARTIAL, UNAVAILABLE = "COMPLETE", "PARTIAL", "UNAVAILABLE"
_RANK = {COMPLETE: 0, PARTIAL: 1, UNAVAILABLE: 2}
HUMANLESS = (T_AGENT_ONLY, T_CHAIN, T_CROSS, T_IDENTITY)


def worst(*ks: str) -> str:
    return max(ks, key=lambda k: _RANK[k]) if ks else COMPLETE


def fingerprint(rule_id: str, ctype: str, key: str) -> str:
    return hashlib.sha256(f"{rule_id}|{ctype}|{key}".encode()).hexdigest()[:20]


@dataclass
class Context:
    ctype: str
    key: str
    agents: Optional[Tuple[str, ...]]  # contributing agents; None = closure, expanded lazily
    principals: Tuple[str, ...]      # principals whose entitlements contribute
    mask: int                        # OR of function bits over all contributing sources
    completeness: str
    flags: FrozenSet[str] = frozenset()
    root: Optional[str] = None       # anchor agent for path evidence (chain-type contexts)
    roots: Tuple[str, ...] = ()      # closure roots: members = union of reach(root)


@dataclass
class Finding:
    rule_id: str
    ctype: str
    key: str
    fingerprint: str
    severity: str
    members: FrozenSet[str]          # contributing agents (shared object for closure contexts)
    principals: FrozenSet[str]       # contributing principals
    witnesses: Tuple[Tuple[str, str, str], ...]   # (function id, record id, source id)
    paths: Dict[str, Tuple[str, ...]]             # witness agent -> invocation path from root
    completeness: str
    flags: FrozenSet[str]
    status: str = "PRIMARY"          # PRIMARY | SUBSUMED
    subsumed_by: Optional[str] = None

    @property
    def sources(self) -> FrozenSet[str]:
        """Every agent and principal of the context (computed on demand)."""
        return self.members | self.principals if self.principals else self.members


@dataclass
class EvalResult:
    findings: List[Finding]
    coverage: Dict[Tuple[str, str], str]
    data_quality: List[Dict[str, str]]
    inventory_complete: bool
    timings: Dict[str, float] = field(default_factory=dict)
    stats: Dict[str, int] = field(default_factory=dict)

    def coverage_of(self, ctype: str, key: str, anchor: Optional[str] = None) -> str:
        """Completeness of a context in this run (used to decide lifecycle closure).

        exact context -> its completeness; otherwise the anchor-level marker for the
        family the context belongs to; otherwise the context no longer exists, which is
        a complete observation only if the agent inventory itself is complete.
        """
        if (ctype, key) in self.coverage:
            return self.coverage[(ctype, key)]
        if anchor is not None and (ctype, anchor) in self.coverage:
            return self.coverage[(ctype, anchor)]
        return COMPLETE if self.inventory_complete else PARTIAL


def anchor_key(ctype: str, key: str) -> Optional[str]:
    """The family marker key a context key falls back to (see EvalResult.coverage_of)."""
    if ctype in (T_INVOKER, T_INVOKER_CHAIN):
        return key.split("|", 1)[0] + "|*"
    if ctype in (T_CROSS, T_IDENTITY):
        return key.split("=", 1)[0] + "=*"
    if ctype == T_PRINCIPAL:
        return "*"
    return None


class Engine:
    def __init__(self, snapshot: Snapshot, rules: Sequence[Rule]):
        self.s = snapshot
        self.rules = list(rules)
        self.dq: List[Dict[str, str]] = []
        self.coverage: Dict[Tuple[str, str], str] = {}
        self.t: Dict[str, float] = {}

    # ------------------------------------------------------------------ compile
    def _compile(self):
        t0 = time.perf_counter()
        self.fun_index: List[Tuple[Rule, int]] = []
        self.rule_mask: Dict[str, int] = {}
        for r in self.rules:
            m = 0
            for i, _f in enumerate(r.functions):
                gid = len(self.fun_index)
                self.fun_index.append((r, i))
                m |= 1 << gid
            self.rule_mask[r.id] = m
        # Inverted index (semantics-preserving): for a function whose connectors are all
        # AND, every condition is necessary, so an EQUALS / IN condition on a field names
        # the only values a satisfying record can carry. Such functions are evaluated only
        # for records holding one of those values; all other functions are always evaluated.
        index: Dict[Tuple[str, str], List[int]] = defaultdict(list)
        always: List[int] = []
        for gid, (r, i) in enumerate(self.fun_index):
            f = r.functions[i]
            key_cond = None
            if f.conditions and all(c.next_op == "AND" for c in f.conditions[:-1]):
                for c in f.conditions:
                    if c.op in ("EQUALS", "IN"):
                        key_cond = c
                        break
            if key_cond is None:
                always.append(gid)
            else:
                vals = key_cond.value if key_cond.op == "IN" else [key_cond.value]
                for v in vals or ():
                    index[(key_cond.field, str(v).strip().casefold())].append(gid)
        self.stats_indexed = len(self.fun_index) - len(always)
        cache: Dict[Tuple, int] = {}
        self.src_mask: Dict[str, int] = defaultdict(int)
        self.src_wit: Dict[str, Dict[int, List[Record]]] = defaultdict(lambda: defaultdict(list))
        self.fun_sources: Dict[int, Set[str]] = defaultdict(set)   # gid -> sources with a witness
        self.record_of: Dict[str, Record] = {}
        evals = 0

        def add(rec: Record):
            nonlocal evals
            key = rec.fields
            m = cache.get(key)
            if m is None:
                m = 0
                cand = set(always)
                for fname, vals in rec.fields:
                    for v in vals:
                        hit = index.get((fname, v.strip().casefold()))
                        if hit:
                            cand.update(hit)
                for gid in cand:
                    r, i = self.fun_index[gid]
                    evals += 1
                    if eval_function_on_record(r.functions[i], rec):
                        m |= 1 << gid
                cache[key] = m
            self.record_of[rec.id] = rec
            if not rec.scope_well_formed:
                self.dq.append({"type": "MALFORMED_SCOPE", "subject": rec.id,
                                "detail": "scope unreadable; treated as unconstrained"})
            if m:
                self.src_mask[rec.source] |= m
                gid = 0
                mm = m
                while mm:
                    if mm & 1:
                        self.src_wit[rec.source][gid].append(rec)
                        self.fun_sources[gid].add(rec.source)
                    mm >>= 1
                    gid += 1

        for a in self.s.agents.values():
            for rec in a.records:
                add(rec)
        for p in self.s.principals.values():
            for rec in p.records:
                add(rec)
        self.stats_evals = evals
        self.stats_distinct = len(cache)
        self.t["compile"] = time.perf_counter() - t0

    # ------------------------------------------------------------------ closure
    def _closure(self):
        """Tarjan SCC (iterative), then reachable masks over the condensation DAG."""
        t0 = time.perf_counter()
        A = self.s.agents
        self.children: Dict[str, List[str]] = {}
        self.unresolved: Dict[str, List[str]] = {}
        for a in A.values():
            self.children[a.id] = [b for b in a.edges if b in A]
            self.unresolved[a.id] = [b for b in a.edges if b not in A]
            for b in self.unresolved[a.id]:
                self.dq.append({"type": "UNRESOLVED_EDGE", "subject": a.id,
                                "detail": f"invokes {b}, which is not in the snapshot"})
        index: Dict[str, int] = {}
        low: Dict[str, int] = {}
        onstack: Set[str] = set()
        stack: List[str] = []
        comp: Dict[str, int] = {}
        comps: List[List[str]] = []
        counter = 0
        for start in A:
            if start in index:
                continue
            work = [(start, 0)]
            while work:
                v, pi = work.pop()
                if pi == 0:
                    index[v] = low[v] = counter
                    counter += 1
                    stack.append(v)
                    onstack.add(v)
                kids = self.children[v]
                recurse = False
                for i in range(pi, len(kids)):
                    w = kids[i]
                    if w not in index:
                        work.append((v, i + 1))
                        work.append((w, 0))
                        recurse = True
                        break
                    elif w in onstack:
                        low[v] = min(low[v], index[w])
                if recurse:
                    continue
                if low[v] == index[v]:
                    c = []
                    while True:
                        w = stack.pop()
                        onstack.discard(w)
                        comp[w] = len(comps)
                        c.append(w)
                        if w == v:
                            break
                    comps.append(c)
                if work:
                    u = work[-1][0]
                    low[u] = min(low[u], low[v])
        # Tarjan emits components in reverse topological order: children first.
        cmask = [0] * len(comps)
        cpart = [False] * len(comps)
        for ci, members in enumerate(comps):
            m = 0
            part = False
            for v in members:
                m |= self.src_mask.get(v, 0)
                part = part or bool(self.unresolved[v])
                for w in self.children[v]:
                    cw = comp[w]
                    if cw != ci:
                        m |= cmask[cw]
                        part = part or cpart[cw]
            cmask[ci] = m
            cpart[ci] = part
            if len(members) > 1 or any(v in self.children[v] for v in members):
                self.dq.append({"type": "CYCLE", "subject": ",".join(sorted(members)),
                                "detail": "invocation cycle; evaluated once per component"})
        self.comp, self.cmask, self.cpart = comp, cmask, cpart
        self.comps = comps
        self.comp_children = [sorted({comp[w] for v in members for w in self.children[v]} - {ci})
                              for ci, members in enumerate(comps)]
        self._comp_reach: Dict[int, FrozenSet[str]] = {}
        self.t["closure"] = time.perf_counter() - t0

    def comp_reach(self, ci: int) -> FrozenSet[str]:
        """Agents reachable from component ci (shared by every agent of the component).

        Computed lazily, children before parents, and memoized per component, so a giant
        invocation cycle costs one set rather than one set per member.
        """
        hit = self._comp_reach.get(ci)
        if hit is not None:
            return hit
        stack = [(ci, False)]
        while stack:
            c, expanded = stack.pop()
            if c in self._comp_reach:
                continue
            if not expanded:
                stack.append((c, True))
                stack.extend((d, False) for d in self.comp_children[c] if d not in self._comp_reach)
                continue
            acc = set(self.comps[c])
            for d in self.comp_children[c]:
                acc |= self._comp_reach[d]
            self._comp_reach[c] = frozenset(acc)
        return self._comp_reach[ci]

    def reach(self, a: str) -> FrozenSet[str]:
        return self.comp_reach(self.comp[a])

    def paths_to(self, root: str, targets) -> Dict[str, Tuple[str, ...]]:
        """Shortest invocation path from root to each target (BFS, stops when all found)."""
        want = set(targets)
        parent: Dict[str, Optional[str]] = {root: None}
        found: Dict[str, Tuple[str, ...]] = {}

        def path(v):
            out = []
            while v is not None:
                out.append(v)
                v = parent[v]
            return tuple(reversed(out))
        if root in want:
            found[root] = (root,)
            want.discard(root)
        q = deque([root])
        while q and want:
            v = q.popleft()
            for w in self.children[v]:
                if w not in parent:
                    parent[w] = v
                    if w in want:
                        found[w] = path(w)
                        want.discard(w)
                    q.append(w)
        return found

    def closure_mask(self, a: str) -> int:
        return self.cmask[self.comp[a]]

    def closure_partial(self, a: str) -> bool:
        return self.cpart[self.comp[a]]

    # ------------------------------------------------------------------ identity
    def _principal_state(self, pid: Optional[str]) -> Tuple[str, FrozenSet[str]]:
        if pid is None:
            return UNAVAILABLE, frozenset()
        p = self.s.principals.get(pid)
        if p is None or not p.available:
            return UNAVAILABLE, frozenset()
        if self.s.freshness_seconds is not None:
            if p.as_of is None or self.s.now - p.as_of > self.s.freshness_seconds:
                return PARTIAL, frozenset({"STALE_IDENTITY"})
        return COMPLETE, frozenset()

    def expand_invokers(self, raw: FrozenSet[str]) -> Tuple[Set[str], bool]:
        """Nested group expansion with cycle safety. Returns (principals, complete)."""
        out: Set[str] = set()
        complete = True
        seen: Set[str] = set()
        stack = list(raw)
        while stack:
            x = stack.pop()
            if x in seen:
                continue
            seen.add(x)
            if x in self.s.groups:
                stack.extend(self.s.groups[x])
            elif x in self.s.principals:
                out.add(x)
            else:
                complete = False
                self.dq.append({"type": "UNKNOWN_PRINCIPAL_OR_GROUP", "subject": x,
                                "detail": "invoker reference could not be resolved"})
        return out, complete

    # ------------------------------------------------------------------ contexts
    def _contexts(self) -> List[Context]:
        t0 = time.perf_counter()
        A, s = self.s.agents, self.s
        ctxs: List[Context] = []
        types_needed: Set[str] = {t for r in self.rules for t in r.contexts}
        group_attrs: Set[str] = {r.group_by for r in self.rules
                                 if r.group_by and (T_CROSS in r.contexts or T_IDENTITY in r.contexts)}

        def chain_info(a: str):
            # members are NOT expanded here: only contexts that pass the bitmask filter
            # are expanded (see members()), which keeps dense graphs linear in practice
            return None, self.closure_mask(a), self.closure_partial(a)

        self.invokers_of: Dict[str, Optional[Set[str]]] = {}
        self.inv_complete: Dict[str, bool] = {}
        for a in A.values():
            if a.invokers is None:
                self.invokers_of[a.id] = None
                self.inv_complete[a.id] = False
                self.dq.append({"type": "UNKNOWN_INVOKERS", "subject": a.id,
                                "detail": "who may invoke this agent is unknown"})
            else:
                us, ok = self.expand_invokers(a.invokers)
                self.invokers_of[a.id] = us
                self.inv_complete[a.id] = ok
            if a.owner is None:
                self.dq.append({"type": "UNKNOWN_OWNER", "subject": a.id,
                                "detail": "owner is unknown"})

        for a in A.values():
            has_edges = bool(a.edges)
            if T_AGENT_ONLY in types_needed:
                ctxs.append(Context(T_AGENT_ONLY, a.id, (a.id,), (), self.src_mask.get(a.id, 0),
                                    COMPLETE, root=a.id))
            if T_CHAIN in types_needed and has_edges:
                members, m, part = chain_info(a.id)
                ctxs.append(Context(T_CHAIN, a.id, members, (), m, PARTIAL if part else COMPLETE,
                                    frozenset({"UNRESOLVED_EDGES"}) if part else frozenset(), root=a.id,
                                    roots=(a.id,)))
            for t, use_chain in ((T_OWNER, False), (T_OWNER_CHAIN, True)):
                if t not in types_needed or (use_chain and not has_edges):
                    continue
                st, fl = self._principal_state(a.owner)
                if st == UNAVAILABLE:
                    self.coverage[(t, a.id)] = UNAVAILABLE
                    continue
                if use_chain:
                    members, m, part = chain_info(a.id)
                else:
                    members, m, part = (a.id,), self.src_mask.get(a.id, 0), False
                m |= self.src_mask.get(a.owner, 0)
                k = worst(st, PARTIAL if part else COMPLETE)
                ctxs.append(Context(t, a.id, members, (a.owner,), m, k,
                                    fl | (frozenset({"UNRESOLVED_EDGES"}) if part else frozenset()),
                                    root=a.id, roots=(a.id,) if use_chain else ()))
            for t, use_chain in ((T_INVOKER, False), (T_INVOKER_CHAIN, True)):
                if t not in types_needed or (use_chain and not has_edges):
                    continue
                us = self.invokers_of[a.id]
                if us is None:
                    self.coverage[(t, a.id + "|*")] = UNAVAILABLE
                    continue
                if not self.inv_complete[a.id]:
                    self.coverage[(t, a.id + "|*")] = PARTIAL
                if use_chain:
                    members, base, part = chain_info(a.id)
                else:
                    members, base, part = (a.id,), self.src_mask.get(a.id, 0), False
                for u in sorted(us):
                    st, fl = self._principal_state(u)
                    key = f"{a.id}|{u}"
                    if st == UNAVAILABLE:
                        self.coverage[(t, key)] = UNAVAILABLE
                        continue
                    k = worst(st, PARTIAL if part else COMPLETE)
                    ctxs.append(Context(t, key, members, (u,), base | self.src_mask.get(u, 0), k,
                                        fl | (frozenset({"UNRESOLVED_EDGES"}) if part else frozenset()),
                                        root=a.id, roots=(a.id,) if use_chain else ()))

        # grouping contexts
        for attr in sorted(group_attrs):
            groups: Dict[str, List[str]] = defaultdict(list)
            uncertain = False
            for a in A.values():
                if attr == "owner":
                    vals = {a.owner} if a.owner else set()
                    uncertain = uncertain or a.owner is None
                elif attr == "invoker":
                    us = self.invokers_of[a.id]
                    vals = us or set()
                    uncertain = uncertain or us is None or not self.inv_complete[a.id]
                else:
                    vals = set(a.attrs.get(attr, ()))
                for v in vals:
                    groups[v].append(a.id)
            for t in (T_CROSS, T_IDENTITY):
                if t not in types_needed:
                    continue
                if uncertain:
                    self.coverage[(t, attr + "=*")] = PARTIAL
                for v, members in sorted(groups.items()):
                    if len(members) < 2:
                        continue
                    key = f"{attr}={v}"
                    base_k = PARTIAL if uncertain else COMPLETE
                    if t == T_CROSS:
                        m = 0
                        for x in members:
                            m |= self.src_mask.get(x, 0)
                        ctxs.append(Context(t, key, tuple(sorted(members)), (), m, base_k))
                    else:
                        m, part = 0, False
                        for x in members:
                            m |= self.closure_mask(x)
                            part = part or self.closure_partial(x)
                        ctxs.append(Context(t, key, None, (), m,
                                            worst(base_k, PARTIAL if part else COMPLETE),
                                            frozenset({"UNRESOLVED_EDGES"}) if part else frozenset(),
                                            roots=tuple(sorted(members))))

        if T_PRINCIPAL in types_needed:
            ctrl: Dict[str, Set[str]] = defaultdict(set)
            uncertain = False
            for a in A.values():
                if a.owner:
                    ctrl[a.owner].add(a.id)
                else:
                    uncertain = True
                us = self.invokers_of[a.id]
                if us is None or not self.inv_complete[a.id]:
                    uncertain = True
                for u in us or ():
                    ctrl[u].add(a.id)
            if uncertain:
                self.coverage[(T_PRINCIPAL, "*")] = PARTIAL
            for p, agents in sorted(ctrl.items()):
                st, fl = self._principal_state(p)
                if st == UNAVAILABLE:
                    self.coverage[(T_PRINCIPAL, p)] = UNAVAILABLE
                    continue
                m, part = self.src_mask.get(p, 0), False
                for x in agents:
                    m |= self.closure_mask(x)
                    part = part or self.closure_partial(x)
                k = worst(st, PARTIAL if part else COMPLETE, PARTIAL if uncertain else COMPLETE)
                ctxs.append(Context(T_PRINCIPAL, p, None, (p,), m, k,
                                    fl | (frozenset({"UNRESOLVED_EDGES"}) if part else frozenset()),
                                    roots=tuple(sorted(agents))))
        for c in ctxs:
            self.coverage[(c.ctype, c.key)] = c.completeness
        self.t["contexts"] = time.perf_counter() - t0
        return ctxs

    # ------------------------------------------------------------------ match
    def members(self, ctx: Context) -> FrozenSet[str]:
        """Expand a closure context's agents on demand (cached on the context)."""
        if ctx.agents is None:
            if len(ctx.roots) == 1:
                ctx.agents = self.reach(ctx.roots[0])          # shared object, not a copy
            else:
                allm: Set[str] = set()
                for r in ctx.roots:
                    allm |= self.reach(r)
                ctx.agents = frozenset(allm)
        elif not isinstance(ctx.agents, frozenset):
            ctx.agents = frozenset(ctx.agents)
        return ctx.agents

    def _scope_search(self, rule: Rule, ctx: Context):
        """Find one witness per function whose scopes share a common point.

        Witnesses are grouped by scope so the search branches on distinct scopes only.
        Returns the chosen records, or None if no consistent choice exists.
        """
        mem = self.members(ctx)
        prin = set(ctx.principals)
        base = self.fun_offset[rule.id]
        per_fun: List[List[Record]] = []
        for i in range(len(rule.functions)):
            gid = base + i
            ws: List[Record] = []
            fsrc = self.fun_sources.get(gid, ())
            if len(mem) + len(prin) < len(fsrc):          # iterate the smaller side
                for sid in list(mem) + list(prin):
                    if sid in fsrc:
                        ws.extend(self.src_wit[sid][gid])
            else:
                for sid in fsrc:
                    if sid in mem or sid in prin:
                        ws.extend(self.src_wit[sid][gid])
            if not ws:
                return None
            ws.sort(key=lambda r: (r.source, r.id))
            by_scope: Dict[object, List[Record]] = {}
            for w in ws:
                sk = None if w.scope is None else tuple(sorted((d, tuple(sorted(v))) for d, v in w.scope.items()))
                by_scope.setdefault(sk, []).append(w)
            # unconstrained witnesses first: they can never be the reason for a failure
            ordered = sorted(by_scope.items(), key=lambda kv: (kv[0] is not None, str(kv[0])))
            per_fun.append([lst for _k, lst in ordered])
        owners = self.s.agents
        need_cross = rule.cross_owner_only and ctx.ctype in (T_CHAIN, T_OWNER_CHAIN, T_INVOKER_CHAIN)

        def owner_of(rec: Record) -> Optional[str]:
            a = owners.get(rec.source)
            return a.owner if a else None

        chosen: List[Record] = []

        def dfs(i: int, acc) -> bool:
            if i == len(per_fun):
                if need_cross:
                    agent_recs = [r for r in chosen if r.source in owners]
                    os_ = {owner_of(r) for r in agent_recs}
                    if len(os_) < 2 and None not in os_:
                        return False
                return True
            for group in per_fun[i]:
                if need_cross:
                    candidates = group           # owner check needs the concrete record
                else:
                    candidates = group[:1]       # one representative per distinct scope
                for w in candidates:
                    nxt = scope_meet(acc, w.scope)
                    if nxt is EMPTY:
                        break                    # same scope for the whole group
                    chosen.append(w)
                    if dfs(i + 1, nxt):
                        return True
                    chosen.pop()
            return False

        return list(chosen) if dfs(0, None) else None

    def _finding(self, r: Rule, t: str, c: Context, chosen: List[Record]) -> Finding:
        flags = set(c.flags)
        if any(not w.scope_well_formed for w in chosen):
            flags.add("SCOPE_UNCERTAIN")
        if t in HUMANLESS and any(w.credential_mode == "USER" for w in chosen):
            flags.add("REQUIRES_USER_CREDENTIAL")
        wit = tuple((r.functions[i].id, w.id, w.source) for i, w in enumerate(chosen))
        f = Finding(rule_id=r.id, ctype=t, key=c.key, fingerprint=fingerprint(r.id, t, c.key),
                    severity=r.severity, members=self.members(c), principals=frozenset(c.principals),
                    witnesses=wit, paths={},
                    completeness=c.completeness, flags=frozenset(flags))
        if c.root is not None and t in (T_CHAIN, T_OWNER_CHAIN, T_INVOKER_CHAIN):
            f._root = c.root            # paths are filled in for primary findings only
        return f

    def _match(self, ctxs: List[Context]) -> List[Finding]:
        t0 = time.perf_counter()
        self.fun_offset: Dict[str, int] = {}
        off = 0
        for r in self.rules:
            self.fun_offset[r.id] = off
            off += len(r.functions)
        # contexts with the same mask are interchangeable for the bitmask test, so each rule
        # is tested once per distinct mask; mask 0 can satisfy no rule and is skipped
        by_type: Dict[str, Dict[int, List[Context]]] = defaultdict(lambda: defaultdict(list))
        for c in ctxs:
            if c.mask:
                by_type[c.ctype][c.mask].append(c)
        findings: List[Finding] = []
        candidates = 0
        scope_time = 0.0
        memo: Dict[Tuple, Tuple] = {}     # (rule, member set, principals, chain-like) -> witnesses
        for r in self.rules:
            rm = self.rule_mask[r.id]
            if not r.functions:
                continue
            for t in r.contexts:
                matching = [c for mask, group in by_type.get(t, {}).items()
                            if mask & rm == rm for c in group]
                for c in matching:
                    if t in (T_CROSS, T_IDENTITY) and not c.key.startswith((r.group_by or "") + "="):
                        continue
                    candidates += 1
                    ts = time.perf_counter()
                    mem = self.members(c)
                    chainlike = t in (T_CHAIN, T_OWNER_CHAIN, T_INVOKER_CHAIN)
                    mkey = (r.id, id(mem), c.principals, chainlike)
                    hit = memo.get(mkey)
                    if hit is None:
                        hit = (mem, self._scope_search(r, c))   # keep mem alive: id() stays unique
                        memo[mkey] = hit
                    chosen = hit[1]
                    scope_time += time.perf_counter() - ts
                    if chosen is None:
                        continue
                    findings.append(self._finding(r, t, c, chosen))
        self.stats_candidates = candidates
        self.t["match"] = time.perf_counter() - t0 - scope_time
        self.t["scope"] = scope_time
        return findings

    # ------------------------------------------------------------------ subsume
    def _subsume(self, findings: List[Finding]) -> None:
        """A finding is SUBSUMED if a finding of the same rule has a strictly smaller
        source set, or the same source set and an earlier context type (canonical order).

        Source sets are compared structurally as (agents M, principals P): agents and
        principals are disjoint, so (M2, P2) <= (M, P) iff M2 <= M and P2 <= P.
        Key observation: if any finding is strictly contained in F, then some PRIMARY
        finding (a minimal element) is, because containment is a partial order and the
        set of findings is finite. So keys are processed in increasing size and tested
        against the primaries found so far only. Candidate primaries are enumerated per
        subset P2 of P (principal sets have at most a few elements), iterating the smaller
        of: the primaries with principal set P2, or M through an index of those primaries
        by one element of their agent set (M2 <= M implies min(M2) is in M).
        """
        t0 = time.perf_counter()
        order = {t: i for i, t in enumerate(ALL_TYPES)}

        def subsets(ps: FrozenSet[str]):
            items = sorted(ps)
            for mask in range(1 << len(items)):
                yield frozenset(items[i] for i in range(len(items)) if mask >> i & 1)

        rank = lambda f: (len(f.members) + len(f.principals), order[f.ctype], f.key)
        by_rule: Dict[str, List[Finding]] = defaultdict(list)
        for f in findings:
            by_rule[f.rule_id].append(f)
        for fs in by_rule.values():
            groups: Dict[Tuple[FrozenSet[str], FrozenSet[str]], List[Finding]] = defaultdict(list)
            for f in fs:
                groups[(f.members, f.principals)].append(f)
            for g in groups.values():
                g.sort(key=rank)
            keys = sorted(groups, key=lambda k: rank(groups[k][0]))
            prim_by_p: Dict[FrozenSet[str], List[Tuple]] = defaultdict(list)
            prim_idx: Dict[Tuple[FrozenSet[str], Optional[str]], List[Tuple]] = defaultdict(list)
            for k in keys:
                m, ps = k
                g = groups[k]
                best = None
                for p2 in subsets(ps):
                    pool = prim_by_p.get(p2, ())
                    if not pool:
                        continue
                    if len(pool) <= len(m):
                        cands = (k2 for k2 in pool if len(k2[0]) <= len(m) and k2[0] <= m)
                    else:
                        cands = [k2 for k2 in prim_idx.get((p2, None), ())]
                        for x in m:
                            cands.extend(k2 for k2 in prim_idx.get((p2, x), ())
                                         if len(k2[0]) <= len(m) and k2[0] <= m)
                    for k2 in cands:
                        h = groups[k2][0]
                        if best is None or rank(h) < rank(best):
                            best = h
                if best is not None:
                    for f in g:
                        f.status, f.subsumed_by = "SUBSUMED", best.fingerprint
                else:
                    for f in g[1:]:
                        f.status, f.subsumed_by = "SUBSUMED", g[0].fingerprint
                    prim_by_p[ps].append(k)
                    prim_idx[(ps, min(m) if m else None)].append(k)
        self.t["subsume"] = time.perf_counter() - t0

    def _paths(self, findings: List[Finding]) -> None:
        """Invocation-path evidence for primary chain-type findings."""
        t0 = time.perf_counter()
        for f in findings:
            root = getattr(f, "_root", None)
            if root is None or f.status != "PRIMARY":
                continue
            f.paths = self.paths_to(root, {src for _fid, _rid, src in f.witnesses if src in self.s.agents})
        self.t["paths"] = time.perf_counter() - t0

    # ------------------------------------------------------------------ run
    def run(self) -> EvalResult:
        t0 = time.perf_counter()
        self._compile()
        self._closure()
        ctxs = self._contexts()
        findings = self._match(ctxs)
        self._subsume(findings)
        self._paths(findings)
        self.t["total"] = time.perf_counter() - t0
        return EvalResult(
            findings=findings, coverage=self.coverage, data_quality=self.dq,
            inventory_complete=self.s.inventory_complete, timings=dict(self.t),
            stats={"contexts": len(ctxs), "candidates": self.stats_candidates,
                   "function_evals": self.stats_evals, "distinct_records": self.stats_distinct,
                   "functions": len(self.fun_index), "indexed_functions": self.stats_indexed,
                   "findings": len(findings),
                   "primary": sum(1 for f in findings if f.status == "PRIMARY")})


def evaluate(snapshot: Snapshot, rules: Sequence[Rule]) -> EvalResult:
    return Engine(snapshot, rules).run()

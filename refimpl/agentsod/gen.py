"""Deterministic synthetic workload generator (fixtures, differential tests, benchmarks).

Every parameter is explicit and every output is a pure function of (params, seed),
so any reported number can be regenerated exactly.
"""
from __future__ import annotations

import random
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

from .model import (ALL_TYPES, T_CROSS, T_IDENTITY, Agent, Condition, Function, Principal, Rule,
                    Snapshot, make_record)

OPERATIONS = ["read_invoice", "approve_payment", "initiate_payment", "create_vendor", "read_drive",
              "send_external", "create_po", "approve_po", "post_journal", "reverse_journal",
              "read_hr", "update_bank", "export_data", "delete_record"]
CONNECTORS = ["sharepoint", "sap", "outlook", "http", "dataverse", "salesforce", "netsuite", "oracle"]
ENTS = ["ap_approver", "po_creator", "vendor_master", "gl_poster", "payment_releaser",
        "hr_admin", "bank_admin", "treasury"]
PLANTS = ["p1", "p2", "p3", "p4"]
LOCS = ["pune", "chennai", "dallas", "berlin"]


@dataclass
class GenParams:
    agents: int = 20
    principals: int = 8
    records_per_agent: Tuple[int, int] = (1, 4)
    ents_per_principal: Tuple[int, int] = (0, 3)
    out_degree: float = 0.6          # mean declared invocations per agent
    missing_edge_rate: float = 0.05  # share of edges to agents absent from the snapshot
    connections: int = 6
    credentials: int = 4
    invokers_per_agent: Tuple[int, int] = (0, 3)
    groups: int = 2
    unknown_owner_rate: float = 0.05
    unknown_invoker_rate: float = 0.05
    unavailable_principal_rate: float = 0.05
    stale_principal_rate: float = 0.05
    scoped_rate: float = 0.3
    malformed_scope_rate: float = 0.02
    user_cred_rate: float = 0.3
    rules: int = 6
    functions_per_rule: Tuple[int, int] = (2, 3)
    conditions_per_function: Tuple[int, int] = (1, 3)
    rule_types: Tuple[str, ...] = ALL_TYPES
    vocab: int = 0                   # >0: realistic mode with a Zipf-distributed operation vocabulary
    zipf_s: float = 1.1
    ops_per_function: Tuple[int, int] = (1, 3)


def _vocab(p: "GenParams"):
    ops = [f"op{i:04d}" for i in range(p.vocab)]
    weights = [1.0 / (i + 1) ** p.zipf_s for i in range(p.vocab)]
    return ops, weights


def _scope(rng: random.Random, p: GenParams):
    if rng.random() >= p.scoped_rate:
        return None
    if rng.random() < p.malformed_scope_rate:
        return {"plant": []}                         # malformed: empty value list
    sc = {}
    if rng.random() < 0.7:
        sc["plant"] = rng.sample(PLANTS, rng.randint(1, 2))
    if rng.random() < 0.5:
        sc["location"] = rng.sample(LOCS, rng.randint(1, 2))
    return sc or None


def snapshot(p: GenParams, seed: int) -> Snapshot:
    rng = random.Random(seed)
    if p.vocab:
        vops, vw = _vocab(p)
        pick_op = lambda: rng.choices(vops, vw)[0]
    else:
        pick_op = lambda: rng.choice(OPERATIONS)
    pids = [f"u{i}" for i in range(p.principals)]
    principals: Dict[str, Principal] = {}
    now = 1_000_000.0
    for pid in pids:
        recs = []
        for j in range(rng.randint(*p.ents_per_principal)):
            ent = rng.choice(ENTS)
            oper = pick_op() if p.vocab else ent.replace("_", " ")
            recs.append(make_record(f"{pid}.e{j}", pid, "entitlement",
                                    {"entitlement": ent, "system": rng.choice(["sap", "oracle", "netsuite"]),
                                     "operation": oper}, scope=_scope(rng, p)))
        avail = rng.random() >= p.unavailable_principal_rate
        as_of = now - (10_000 if rng.random() < p.stale_principal_rate else 10)
        principals[pid] = Principal(pid, tuple(recs), as_of=as_of, available=avail)
    groups = {}
    for g in range(p.groups):
        mem = set(rng.sample(pids, min(len(pids), rng.randint(1, 3))))
        if g > 0 and rng.random() < 0.5:
            mem.add(f"g{rng.randrange(g + 1)}")      # nesting, possibly a cycle via self
        groups[f"g{g}"] = frozenset(mem)
    aids = [f"a{i}" for i in range(p.agents)]
    agents: Dict[str, Agent] = {}
    for aid in aids:
        recs = []
        for j in range(rng.randint(*p.records_per_agent)):
            kind = rng.choice(["tool", "tool", "knowledge", "connection"])
            fields = {"operation": pick_op(), "connector": rng.choice(CONNECTORS),
                      "confirmation": rng.choice(["true", "false"])}
            if kind == "knowledge":
                fields = {"source": rng.choice(["sharepoint", "onedrive", "dataverse"]),
                          "sensitivity": rng.choice(["public", "confidential", "secret"]),
                          "operation": "read_drive"}
            mode = None
            if kind == "tool":
                mode = "USER" if rng.random() < p.user_cred_rate else "AGENT"
            recs.append(make_record(f"{aid}.r{j}", aid, kind, fields, scope=_scope(rng, p),
                                    credential_mode=mode))
        n_edges = 0
        while rng.random() < p.out_degree / (1 + p.out_degree) and n_edges < 6:
            n_edges += 1
        edges = []
        for _ in range(n_edges):
            if rng.random() < p.missing_edge_rate:
                edges.append(f"ghost{rng.randrange(1000)}")
            else:
                edges.append(rng.choice(aids))
        owner = None if rng.random() < p.unknown_owner_rate else rng.choice(pids)
        if rng.random() < p.unknown_invoker_rate:
            invokers = None
        else:
            pool = pids + list(groups) + (["nobody"] if rng.random() < 0.05 else [])
            invokers = frozenset(rng.sample(pool, min(len(pool), rng.randint(*p.invokers_per_agent))))
        attrs = {"connection": frozenset(rng.sample([f"c{i}" for i in range(p.connections)],
                                                    rng.randint(0, 2))),
                 "credential": frozenset(rng.sample([f"k{i}" for i in range(p.credentials)],
                                                    rng.randint(0, 1)))}
        agents[aid] = Agent(aid, owner, invokers, tuple(dict.fromkeys(edges)), attrs, tuple(recs))
    return Snapshot(agents, principals, groups, now=now, freshness_seconds=3600.0)


_OP_CHOICES = ["EQUALS", "NOT_EQUALS", "CONTAINS", "NOT_CONTAINS", "IN", "NOT_IN", "REGEX", "EXISTS"]


def _condition(rng: random.Random) -> Condition:
    fld = rng.choice(["operation", "connector", "confirmation", "entitlement", "sensitivity", "source"])
    op = rng.choice(_OP_CHOICES)
    pools = {"operation": OPERATIONS, "connector": CONNECTORS, "confirmation": ["true", "false"],
             "entitlement": ENTS, "sensitivity": ["public", "confidential", "secret"],
             "source": ["sharepoint", "onedrive", "dataverse"]}
    pool = pools[fld]
    if op in ("IN", "NOT_IN"):
        val = rng.sample(pool, min(len(pool), rng.randint(1, 3)))
    elif op == "REGEX":
        v = rng.choice(pool)
        val = "^" + v[:3] if rng.random() < 0.5 else v[-3:] + "$"
    elif op in ("CONTAINS", "NOT_CONTAINS"):
        v = rng.choice(pool)
        val = v[1:4]
    else:
        val = rng.choice(pool)
    return Condition(fld, op, val, rng.choice(["AND", "AND", "OR"]))


def realistic_rules(p: GenParams, seed: int) -> List[Rule]:
    """Rules shaped like production SoD rules: each function is 'operation IN {...}',
    sometimes AND 'confirmation EQUALS false'; operations are drawn uniformly from the
    vocabulary (rules target rare and common operations alike)."""
    rng = random.Random(seed * 104729 + 3)
    vops, _ = _vocab(p)
    out = []
    for i in range(p.rules):
        fs = []
        for j in range(rng.randint(*p.functions_per_rule)):
            conds = [Condition("operation", "IN", rng.sample(vops, rng.randint(*p.ops_per_function)),
                               "AND")]
            if rng.random() < 0.2:
                conds.append(Condition("confirmation", "EQUALS", "false"))
            fs.append(Function(f"r{i}f{j}", tuple(conds)))
        ctx = tuple(p.rule_types)
        gb = rng.choice(["connection", "credential", "owner", "invoker"]) \
            if (T_CROSS in ctx or T_IDENTITY in ctx) else None
        out.append(Rule(f"r{i}", tuple(fs), ctx, group_by=gb, cross_owner_only=rng.random() < 0.1))
    return out


def rules(p: GenParams, seed: int) -> List[Rule]:
    if p.vocab:
        return realistic_rules(p, seed)
    rng = random.Random(seed * 7919 + 1)
    out = []
    for i in range(p.rules):
        fs = tuple(Function(f"r{i}f{j}", tuple(_condition(rng) for _ in range(rng.randint(*p.conditions_per_function))))
                   for j in range(rng.randint(*p.functions_per_rule)))
        k = rng.randint(1, len(p.rule_types))
        ctx = tuple(rng.sample(list(p.rule_types), k))
        gb = rng.choice(["connection", "credential", "owner", "invoker"]) \
            if (T_CROSS in ctx or T_IDENTITY in ctx) else None
        out.append(Rule(f"r{i}", fs, ctx, group_by=gb, cross_owner_only=rng.random() < 0.2))
    return out


# ---------------------------------------------------------------------------
# JSON round trip (the benchmark measures load cost from this serialized form)
# ---------------------------------------------------------------------------
import json as _json

from .model import Record as _Record


def _rec_to(r: _Record):
    return {"id": r.id, "kind": r.kind, "fields": {k: list(v) for k, v in r.fields},
            "scope": None if r.scope is None else {d: sorted(v) for d, v in r.scope.items()},
            "ok": r.scope_well_formed, "mode": r.credential_mode}


def to_json(s: Snapshot) -> str:
    return _json.dumps({
        "now": s.now, "freshness": s.freshness_seconds, "inventory_complete": s.inventory_complete,
        "groups": {g: sorted(m) for g, m in s.groups.items()},
        "principals": [{"id": p.id, "as_of": p.as_of, "available": p.available,
                        "records": [_rec_to(r) for r in p.records]} for p in s.principals.values()],
        "agents": [{"id": a.id, "owner": a.owner,
                    "invokers": None if a.invokers is None else sorted(a.invokers),
                    "edges": list(a.edges), "attrs": {k: sorted(v) for k, v in a.attrs.items()},
                    "records": [_rec_to(r) for r in a.records]} for a in s.agents.values()]})


def from_json(text: str) -> Snapshot:
    d = _json.loads(text)

    def rec(src, r):
        x = make_record(r["id"], src, r["kind"], r["fields"], scope=r["scope"], credential_mode=r["mode"])
        if not r["ok"]:
            x = _Record(x.id, x.source, x.kind, x.fields, None, False, x.credential_mode)
        return x
    principals = {p["id"]: Principal(p["id"], tuple(rec(p["id"], r) for r in p["records"]),
                                     as_of=p["as_of"], available=p["available"]) for p in d["principals"]}
    agents = {a["id"]: Agent(a["id"], a["owner"], None if a["invokers"] is None else frozenset(a["invokers"]),
                             tuple(a["edges"]), {k: frozenset(v) for k, v in a["attrs"].items()},
                             tuple(rec(a["id"], r) for r in a["records"])) for a in d["agents"]}
    return Snapshot(agents, principals, {g: frozenset(m) for g, m in d["groups"].items()},
                    now=d["now"], freshness_seconds=d["freshness"], inventory_complete=d["inventory_complete"])

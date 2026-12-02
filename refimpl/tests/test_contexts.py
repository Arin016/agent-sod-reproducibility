"""Theorem 1 fixtures: compositions the five v1 contexts miss, caught by the closures,
plus identity-data handling (owner/invoker unknown, unavailable, stale)."""
import unittest

from helpers import agent, ent, person, rule, snap, tool
from agentsod.engine import COMPLETE, PARTIAL, UNAVAILABLE, evaluate
from agentsod.model import (ALL_TYPES, T_AGENT_ONLY, T_CHAIN, T_INVOKER, T_INVOKER_CHAIN, T_OWNER,
                            T_OWNER_CHAIN, T_PRINCIPAL, V1_TYPES)

PAY = ["initiate_payment", "approve_payment"]


def types_found(res, only_primary=True):
    return {(f.ctype, f.key) for f in res.findings if not only_primary or f.status == "PRIMARY"}


class Counterexamples(unittest.TestCase):
    def check(self, s, ops, expected_type, group_by=None):
        v1 = evaluate(s, [rule("r", ops, V1_TYPES, group_by=group_by or "owner")])
        self.assertEqual(v1.findings, [], "v1 contexts must miss this composition")
        full = evaluate(s, [rule("r", ops, ALL_TYPES, group_by=group_by or "owner")])
        prim = types_found(full)
        self.assertTrue(any(t == expected_type for t, _ in prim), prim)
        return full

    def test_ce1_owner_plus_chain(self):
        # owner approves; the owned parent delegates to a child (other owner) that initiates
        s = snap([agent("parent", owner="u1", edges=["child"]),
                  agent("child", [tool("child", 1, "initiate_payment")], owner="u9")],
                 [person("u1", [ent("u1", 1, "approve_payment")]), person("u9")])
        self.check(s, PAY, T_OWNER_CHAIN)

    def test_ce2_invoker_plus_chain(self):
        s = snap([agent("parent", owner="u9", invokers=["u2"], edges=["child"]),
                  agent("child", [tool("child", 1, "initiate_payment")], owner="u9")],
                 [person("u2", [ent("u2", 1, "approve_payment")]), person("u9")])
        self.check(s, PAY, T_INVOKER_CHAIN)

    def test_ce3_principal_closure_across_two_agents(self):
        # three functions: one from each of two agents the owner controls, one from the owner
        s = snap([agent("a1", [tool("a1", 1, "create_vendor")], owner="u1"),
                  agent("a2", [tool("a2", 1, "initiate_payment")], owner="u1")],
                 [person("u1", [ent("u1", 1, "approve_payment")])])
        self.check(s, ["create_vendor", "initiate_payment", "approve_payment"], T_PRINCIPAL)

    def test_ce4_depth_two_chain(self):
        s = snap([agent("a", [tool("a", 1, "initiate_payment")], edges=["b"]),
                  agent("b", edges=["c"]),
                  agent("c", [tool("c", 1, "approve_payment")])])
        # caught by CHAIN in the specification, missed by the direct-child implementation
        res = evaluate(s, [rule("r", PAY, [T_CHAIN])])
        self.assertEqual(types_found(res), {(T_CHAIN, "a")})


class Subsumption(unittest.TestCase):
    def test_smallest_context_is_primary(self):
        s = snap([agent("a", [tool("a", 1, "initiate_payment"), tool("a", 2, "approve_payment")],
                        owner="u1", invokers=["u1"], edges=["b"]), agent("b", owner="u1")],
                 [person("u1")])
        res = evaluate(s, [rule("r", PAY, ALL_TYPES, group_by="owner")])
        prim = [f for f in res.findings if f.status == "PRIMARY"]
        self.assertEqual([(f.ctype, f.key) for f in prim], [(T_AGENT_ONLY, "a")])
        others = [f for f in res.findings if f.status == "SUBSUMED"]
        self.assertTrue(others)
        self.assertTrue(all(f.subsumed_by == prim[0].fingerprint for f in others))


class IdentityData(unittest.TestCase):
    def test_unknown_owner_is_unavailable_not_absent(self):
        s = snap([agent("a", [tool("a", 1, "initiate_payment")], owner=None)])
        res = evaluate(s, [rule("r", PAY, [T_OWNER])])
        self.assertEqual(res.findings, [])
        self.assertEqual(res.coverage[(T_OWNER, "a")], UNAVAILABLE)
        self.assertTrue(any(d["type"] == "UNKNOWN_OWNER" for d in res.data_quality))

    def test_unavailable_principal(self):
        s = snap([agent("a", [tool("a", 1, "initiate_payment")], owner="u1")],
                 [person("u1", [ent("u1", 1, "approve_payment")], available=False)])
        res = evaluate(s, [rule("r", PAY, [T_OWNER])])
        self.assertEqual(res.findings, [])
        self.assertEqual(res.coverage[(T_OWNER, "a")], UNAVAILABLE)

    def test_stale_entitlements_are_partial_and_flagged(self):
        s = snap([agent("a", [tool("a", 1, "initiate_payment")], owner="u1")],
                 [person("u1", [ent("u1", 1, "approve_payment")], as_of=0.0)],
                 now=100_000.0, freshness_seconds=3600.0)
        res = evaluate(s, [rule("r", PAY, [T_OWNER])])
        self.assertEqual(res.findings[0].completeness, PARTIAL)
        self.assertIn("STALE_IDENTITY", res.findings[0].flags)

    def test_unknown_invokers_marker(self):
        s = snap([agent("a", [tool("a", 1, "initiate_payment")], invokers=None)])
        res = evaluate(s, [rule("r", PAY, [T_INVOKER])])
        self.assertEqual(res.coverage[(T_INVOKER, "a|*")], UNAVAILABLE)

    def test_invoker_composite_end_to_end(self):
        s = snap([agent("a", [tool("a", 1, "approve_po")], invokers=["g"])],
                 [person("u1", [ent("u1", 1, "create_po")]), person("u2")],
                 groups={"g": frozenset({"u1", "u2"})})
        res = evaluate(s, [rule("r", ["create_po", "approve_po"], [T_INVOKER])])
        self.assertEqual(types_found(res), {(T_INVOKER, "a|u1")})
        self.assertEqual(res.coverage[(T_INVOKER, "a|u2")], COMPLETE)

    def test_user_credential_flag_in_humanless_context(self):
        s = snap([agent("a", [tool("a", 1, "initiate_payment", mode="USER"),
                              tool("a", 2, "approve_payment")])])
        f = evaluate(s, [rule("r", PAY, [T_AGENT_ONLY])]).findings[0]
        self.assertIn("REQUIRES_USER_CREDENTIAL", f.flags)


if __name__ == "__main__":
    unittest.main()

import unittest

from helpers import agent, person, rule, snap, tool
from agentsod.engine import COMPLETE, PARTIAL, evaluate
from agentsod.model import T_AGENT_ONLY, T_CHAIN, T_CROSS, T_IDENTITY

R2 = ["read_invoice", "approve_payment"]


def chain(n, last_op="approve_payment"):
    """a0 -> a1 -> ... -> a{n-1}; a0 reads, the last one approves."""
    ags = []
    for i in range(n):
        recs = []
        if i == 0:
            recs.append(tool("a0", 1, "read_invoice"))
        if i == n - 1:
            recs.append(tool(f"a{i}", 1, last_op))
        ags.append(agent(f"a{i}", recs, edges=[f"a{i+1}"] if i < n - 1 else []))
    return ags


class Chains(unittest.TestCase):
    def test_direct_chain(self):
        f = evaluate(snap(chain(2)), [rule("r", R2, [T_CHAIN])]).findings
        self.assertEqual([(x.ctype, x.key) for x in f], [(T_CHAIN, "a0")])
        self.assertEqual(f[0].paths["a1"], ("a0", "a1"))

    def test_transitive_chain_depth_6(self):
        f = evaluate(snap(chain(6)), [rule("r", R2, [T_CHAIN])]).findings
        self.assertEqual({x.key for x in f}, {"a0"})
        self.assertEqual(f[0].paths["a5"], ("a0", "a1", "a2", "a3", "a4", "a5"))

    def test_direct_child_only_union_misses_depth_two(self):
        # the v1 implementation unions a parent with its direct children only
        ags = {a.id: a for a in chain(3)}
        direct = {"a0"} | set(ags["a0"].edges)
        ops = {rec.get("operation")[0] for x in direct for rec in ags[x].records}
        self.assertFalse(set(R2) <= ops)
        self.assertEqual(len(evaluate(snap(chain(3)), [rule("r", R2, [T_CHAIN])]).findings), 1)

    def test_cycle_terminates_and_unions_component(self):
        a = agent("a", [tool("a", 1, "read_invoice")], edges=["b"])
        b = agent("b", [tool("b", 1, "approve_payment")], edges=["a"])
        res = evaluate(snap([a, b]), [rule("r", R2, [T_CHAIN])])
        self.assertEqual({x.key for x in res.findings}, {"a", "b"})
        self.assertTrue(any(d["type"] == "CYCLE" for d in res.data_quality))

    def test_self_loop(self):
        a = agent("a", [tool("a", 1, "read_invoice"), tool("a", 2, "approve_payment")], edges=["a"])
        res = evaluate(snap([a]), [rule("r", R2, [T_CHAIN, T_AGENT_ONLY])])
        prim = [x for x in res.findings if x.status == "PRIMARY"]
        self.assertEqual([(x.ctype, x.key) for x in prim], [(T_AGENT_ONLY, "a")])
        self.assertTrue(any(d["type"] == "CYCLE" for d in res.data_quality))

    def test_diamond_records_shortest_path(self):
        a = agent("a", [tool("a", 1, "read_invoice")], edges=["b", "c"])
        b = agent("b", edges=["d"])
        c = agent("c", edges=["x"])
        x = agent("x", edges=["d"])
        d = agent("d", [tool("d", 1, "approve_payment")])
        f = evaluate(snap([a, b, c, x, d]), [rule("r", R2, [T_CHAIN])]).findings
        root = [y for y in f if y.key == "a"][0]
        self.assertEqual(root.paths["d"], ("a", "b", "d"))

    def test_missing_node_is_partial_and_reported(self):
        a = agent("a", [tool("a", 1, "read_invoice"), tool("a", 2, "approve_payment")], edges=["ghost"])
        res = evaluate(snap([a]), [rule("r", R2, [T_CHAIN])])
        self.assertEqual(res.findings[0].completeness, PARTIAL)
        self.assertIn("UNRESOLVED_EDGES", res.findings[0].flags)
        self.assertEqual(res.coverage[(T_CHAIN, "a")], PARTIAL)
        self.assertTrue(any(d["type"] == "UNRESOLVED_EDGE" for d in res.data_quality))

    def test_missing_node_without_match_still_blocks_closure(self):
        a = agent("a", [tool("a", 1, "read_invoice")], edges=["ghost"])
        res = evaluate(snap([a]), [rule("r", R2, [T_CHAIN])])
        self.assertEqual(res.findings, [])
        self.assertEqual(res.coverage[(T_CHAIN, "a")], PARTIAL)

    def test_cross_owner_chain_compares_owners(self):
        same = [agent("a", [tool("a", 1, "read_invoice")], owner="u1", edges=["b"]),
                agent("b", [tool("b", 1, "approve_payment")], owner="u1")]
        diff = [agent("a", [tool("a", 1, "read_invoice")], owner="u1", edges=["b"]),
                agent("b", [tool("b", 1, "approve_payment")], owner="u2")]
        r = rule("r", R2, [T_CHAIN], cross_owner_only=True)
        ppl = [person("u1"), person("u2")]
        self.assertEqual(evaluate(snap(same, ppl), [r]).findings, [])
        self.assertEqual(len(evaluate(snap(diff, ppl), [r]).findings), 1)


class Groups(unittest.TestCase):
    def mk(self, n, value="c1", attr="connection"):
        ags = []
        for i in range(n):
            recs = [tool(f"a{i}", 1, R2[i % 2])]
            ags.append(agent(f"a{i}", recs, **{attr: [value]}))
        return ags

    def test_boundary_sizes(self):
        r = rule("r", R2, [T_CROSS], group_by="connection")
        for n, expected in [(0, 0), (1, 0), (2, 1), (5, 1)]:
            with self.subTest(n=n):
                self.assertEqual(len(evaluate(snap(self.mk(n)), [r]).findings), expected)

    def test_multi_valued_attribute(self):
        a = agent("a", [tool("a", 1, "read_invoice")], connection=["c1", "c2"])
        b = agent("b", [tool("b", 1, "approve_payment")], connection=["c2"])
        r = rule("r", R2, [T_CROSS], group_by="connection")
        self.assertEqual([x.key for x in evaluate(snap([a, b]), [r]).findings], ["connection=c2"])

    def test_shared_invoker_grouping_with_nested_groups(self):
        a = agent("a", [tool("a", 1, "read_invoice")], invokers=["g1"])
        b = agent("b", [tool("b", 1, "approve_payment")], invokers=["u7"])
        groups = {"g1": frozenset({"g2"}), "g2": frozenset({"u7", "g1"})}   # nested and cyclic
        r = rule("r", R2, [T_CROSS], group_by="invoker")
        res = evaluate(snap([a, b], [person("u7")], groups=groups), [r])
        self.assertEqual([x.key for x in res.findings], ["invoker=u7"])
        self.assertEqual(res.findings[0].completeness, COMPLETE)

    def test_unknown_invokers_make_invoker_groups_partial(self):
        a = agent("a", [tool("a", 1, "read_invoice")], invokers=["u7"])
        b = agent("b", [tool("b", 1, "approve_payment")], invokers=["u7"])
        c = agent("c", invokers=None)
        r = rule("r", R2, [T_CROSS], group_by="invoker")
        res = evaluate(snap([a, b, c], [person("u7")]), [r])
        self.assertEqual(res.findings[0].completeness, PARTIAL)
        self.assertEqual(res.coverage[(T_CROSS, "invoker=*")], PARTIAL)

    def test_identity_closure_reaches_children_of_members(self):
        a = agent("a", [tool("a", 1, "read_invoice")], credential=["k1"])
        b = agent("b", credential=["k1"], edges=["child"])
        child = agent("child", [tool("child", 1, "approve_payment")])
        r = rule("r", R2, [T_CROSS, T_IDENTITY], group_by="credential")
        f = evaluate(snap([a, b, child]), [r]).findings
        self.assertEqual([(x.ctype, x.key) for x in f], [(T_IDENTITY, "credential=k1")])


if __name__ == "__main__":
    unittest.main()

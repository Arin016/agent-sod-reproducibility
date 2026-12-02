import unittest

from helpers import agent, rule, snap, tool
from agentsod.engine import evaluate
from agentsod.model import EMPTY, TOP, T_AGENT_ONLY, parse_scope, scope_meet


def fs(*v):
    return frozenset(v)


class Meet(unittest.TestCase):
    def test_identities(self):
        s = {"plant": fs("p1")}
        self.assertEqual(scope_meet(TOP, s), s)
        self.assertEqual(scope_meet(s, TOP), s)
        self.assertIs(scope_meet(EMPTY, s), EMPTY)
        self.assertIs(scope_meet({"plant": fs("p1")}, {"plant": fs("p2")}), EMPTY)
        self.assertEqual(scope_meet({"plant": fs("p1", "p2")}, {"location": fs("pune")}),
                         {"plant": fs("p1", "p2"), "location": fs("pune")})
        self.assertEqual(scope_meet({"plant": fs("p1", "p2")}, {"plant": fs("p2", "p3")}),
                         {"plant": fs("p2")})

    def test_malformed_scope_is_top_and_flagged(self):
        for raw in ("pune", {"plant": []}, {"plant": [1]}, {"plant": "p1"}):
            with self.subTest(raw=raw):
                sc, ok = parse_scope(raw)
                self.assertIsNone(sc)
                self.assertFalse(ok)
        self.assertEqual(parse_scope(None), (None, True))


class RuleScope(unittest.TestCase):
    def run_rule(self, s1, s2):
        a = agent("a1", [tool("a1", 1, "create_po", scope=s1), tool("a1", 2, "approve_po", scope=s2)])
        r = rule("r", ["create_po", "approve_po"], [T_AGENT_ONLY])
        return evaluate(snap([a]), [r]).findings

    def test_overlap_matches(self):
        self.assertEqual(len(self.run_rule({"plant": ["p1", "p2"]}, {"plant": ["p2"]})), 1)

    def test_disjoint_does_not_match(self):
        self.assertEqual(self.run_rule({"plant": ["p1"]}, {"plant": ["p2"]}), [])

    def test_different_dimensions_overlap(self):
        self.assertEqual(len(self.run_rule({"plant": ["p1"]}, {"location": ["pune"]})), 1)

    def test_unscoped_overlaps_everything(self):
        self.assertEqual(len(self.run_rule(None, {"plant": ["p2"]})), 1)

    def test_malformed_scope_matches_and_is_flagged(self):
        f = self.run_rule({"plant": []}, {"plant": ["p2"]})
        self.assertEqual(len(f), 1)
        self.assertIn("SCOPE_UNCERTAIN", f[0].flags)

    def test_witness_choice_searches_all_scopes(self):
        # the first create_po witness conflicts, the second one overlaps: must still match
        a = agent("a1", [tool("a1", 1, "create_po", scope={"plant": ["p1"]}),
                         tool("a1", 2, "create_po", scope={"plant": ["p3"]}),
                         tool("a1", 3, "approve_po", scope={"plant": ["p3"]})])
        r = rule("r", ["create_po", "approve_po"], [T_AGENT_ONLY])
        f = evaluate(snap([a]), [r]).findings
        self.assertEqual(len(f), 1)
        self.assertIn(("operation:EQUALS:create_po", "a1.2", "a1"), f[0].witnesses)


class Monotonicity(unittest.TestCase):
    """v1 accepts overlap when fewer than two functions carry a scope. That rule is not
    monotone: adding a scoped witness can turn a match into a non-match. The v2 witness
    semantics never loses a match when evidence is added (Lemma 1)."""

    @staticmethod
    def v1_scope_ok(scope_sets):
        nonempty = [s for s in scope_sets if s]
        if len(nonempty) < 2:
            return True
        common = set.intersection(*map(set, nonempty))
        return bool(common)

    def test_v1_rule_is_not_monotone(self):
        before = [set(), {"p1"}]                 # one function scoped -> accepted
        after = [{"p2"}, {"p1"}]                 # evidence added to the other function
        self.assertTrue(self.v1_scope_ok(before))
        self.assertFalse(self.v1_scope_ok(after))

    def test_v2_is_monotone_on_the_same_example(self):
        a = agent("a1", [tool("a1", 1, "create_po"), tool("a1", 2, "approve_po", scope={"plant": ["p1"]})])
        r = rule("r", ["create_po", "approve_po"], [T_AGENT_ONLY])
        self.assertEqual(len(evaluate(snap([a]), [r]).findings), 1)
        a2 = agent("a1", list(a.records) + [tool("a1", 3, "create_po", scope={"plant": ["p2"]})])
        self.assertEqual(len(evaluate(snap([a2]), [r]).findings), 1)


if __name__ == "__main__":
    unittest.main()

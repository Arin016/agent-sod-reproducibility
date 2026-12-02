"""Differential testing against the brute-force oracle, witness validity, and Lemma 1
(monotonicity) as a randomized property."""
import os
import random
import unittest

import helpers  # noqa: F401  (sets sys.path)
from agentsod import gen, oracle
from agentsod.conditions import eval_function_on_record
from agentsod.engine import evaluate
from agentsod.model import EMPTY, make_record, scope_meet

N = int(os.environ.get("AGENTSOD_DIFF_N", "400"))

PROFILES = {
    "default": gen.GenParams(agents=10, principals=5, rules=5),
    "dense": gen.GenParams(agents=8, principals=4, rules=4, out_degree=2.0, missing_edge_rate=0.15),
    "scoped": gen.GenParams(agents=8, principals=4, rules=5, scoped_rate=0.8, malformed_scope_rate=0.1),
    "identity_gaps": gen.GenParams(agents=8, principals=6, rules=5, unknown_owner_rate=0.3,
                                   unknown_invoker_rate=0.3, unavailable_principal_rate=0.3,
                                   stale_principal_rate=0.3),
    "groups": gen.GenParams(agents=12, principals=4, rules=5, connections=2, credentials=2, groups=4),
}


def summary(res):
    return {f.fingerprint: (f.rule_id, f.ctype, f.key, f.sources, f.completeness, f.status)
            for f in res.findings}


class Differential(unittest.TestCase):
    def test_engine_equals_oracle(self):
        per = max(1, N // len(PROFILES))
        total = findings = 0
        for name, p in PROFILES.items():
            for seed in range(per):
                s, rs = gen.snapshot(p, seed), gen.rules(p, seed)
                e, o = summary(evaluate(s, rs)), oracle.evaluate(s, rs)
                total += 1
                findings += len(e)
                with self.subTest(profile=name, seed=seed):
                    self.assertEqual(e, o)
        print(f"\n[differential] instances={total} findings={findings}")

    def test_witnesses_are_valid_evidence(self):
        p = PROFILES["scoped"]
        for seed in range(60):
            s, rs = gen.snapshot(p, seed), gen.rules(p, seed)
            rules = {r.id: r for r in rs}
            for f in evaluate(s, rs).findings:
                r = rules[f.rule_id]
                self.assertEqual(len(f.witnesses), len(r.functions))
                acc = None
                for (fid, rid, src), fun in zip(f.witnesses, r.functions):
                    self.assertEqual(fid, fun.id)
                    self.assertIn(src, f.sources)
                    owner = s.agents.get(src) or s.principals.get(src)
                    rec = next(x for x in owner.records if x.id == rid)
                    self.assertTrue(eval_function_on_record(fun, rec))
                    acc = scope_meet(acc, rec.scope)
                self.assertIsNot(acc, EMPTY)


class Monotonicity(unittest.TestCase):
    """Lemma 1: adding evidence to sources never removes a finding."""

    def test_adding_records_never_removes_findings(self):
        p = gen.GenParams(agents=10, principals=5, rules=6, scoped_rate=0.5)
        rng = random.Random(7)
        checked = 0
        for seed in range(80):
            s, rs = gen.snapshot(p, seed), gen.rules(p, seed)
            before = {f.fingerprint for f in evaluate(s, rs).findings}
            for a in rng.sample(list(s.agents.values()), 3):
                extra = make_record(f"{a.id}.x{seed}", a.id, "tool",
                                    {"operation": rng.choice(gen.OPERATIONS),
                                     "connector": rng.choice(gen.CONNECTORS), "confirmation": "false"},
                                    scope=rng.choice([None, {"plant": [rng.choice(gen.PLANTS)]}]))
                a.records = a.records + (extra,)
            after = {f.fingerprint for f in evaluate(s, rs).findings}
            self.assertTrue(before <= after, before - after)
            checked += len(before)
        self.assertGreater(checked, 0)


if __name__ == "__main__":
    unittest.main()

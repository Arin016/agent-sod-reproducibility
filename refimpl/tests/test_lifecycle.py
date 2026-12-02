import os
import sqlite3
import tempfile
import threading
import time
import unittest

from helpers import agent, person, rule, snap, tool
from agentsod.engine import evaluate
from agentsod.lifecycle import LeaseError, StaleRunError, Store, run_once
from agentsod.model import T_AGENT_ONLY, T_CHAIN, T_OWNER

PAY = ["initiate_payment", "approve_payment"]
R = rule("r", PAY, [T_AGENT_ONLY])


def violating(extra=()):
    return snap([agent("a", [tool("a", 1, "initiate_payment"), tool("a", 2, "approve_payment")])] + list(extra))


def clean():
    return snap([agent("a", [tool("a", 1, "initiate_payment")])])


class Transitions(unittest.TestCase):
    def test_open_confirm_close_reopen(self):
        st = Store()
        fp = evaluate(violating(), [R]).findings[0].fingerprint
        self.assertEqual(run_once(st, "t", "w", evaluate(violating(), [R]))["opened"], 1)
        self.assertEqual(run_once(st, "t", "w", evaluate(violating(), [R]))["confirmed"], 1)
        self.assertEqual(st.states("t")[fp], "OPEN")
        self.assertEqual(run_once(st, "t", "w", evaluate(clean(), [R]))["closed"], 1)
        self.assertEqual(st.states("t")[fp], "CLOSED")
        self.assertEqual(run_once(st, "t", "w", evaluate(violating(), [R]))["reopened"], 1)
        self.assertEqual(st.states("t")[fp], "REOPENED")
        self.assertEqual(run_once(st, "t", "w", evaluate(clean(), [R]))["closed"], 1)
        self.assertEqual([h[2:] for h in st.history("t", fp)],
                         [(None, "OPEN"), ("OPEN", "CLOSED"), ("CLOSED", "REOPENED"), ("REOPENED", "CLOSED")])


class Invariants(unittest.TestCase):
    def test_I1_no_same_run_closure(self):
        st = Store()
        for _ in range(4):
            run_once(st, "t", "w", evaluate(violating(), [R]))
            self.assertNotIn("CLOSED", st.states("t").values())

    def test_I2_partial_coverage_never_closes(self):
        st = Store()
        r = rule("r", PAY, [T_CHAIN])
        v = snap([agent("a", [tool("a", 1, "initiate_payment")], edges=["b"]),
                  agent("b", [tool("b", 1, "approve_payment")])])
        run_once(st, "t", "w", evaluate(v, [r]))
        # b disappears from the snapshot but a still points at it: coverage is PARTIAL
        gone = snap([agent("a", [tool("a", 1, "initiate_payment")], edges=["b"])])
        counts = run_once(st, "t", "w", evaluate(gone, [r]))
        self.assertEqual((counts["closed"], counts["unverified"]), (0, 1))
        self.assertEqual(list(st.states("t").values()), ["OPEN"])

    def test_I2_unavailable_owner_never_closes(self):
        st = Store()
        r = rule("r", PAY, [T_OWNER])
        from helpers import ent
        ok = snap([agent("a", [tool("a", 1, "initiate_payment")], owner="u1")],
                  [person("u1", [ent("u1", 1, "approve_payment")])])
        down = snap([agent("a", [tool("a", 1, "initiate_payment")], owner="u1")],
                    [person("u1", [], available=False)])
        run_once(st, "t", "w", evaluate(ok, [r]))
        self.assertEqual(run_once(st, "t", "w", evaluate(down, [r]))["closed"], 0)

    def test_removed_agent_closes_only_if_inventory_complete(self):
        st = Store()
        run_once(st, "t", "w", evaluate(violating(), [R]))
        partial = snap([], inventory_complete=False)
        self.assertEqual(run_once(st, "t", "w", evaluate(partial, [R]))["closed"], 0)
        self.assertEqual(run_once(st, "t", "w", evaluate(snap([]), [R]))["closed"], 1)

    def test_I3_one_row_per_fingerprint(self):
        st = Store()
        for _ in range(3):
            run_once(st, "t", "w", evaluate(violating(), [R]))
        n = st.db.execute("SELECT COUNT(*) FROM violation").fetchone()[0]
        self.assertEqual(n, 1)
        with self.assertRaises(sqlite3.IntegrityError):
            st.db.execute("INSERT INTO violation SELECT * FROM violation")

    def test_I4_history_is_atomic_and_append_only(self):
        st = Store()
        run_once(st, "t", "w", evaluate(violating(), [R]))
        run_once(st, "t", "w", evaluate(clean(), [R]))
        self.assertEqual(len(st.history("t")), 2)
        with self.assertRaises(sqlite3.DatabaseError):
            st.db.execute("UPDATE history SET to_state='OPEN'")
        with self.assertRaises(sqlite3.DatabaseError):
            st.db.execute("DELETE FROM history")

    def test_I4_failed_run_leaves_no_trace(self):
        st = Store()
        n = st.begin_run("t", "w")
        res = evaluate(violating(), [R])
        res.findings[0].witnesses = object()            # not JSON-serialisable -> abort mid-run
        with self.assertRaises(TypeError):
            st.apply_run("t", n, "w", res)
        self.assertEqual(st.states("t"), {})
        self.assertEqual(st.history("t"), [])


class Concurrency(unittest.TestCase):
    def test_I5_lease_excludes_a_second_run(self):
        st = Store()
        st.begin_run("t", "w1")
        with self.assertRaises(LeaseError):
            st.begin_run("t", "w2")

    def test_I5_abandoned_run_cannot_commit(self):
        st = Store()
        n1 = st.begin_run("t", "w1", lease_seconds=0.0)  # expires immediately
        time.sleep(0.01)
        n2 = st.begin_run("t", "w2")                     # takes over, abandons run n1
        with self.assertRaises(StaleRunError):
            st.apply_run("t", n1, "w1", evaluate(violating(), [R]))
        st.apply_run("t", n2, "w2", evaluate(violating(), [R]))
        self.assertEqual(list(st.states("t").values()), ["OPEN"])

    def test_I5_parallel_workers_serialise(self):
        fd, path = tempfile.mkstemp(suffix=".db")
        os.close(fd)
        try:
            Store(path)                                   # create schema
            outcomes = []
            lock = threading.Lock()

            def worker(i):
                st = Store(path)
                for _ in range(20):
                    try:
                        n = st.begin_run("t", f"w{i}", lease_seconds=5.0)
                    except (LeaseError, sqlite3.OperationalError):
                        with lock:
                            outcomes.append("busy")
                        continue
                    res = evaluate(violating() if n % 2 else clean(), [R])
                    st.apply_run("t", n, f"w{i}", res)
                    with lock:
                        outcomes.append(n)

            ts = [threading.Thread(target=worker, args=(i,)) for i in range(4)]
            for t in ts:
                t.start()
            for t in ts:
                t.join()
            st = Store(path)
            done = [n for n in outcomes if n != "busy"]
            self.assertTrue(done)
            seqs = [r[0] for r in st.db.execute("SELECT run_seq FROM run WHERE status='DONE' ORDER BY run_seq")]
            self.assertEqual(seqs, sorted(done))
            self.assertEqual(len(set(seqs)), len(seqs))
            # history replays to the final state (no lost or duplicated transitions)
            hist = st.history("t")
            state = None
            for _fp, _n, frm, to in hist:
                self.assertEqual(frm, state)
                state = to
            self.assertEqual(state, list(st.states("t").values())[0])
        finally:
            os.remove(path)


if __name__ == "__main__":
    unittest.main()

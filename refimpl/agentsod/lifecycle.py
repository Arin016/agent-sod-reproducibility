"""Violation lifecycle (Section 5 of the report), persisted in SQLite.

State per (tenant, fingerprint): OPEN, CLOSED, REOPENED.
Transition function for run n over snapshot sigma_n, detection set D_n and coverage k_n:

  absent   + detected                       -> OPEN
  OPEN|RE  + detected                       -> unchanged state, last_seen_run = n (confirm)
  CLOSED   + detected                       -> REOPENED
  OPEN|RE  + not detected, k_n = COMPLETE   -> CLOSED
  OPEN|RE  + not detected, k_n != COMPLETE  -> unchanged, unverified_run = n
  CLOSED   + not detected                   -> unchanged

Invariants enforced here (tested in tests/test_lifecycle.py):
  I1  detected in run n  => not CLOSED at the end of run n
  I2  CLOSED by run n    => its context was COMPLETE in run n and it was not detected
  I3  at most one row per (tenant, fingerprint)          (primary key)
  I4  every state change writes exactly one history row in the same transaction
  I5  runs are totally ordered per tenant: a run must hold the tenant lease, and a
      row is only written by a run with a higher sequence than the row's last writer
"""
from __future__ import annotations

import json
import sqlite3
import time
from typing import Dict, Iterable, Optional

from .engine import COMPLETE, EvalResult, anchor_key

SCHEMA = """
CREATE TABLE IF NOT EXISTS run (
  tenant TEXT NOT NULL, run_seq INTEGER NOT NULL, status TEXT NOT NULL,
  lease_owner TEXT NOT NULL, lease_expires REAL NOT NULL, started REAL, finished REAL,
  PRIMARY KEY (tenant, run_seq));
CREATE TABLE IF NOT EXISTS violation (
  tenant TEXT NOT NULL, fingerprint TEXT NOT NULL, state TEXT NOT NULL,
  rule_id TEXT NOT NULL, ctype TEXT NOT NULL, ckey TEXT NOT NULL,
  status TEXT NOT NULL, first_seen_run INTEGER NOT NULL, last_seen_run INTEGER NOT NULL,
  last_run_seq INTEGER NOT NULL, unverified_run INTEGER, evidence TEXT NOT NULL,
  PRIMARY KEY (tenant, fingerprint),
  CHECK (state IN ('OPEN','CLOSED','REOPENED')));
CREATE TABLE IF NOT EXISTS history (
  id INTEGER PRIMARY KEY AUTOINCREMENT, tenant TEXT NOT NULL, fingerprint TEXT NOT NULL,
  run_seq INTEGER NOT NULL, from_state TEXT, to_state TEXT NOT NULL, at REAL NOT NULL);
CREATE TRIGGER IF NOT EXISTS history_no_update BEFORE UPDATE ON history
  BEGIN SELECT RAISE(ABORT, 'history is append-only'); END;
CREATE TRIGGER IF NOT EXISTS history_no_delete BEFORE DELETE ON history
  BEGIN SELECT RAISE(ABORT, 'history is append-only'); END;
"""


class LeaseError(RuntimeError):
    pass


class StaleRunError(RuntimeError):
    pass


class Store:
    def __init__(self, path: str = ":memory:"):
        self.db = sqlite3.connect(path, isolation_level=None, timeout=5.0)
        self.db.executescript(SCHEMA)


    def close(self) -> None:
        self.db.close()

    def __del__(self):
        try:
            self.db.close()
        except Exception:
            pass

    # -------------------------------------------------------------- runs / lease
    def begin_run(self, tenant: str, owner: str, lease_seconds: float = 300.0) -> int:
        cur = self.db.cursor()
        cur.execute("BEGIN IMMEDIATE")
        try:
            now = time.time()
            row = cur.execute("SELECT run_seq, lease_owner, lease_expires FROM run "
                              "WHERE tenant=? AND status='RUNNING'", (tenant,)).fetchone()
            if row and row[2] > now and row[1] != owner:
                raise LeaseError(f"tenant {tenant} is locked by run {row[0]} ({row[1]})")
            if row:  # expired lease: the abandoned run can never commit (I5)
                cur.execute("UPDATE run SET status='ABANDONED' WHERE tenant=? AND run_seq=?",
                            (tenant, row[0]))
            n = (cur.execute("SELECT COALESCE(MAX(run_seq),0) FROM run WHERE tenant=?",
                             (tenant,)).fetchone()[0]) + 1
            cur.execute("INSERT INTO run VALUES (?,?,?,?,?,?,NULL)",
                        (tenant, n, "RUNNING", owner, now + lease_seconds, now))
            cur.execute("COMMIT")
            return n
        except Exception:
            cur.execute("ROLLBACK")
            raise

    # -------------------------------------------------------------- apply
    def apply_run(self, tenant: str, run_seq: int, owner: str, result: EvalResult,
                  only_primary: bool = False) -> Dict[str, int]:
        """Apply one run's detections atomically (one transaction)."""
        cur = self.db.cursor()
        cur.execute("BEGIN IMMEDIATE")
        counts = {"opened": 0, "confirmed": 0, "reopened": 0, "closed": 0, "unverified": 0}
        try:
            row = cur.execute("SELECT status, lease_owner FROM run WHERE tenant=? AND run_seq=?",
                              (tenant, run_seq)).fetchone()
            if not row or row[0] != "RUNNING" or row[1] != owner:
                raise StaleRunError(f"run {run_seq} does not hold the lease for {tenant}")
            newer = cur.execute("SELECT 1 FROM run WHERE tenant=? AND run_seq>? AND status='DONE'",
                                (tenant, run_seq)).fetchone()
            if newer:
                raise StaleRunError(f"run {run_seq} is older than a committed run")
            now = time.time()
            detected = set()
            for f in result.findings:
                if only_primary and f.status != "PRIMARY":
                    continue
                detected.add(f.fingerprint)
                ev = json.dumps({"witnesses": f.witnesses, "paths": f.paths,
                                 "completeness": f.completeness, "flags": sorted(f.flags),
                                 "subsumed_by": f.subsumed_by}, sort_keys=True)
                old = cur.execute("SELECT state, last_run_seq FROM violation WHERE tenant=? AND fingerprint=?",
                                  (tenant, f.fingerprint)).fetchone()
                if old is None:
                    cur.execute("INSERT INTO violation VALUES (?,?,?,?,?,?,?,?,?,?,NULL,?)",
                                (tenant, f.fingerprint, "OPEN", f.rule_id, f.ctype, f.key, f.status,
                                 run_seq, run_seq, run_seq, ev))
                    self._hist(cur, tenant, f.fingerprint, run_seq, None, "OPEN", now)
                    counts["opened"] += 1
                    continue
                state, last = old
                if last >= run_seq:
                    raise StaleRunError("row already written by a newer run")
                if state == "CLOSED":
                    cur.execute("UPDATE violation SET state='REOPENED', last_seen_run=?, last_run_seq=?, "
                                "status=?, evidence=?, unverified_run=NULL WHERE tenant=? AND fingerprint=?",
                                (run_seq, run_seq, f.status, ev, tenant, f.fingerprint))
                    self._hist(cur, tenant, f.fingerprint, run_seq, "CLOSED", "REOPENED", now)
                    counts["reopened"] += 1
                else:
                    cur.execute("UPDATE violation SET last_seen_run=?, last_run_seq=?, status=?, "
                                "evidence=?, unverified_run=NULL WHERE tenant=? AND fingerprint=?",
                                (run_seq, run_seq, f.status, ev, tenant, f.fingerprint))
                    counts["confirmed"] += 1
            # close step: runs AFTER every detection of this run has been recorded
            rows = cur.execute("SELECT fingerprint, ctype, ckey, state FROM violation WHERE tenant=? AND "
                               "state IN ('OPEN','REOPENED') AND last_seen_run < ?",
                               (tenant, run_seq)).fetchall()
            for fp, ctype, ckey, st in rows:
                if fp in detected:
                    continue  # cannot happen: confirmed rows have last_seen_run = run_seq
                k = result.coverage_of(ctype, ckey, anchor_key(ctype, ckey))
                if k == COMPLETE:
                    cur.execute("UPDATE violation SET state='CLOSED', last_run_seq=? WHERE tenant=? AND fingerprint=?",
                                (run_seq, tenant, fp))
                    self._hist(cur, tenant, fp, run_seq, st, "CLOSED", now)
                    counts["closed"] += 1
                else:
                    cur.execute("UPDATE violation SET unverified_run=? WHERE tenant=? AND fingerprint=?",
                                (run_seq, tenant, fp))
                    counts["unverified"] += 1
            cur.execute("UPDATE run SET status='DONE', finished=? WHERE tenant=? AND run_seq=?",
                        (now, tenant, run_seq))
            cur.execute("COMMIT")
            return counts
        except Exception:
            cur.execute("ROLLBACK")
            raise

    @staticmethod
    def _hist(cur, tenant, fp, run_seq, frm, to, now):
        cur.execute("INSERT INTO history (tenant, fingerprint, run_seq, from_state, to_state, at) "
                    "VALUES (?,?,?,?,?,?)", (tenant, fp, run_seq, frm, to, now))

    # -------------------------------------------------------------- queries
    def states(self, tenant: str) -> Dict[str, str]:
        return dict(self.db.execute("SELECT fingerprint, state FROM violation WHERE tenant=?",
                                    (tenant,)).fetchall())

    def row(self, tenant: str, fp: str):
        return self.db.execute("SELECT * FROM violation WHERE tenant=? AND fingerprint=?",
                               (tenant, fp)).fetchone()

    def history(self, tenant: str, fp: Optional[str] = None):
        q = "SELECT fingerprint, run_seq, from_state, to_state FROM history WHERE tenant=?"
        args = [tenant]
        if fp:
            q += " AND fingerprint=?"
            args.append(fp)
        return self.db.execute(q + " ORDER BY id", args).fetchall()


def run_once(store: Store, tenant: str, owner: str, result: EvalResult, **kw) -> Dict[str, int]:
    n = store.begin_run(tenant, owner)
    return store.apply_run(tenant, n, owner, result, **kw)

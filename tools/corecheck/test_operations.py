"""K05 crash and concurrency tests. Only temporary SQLite files and simulated effects."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from dataclasses import replace
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import threading
import unittest

if __package__:
    from . import operations as journal
else:
    import operations as journal


HERE = Path(__file__).resolve().parent
SCHEMA = (HERE.parents[1] / "docs/core-v2/contracts/storage.sql").read_text()
REQ = journal.Request("admin", "home", "key", 0, "a" * 64, 50)
PLAN = journal.Plan(1, "b" * 64, "c" * 64, ("shared", "home"))
P = journal.Phase


def connect(path):
    db = sqlite3.connect(path)
    db.execute("PRAGMA foreign_keys=ON")
    db.execute("PRAGMA synchronous=FULL")
    return db


def initialize(path):
    with closing(connect(path)) as db, db:
        db.execute("PRAGMA journal_mode=WAL")
        db.executescript(SCHEMA)
        db.execute("INSERT INTO streams VALUES ('policy',0)")
        db.executemany("INSERT INTO revisions VALUES (?,0,?,'admin','init',?)",
                       [(scope, "0" * 64, journal.utc(1)) for scope in ("home", "other")])


def readback(op, observed=PLAN.target):
    return journal.Evidence(op.id, PLAN.generation, observed, 20, 60, True, True)


class OperationTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.path = self.root / "meta.db"
        initialize(self.path)
        self.db = connect(self.path)
        self.addCleanup(self.db.close)

    def accept(self):
        op, created = journal.admit(self.db, REQ, PLAN, 10)
        self.assertTrue(created)
        self.assertEqual(op.phase, P.ACCEPTED)
        return op

    def test_key_and_original_deadline(self):
        with self.assertRaises(journal.Expired):
            journal.admit(self.db, REQ, PLAN, 50)
        op = self.accept()
        retry = replace(REQ, deadline=100)
        self.assertEqual(journal.admit(self.db, retry, replace(PLAN, generation=2), 80), (op, False))
        with self.assertRaises(journal.Expired):
            journal.claim(self.db, retry, PLAN, 50)
        for req in (replace(REQ, base=1), replace(REQ, candidate="d" * 64)):
            with self.assertRaises(journal.Conflict):
                journal.admit(self.db, req, PLAN, 20)
        result = journal.resolve(self.db, REQ, PLAN, readback(op, PLAN.previous), 51)
        self.assertEqual(result.phase, P.COMPENSATED)
        self.assertEqual(journal.admit(self.db, retry, PLAN, 55), (result, False))
        self.assertEqual(self.db.execute("SELECT count(*) FROM reservations").fetchone(), (0,))

    def test_scope_and_cross_scope_reservations(self):
        self.accept()
        other = replace(REQ, scope="other")
        independent = replace(PLAN, resources=("aaa",))
        for req, plan in ((other, replace(PLAN, resources=("aaa", "shared"))),
                          (replace(REQ, actor="another"), independent), (replace(REQ, key="new"), independent)):
            with self.assertRaises(journal.Conflict):
                journal.admit(self.db, req, plan, 11)
        self.assertTrue(journal.admit(self.db, other, independent, 12)[1])
        self.assertEqual(self.db.execute("SELECT count(*) FROM operations").fetchone(), (2,))
        self.assertEqual(self.db.execute("SELECT count(*) FROM reservations").fetchone(), (3,))

    def test_simultaneous_replays_and_claim(self):
        barrier = threading.Barrier(6)

        def run(_):
            with closing(connect(self.path)) as db:
                barrier.wait(timeout=5)
                op, created = journal.admit(db, REQ, PLAN, 10)
                try:
                    journal.claim(db, REQ, PLAN, 11)
                except journal.Conflict:
                    return op.id, created, False
                return op.id, created, True

        with ThreadPoolExecutor(max_workers=6) as pool:
            ids, created, claimed = zip(*pool.map(run, range(6)))
        self.assertEqual((len(set(ids)), sum(created), sum(claimed)), (1, 1, 1))

    def test_checkpoint_and_preconditions(self):
        for plan in (replace(PLAN, resources=()), replace(PLAN, resources=("a", "a")),
                     replace(PLAN, previous=PLAN.target), replace(PLAN, generation=0)):
            with self.assertRaises(ValueError):
                journal.admit(self.db, REQ, plan, 10)
        self.accept()
        for plan in (replace(PLAN, resources=("home",)), replace(PLAN, target="d" * 64),
                     replace(PLAN, generation=2), replace(PLAN, previous="f" * 64)):
            with self.assertRaises(journal.Conflict):
                journal.claim(self.db, REQ, plan, 12)
        with self.db:
            self.db.execute("DELETE FROM reservations WHERE resource='home'")
        with self.assertRaises(journal.Conflict):
            journal.claim(self.db, REQ, PLAN, 12)

    def test_unknown_retains_locks_and_cannot_reapply(self):
        op = self.accept()
        journal.claim(self.db, REQ, PLAN, 11)
        fact = readback(op)
        for evidence in (None, replace(fact, observed="mixed"), replace(fact, generation=2),
                         replace(fact, recorded=11), replace(fact, recorded=33), replace(fact, expires=30),
                         replace(fact, verified=False), replace(fact, fenced=False),
                         replace(fact, operation_id="unrelated")):
            result = journal.resolve(self.db, REQ, PLAN, evidence, 30)
            self.assertEqual(result.phase, P.RECOVERY)
            self.assertEqual(self.db.execute("SELECT count(*) FROM reservations").fetchone(), (2,))
        with self.assertRaises(journal.Conflict):
            journal.claim(self.db, REQ, PLAN, 31)
        with self.assertRaises(journal.Conflict):
            journal.admit(self.db, replace(REQ, scope="other"), PLAN, 31)
        self.assertEqual(journal.resolve(self.db, REQ, PLAN, replace(fact, recorded=45), 50).phase, P.RECOVERY)
        self.assertEqual(journal.resolve(self.db, REQ, PLAN, replace(readback(op, PLAN.previous), recorded=51), 51).phase, P.COMPENSATED)
        self.assertEqual(self.db.execute("SELECT watermark FROM streams").fetchone(), (0,))

    def test_recovery_requires_new_readback(self):
        op = self.accept()
        journal.claim(self.db, REQ, PLAN, 11)
        self.assertEqual(journal.resolve(self.db, REQ, PLAN, None, 21).phase, P.RECOVERY)
        self.assertEqual(journal.resolve(self.db, REQ, PLAN, readback(op), 22).phase, P.RECOVERY)
        fresh = replace(readback(op), recorded=23)
        self.assertEqual(journal.resolve(self.db, REQ, PLAN, fresh, 24).phase, P.COMMITTED)

    def test_unclaimed_never_commits(self):
        op = self.accept()
        for now in (21, 22):
            self.assertEqual(journal.resolve(self.db, REQ, PLAN, readback(op), now).phase, P.RECOVERY)

    def test_atomic_commit_and_next_generation(self):
        op = self.accept()
        journal.claim(self.db, REQ, PLAN, 11)
        journal.verifying(self.db, REQ, PLAN)
        self.db.execute("CREATE TRIGGER broken BEFORE INSERT ON outbox BEGIN SELECT RAISE(ABORT,'broken'); END")
        with self.assertRaises(sqlite3.IntegrityError):
            journal.resolve(self.db, REQ, PLAN, readback(op), 21)
        self.assertEqual(journal.lookup(self.db, REQ).phase, P.VERIFYING)
        self.assertEqual(self.db.execute("SELECT watermark FROM streams").fetchone(), (0,))
        self.assertEqual(self.db.execute("SELECT count(*) FROM applied").fetchone(), (0,))
        self.assertEqual(self.db.execute("SELECT count(*) FROM reservations").fetchone(), (2,))
        self.db.execute("DROP TRIGGER broken")
        self.assertEqual(journal.resolve(self.db, REQ, PLAN, readback(op), 22).phase, P.COMMITTED)
        req = replace(REQ, key="next", base=1, candidate="e" * 64)
        plan = replace(PLAN, generation=2, previous=PLAN.target, target="e" * 64)
        for request, candidate in ((replace(req, base=0), plan), (req, replace(plan, generation=1)),
                                   (req, replace(plan, previous=PLAN.previous))):
            with self.assertRaises(journal.Conflict):
                journal.admit(self.db, request, candidate, 23)
        second, _ = journal.admit(self.db, req, plan, 23)
        journal.claim(self.db, req, plan, 24)
        fact = replace(readback(second, plan.target), recorded=25, generation=2)
        self.assertEqual(journal.resolve(self.db, req, plan, fact, 26).phase, P.COMMITTED)
        self.assertEqual(self.db.execute("SELECT revision,operation_id FROM applied").fetchall(), [(2, second.id)])
        self.assertEqual(self.db.execute("SELECT sequence FROM outbox ORDER BY sequence").fetchall(), [(1,), (2,)])

    def test_process_loss(self):
        child = """
import os, sys
sys.path.insert(0, sys.argv[1])
from test_operations import connect, REQ, PLAN, journal, readback
db = connect(sys.argv[2])
def stop(phase):
    if sys.argv[4] == phase:
        os._exit(17)
op, _ = journal.admit(db, REQ, PLAN, 10)
stop('accepted')
journal.claim(db, REQ, PLAN, 11)
stop('applying')
with open(sys.argv[3], 'a') as f:
    print(PLAN.target, file=f)
stop('effect')
journal.verifying(db, REQ, PLAN)
stop('verifying')
journal.resolve(db, REQ, PLAN, readback(op), 22)
stop('committed')
"""
        for step in ("accepted", "applying", "effect", "verifying", "committed"):
            with self.subTest(step=step):
                path = self.root / (step + ".db")
                effects = self.root / (step + ".txt")
                initialize(path)
                run = subprocess.run([sys.executable, "-I", "-c", child, HERE, path, effects, step],
                                     capture_output=True, timeout=10)
                self.assertEqual(run.returncode, 17, run.stderr)
                changed = step not in ("accepted", "applying")
                with closing(connect(path)) as db:
                    op, created = journal.admit(db, REQ, PLAN, 25)
                    self.assertFalse(created)
                    self.assertEqual(journal.pending(db), () if step == "committed" else (op,))
                    self.assertEqual(journal.pending(db, after=op.id), ())
                    observed = effects.read_text().strip() if effects.exists() else PLAN.previous
                    result = journal.resolve(db, REQ, PLAN, readback(op, observed), 26)
                    self.assertEqual(result.phase, P.COMMITTED if changed else P.COMPENSATED)
                    self.assertEqual(journal.resolve(db, REQ, PLAN, None, 60), result)
                    self.assertEqual(journal.pending(db), ())
                    with self.assertRaises(journal.Conflict):
                        journal.claim(db, REQ, PLAN, 27)
                    self.assertEqual(db.execute("SELECT count(*) FROM outbox").fetchone(), (int(changed),))
                    self.assertEqual(db.execute("SELECT count(*) FROM reservations").fetchone(), (0,))
                    self.assertEqual(db.execute("PRAGMA foreign_key_check").fetchall(), [])
                    self.assertEqual(db.execute("PRAGMA integrity_check").fetchone(), ("ok",))
                    self.assertEqual(effects.read_text().splitlines() if effects.exists() else [],
                                     [PLAN.target] if changed else [])

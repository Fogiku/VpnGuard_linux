"""Stage 01 design checks on disposable files. Never open an agent database."""
from contextlib import closing, contextmanager
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import unittest


DDL = Path(__file__).resolve().parents[2] / "docs/core-v2/contracts"
APPEND = "INSERT INTO outbox VALUES ('event','policy',1,'op',?)"


@contextmanager
def database(path):
    with closing(sqlite3.connect(path, timeout=0.1)) as db:
        db.execute("PRAGMA foreign_keys=ON")
        db.execute("PRAGMA synchronous=FULL")
        yield db


class RecoveryDesign(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.core = self.root / "core.db"
        self.executor = self.root / "executor.db"
        for path, schema in [(self.core, "storage.sql"), (self.executor, "executor.sql")]:
            with database(path) as db:
                self.assertEqual(db.execute("PRAGMA journal_mode=WAL").fetchone(), ("wal",))
                db.executescript((DDL / schema).read_text())
        with database(self.core) as db, db:
            db.execute("INSERT INTO streams VALUES ('policy',0)")
            db.execute("INSERT INTO revisions VALUES ('home',0,'d','a','init','t')")
            db.execute("INSERT INTO operations VALUES "
                       "('op','a','home','apply','k','d',0,1,'plan','t','c','cp','verifying')")
            db.execute("INSERT INTO reservations VALUES ('shared','op')")

    def check_integrity(self, db):
        self.assertEqual(db.execute("PRAGMA user_version").fetchone(), (1,))
        self.assertEqual(db.execute("PRAGMA integrity_check").fetchall(), [("ok",)])
        self.assertEqual(db.execute("PRAGMA foreign_key_check").fetchall(), [])

    def check_snapshot(self, committed):
        with database(self.core) as db:
            self.check_integrity(db)
            self.assertEqual(db.execute("SELECT watermark FROM streams").fetchall(), [(int(committed),)])
            self.assertEqual(db.execute("SELECT sequence,operation_id FROM outbox").fetchall(),
                             [(1, "op")] if committed else [])
            for table in ("applied", "audit"):
                self.assertEqual(db.execute("SELECT operation_id FROM " + table).fetchall(),
                                 [("op",)] if committed else [])
            self.assertEqual(db.execute("SELECT operation_id FROM reservations").fetchall(),
                             [] if committed else [("op",)])
            self.assertEqual(db.execute("SELECT phase FROM operations").fetchone(),
                             ("committed" if committed else "verifying",))

    def test_exit_either_side_of_commit(self):
        # Skip SQLite close and Python cleanup. No host power loss is implied.
        child = """
import os, sqlite3, sys
db = sqlite3.connect(sys.argv[1])
db.execute("PRAGMA foreign_keys=ON")
db.execute("PRAGMA synchronous=FULL")
db.execute("BEGIN IMMEDIATE")
db.execute("UPDATE operations SET phase='committed'")
db.execute("INSERT INTO revisions VALUES ('home',1,'d','a','verified','t')")
db.execute("INSERT INTO applied VALUES ('home',1,1,'op','plan')")
db.execute("INSERT INTO audit VALUES (1,'op','committed','t','genesis','hash')")
db.execute("DELETE FROM reservations")
db.execute("UPDATE streams SET watermark=1")
db.execute(sys.argv[2], ('{}',))
if sys.argv[3] == 'commit':
    db.commit()
os._exit(17)
"""
        for step in ("before", "commit"):
            with self.subTest(step=step):
                run = subprocess.run([sys.executable, "-I", "-c", child, str(self.core), APPEND, step],
                                     capture_output=True, timeout=10)
                self.assertEqual(run.returncode, 17, run.stderr)
                self.check_snapshot(step == "commit")

    def test_sqlite_full_leaves_no_partial_event(self):
        with database(self.core) as db:
            pages = db.execute("PRAGMA page_count").fetchone()[0]
            self.assertEqual(db.execute(f"PRAGMA max_page_count={pages}").fetchone(), (pages,))
            with self.assertRaises(sqlite3.OperationalError) as error, db:
                db.execute("DELETE FROM reservations")
                db.execute("UPDATE streams SET watermark=1")
                db.execute(APPEND, ("x" * 262144,))
            self.assertEqual(error.exception.sqlite_errorcode, sqlite3.SQLITE_FULL)
        self.check_snapshot(False)

    def test_restoring_metadata_does_not_restore_writer(self):
        backup = self.root / "snapshot.db"
        with database(self.executor) as db, db:
            db.execute("INSERT INTO authority VALUES ('network','legacy',1,'blocked')")
            db.execute("UPDATE authority SET state='enabled'")
        with database(self.core) as db, database(backup) as copy:
            db.backup(copy)
            self.check_integrity(copy)
            with db:
                db.execute("UPDATE operations SET phase='recovery_required'")
        with database(self.executor) as db, db:
            db.execute("UPDATE authority SET state='draining'")
            db.execute("UPDATE authority SET owner='core.policy',epoch=2,state='blocked'")
        with database(backup) as copy, database(self.core) as db:
            copy.backup(db)
        self.check_snapshot(False)
        with database(self.executor) as db, db:
            self.check_integrity(db)
            self.assertEqual(db.execute("SELECT owner,epoch,state FROM authority").fetchone(),
                             ("core.policy", 2, "blocked"))
            prepare = "INSERT INTO attempts VALUES ('op','apply','network',?,?,'plan','set','prepared')"
            with self.assertRaises(sqlite3.IntegrityError):
                db.execute(prepare, ("core.policy", 2))
            db.execute("UPDATE authority SET state='enabled'")
            with self.assertRaises(sqlite3.IntegrityError):
                db.execute(prepare, ("legacy", 1))
            db.execute(prepare, ("core.policy", 2))

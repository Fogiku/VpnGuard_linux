"""Exercise only the design DDL in independent in-memory databases."""
from pathlib import Path
import sqlite3
import unittest


class StorageDesign(unittest.TestCase):
    def database(self, name):
        db = sqlite3.connect(":memory:")
        self.addCleanup(db.close)
        ddl = Path(__file__).resolve().parents[2] / "docs/core-v2/contracts" / name
        db.executescript(ddl.read_text())
        self.assertEqual(db.execute("PRAGMA foreign_keys").fetchone(), (1,))
        return db

    def test_idempotency_scope_and_atomic_outbox(self):
        db = self.database("storage.sql")
        db.executemany("INSERT INTO revisions VALUES (?,0,'d','a','init','t')", [("home",), ("other",)])
        op = "INSERT INTO operations VALUES (?,'a',?,'apply',?,'d',0,1,'plan','t','c','cp','accepted')"
        db.execute(op, ("one", "home", "k"))
        db.execute(op, ("two", "other", "k"))
        with self.assertRaises(sqlite3.IntegrityError):
            db.execute(op, ("three", "home", "new"))
        db.execute("INSERT INTO reservations VALUES ('shared','one')")
        with self.assertRaises(sqlite3.IntegrityError):
            db.execute("INSERT INTO reservations VALUES ('shared','two')")
        with self.assertRaises(sqlite3.IntegrityError):
            db.execute("INSERT INTO applied VALUES ('other',0,1,'one','plan')")
        db.execute("INSERT INTO streams VALUES ('policy.home',0)")
        db.commit()

        def finish():
            db.execute("UPDATE operations SET phase='committed' WHERE id='one'")
            db.execute("INSERT INTO revisions VALUES ('home',1,'d','a','ok','t')")
            db.execute("INSERT INTO applied VALUES ('home',1,1,'one','plan')")
            db.execute("INSERT INTO audit VALUES (1,'one','committed','t','genesis','hash')")
            db.execute("DELETE FROM reservations WHERE operation_id='one'")
            db.execute("UPDATE streams SET watermark=1")
            db.execute("INSERT INTO outbox VALUES ('e','policy.home',1,'one','{}')")

        with self.assertRaises(sqlite3.IntegrityError), db:
            finish()
            db.execute("INSERT INTO outbox VALUES ('dup','policy.home',1,'one','{}')")
        for table in ("applied", "audit", "outbox"):
            self.assertEqual(db.execute("SELECT count(*) FROM " + table).fetchone(), (0,))
        self.assertEqual(db.execute("SELECT watermark FROM streams").fetchone(), (0,))
        self.assertEqual(db.execute("SELECT operation_id FROM reservations").fetchone(), ("one",))
        with db:
            finish()
        with self.assertRaises(sqlite3.IntegrityError):
            db.execute(op, ("three", "home", "k"))
        self.assertEqual(db.execute("PRAGMA foreign_key_check").fetchall(), [])

    def test_fencing(self):
        db = self.database("executor.sql")
        db.execute("INSERT INTO authority VALUES ('network','legacy',1,'blocked')")
        db.execute("UPDATE authority SET state='enabled'")
        prepare = "INSERT INTO attempts VALUES (?,'apply','network',?,?,'plan','set','prepared')"
        db.execute(prepare, ("one", "legacy", 1))
        with self.assertRaises(sqlite3.IntegrityError):
            db.execute(prepare, ("one", "legacy", 1))
        with self.assertRaises(sqlite3.IntegrityError):
            db.execute("UPDATE authority SET owner='core.policy'")
        db.execute("UPDATE authority SET state='draining'")
        with self.assertRaises(sqlite3.IntegrityError):
            db.execute(prepare, ("two", "legacy", 1))
        transfer = "UPDATE authority SET owner='core.policy',epoch=2,state='blocked'"
        for status in ("prepared", "unknown"):
            db.execute("UPDATE attempts SET status=?", (status,))
            with self.assertRaises(sqlite3.IntegrityError):
                db.execute(transfer)
        # Independent read-back resolved the ambiguous result.
        db.execute("UPDATE attempts SET status='executed'")
        for stmt in ("DELETE FROM attempts", "UPDATE attempts SET epoch=2",
                     "UPDATE attempts SET status='prepared'", "UPDATE attempts SET plan_digest='other'"):
            with self.subTest(stmt=stmt), self.assertRaises(sqlite3.IntegrityError):
                db.execute(stmt)
        db.execute("UPDATE authority SET owner='core.policy',epoch=2,state='blocked'")
        with self.assertRaises(sqlite3.IntegrityError):
            db.execute(prepare, ("two", "core.policy", 2))
        db.execute("UPDATE authority SET state='enabled'")
        for owner, epoch in (("legacy", 1), ("legacy", 2), ("core.policy", 1)):
            with self.assertRaises(sqlite3.IntegrityError):
                db.execute(prepare, ("two", owner, epoch))
        with self.assertRaises(sqlite3.IntegrityError):
            db.execute(prepare.replace("INSERT", "INSERT OR REPLACE"), ("one", "core.policy", 2))
        db.execute(prepare, ("two", "core.policy", 2))

    def test_transfer_cannot_skip_quiescence_or_reuse_an_epoch(self):
        db = self.database("executor.sql")
        with self.assertRaises(sqlite3.IntegrityError):
            db.execute("INSERT INTO authority VALUES ('network','legacy',1,'enabled')")
        db.execute("INSERT INTO authority VALUES ('network','legacy',1,'blocked')")
        db.execute("UPDATE authority SET state='enabled'")
        for stmt in (
            "UPDATE authority SET owner='core.policy',epoch=2,state='enabled'",
            "UPDATE authority SET owner='core.policy',epoch=2,state='blocked'",
            "UPDATE authority SET domain='other'",
            "DELETE FROM authority",
            "INSERT OR REPLACE INTO authority VALUES ('network','other',1,'blocked')",
        ):
            with self.subTest(stmt=stmt), self.assertRaises(sqlite3.IntegrityError):
                db.execute(stmt)
        db.execute("UPDATE authority SET state='draining'")
        for stmt in ("UPDATE authority SET state='enabled'",
                     "UPDATE authority SET owner='core.policy',state='blocked'",
                     "UPDATE authority SET owner='core.policy',epoch=2,state='enabled'"):
            with self.subTest(stmt=stmt), self.assertRaises(sqlite3.IntegrityError):
                db.execute(stmt)
        db.execute("UPDATE authority SET owner='core.policy',epoch=2,state='blocked'")
        with self.assertRaises(sqlite3.IntegrityError):
            db.execute("UPDATE authority SET owner='other',state='enabled'")
        db.execute("UPDATE authority SET state='enabled'")
        db.execute("UPDATE authority SET state='draining'")
        db.execute("UPDATE authority SET owner='legacy',epoch=3,state='blocked'")
        db.execute("UPDATE authority SET state='enabled'")
        prepare = "INSERT INTO attempts VALUES (?,'compensate','network',?,?,'plan','set','prepared')"
        for owner, epoch in (("legacy", 1), ("core.policy", 2)):
            with self.assertRaises(sqlite3.IntegrityError):
                db.execute(prepare, ("rollback", owner, epoch))
        db.execute(prepare, ("rollback", "legacy", 3))

"""K06 rehearsal on disposable SQLite WAL copies, never the running gateway."""
from contextlib import closing, contextmanager
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import unittest

DDL = Path(__file__).resolve().parents[2] / "docs/core-v2/contracts"
SCHEMAS = ("storage.sql", "executor.sql")
# Test-only DDL and data. Neither of the actual v1 contracts is changed.
STEPS = (
    "CREATE TABLE migrations (version INTEGER PRIMARY KEY, source TEXT NOT NULL) STRICT",
    "INSERT INTO migrations VALUES (2, 'v1')",
    "PRAGMA user_version=2",
)


@contextmanager
def connection(path, mode):
    with closing(sqlite3.connect(path.as_uri() + "?mode=" + mode, uri=True, timeout=0.25)) as db:
        db.execute("PRAGMA foreign_keys=ON")
        db.execute("PRAGMA synchronous=FULL")
        yield db


def layout(db):
    return db.execute("SELECT type, name, tbl_name, sql FROM sqlite_schema ORDER BY type, name").fetchall()


def validate(db, schema, version):
    if db.execute("PRAGMA user_version").fetchone() != (version,):
        raise ValueError("incompatible user_version")
    # Both files have user_version=1. A version match alone cannot identify
    # the database or detect a lost trigger protecting the executor.
    with closing(sqlite3.connect(":memory:")) as reference:
        reference.executescript((DDL / schema).read_text())
        if version == 2:
            for stmt in STEPS:
                reference.execute(stmt)
        if layout(db) != layout(reference):
            raise ValueError("unexpected schema")
    if db.execute("PRAGMA integrity_check").fetchall() != [("ok",)]:
        raise ValueError("integrity check failed")
    if db.execute("PRAGMA foreign_key_check").fetchall():
        raise ValueError("broken reference")


def copy_v1(source, target, schema):
    with connection(source, "ro") as src:
        src.execute("BEGIN")
        validate(src, schema, 1)
        target.touch(mode=0o600, exist_ok=False)
        with connection(target, "rw") as dest:
            src.backup(dest)
            validate(dest, schema, 1)


def migrate(copy, schema, exit_at=None):
    with connection(copy, "ro") as db:
        validate(db, schema, 1)
    with connection(copy, "rw") as db, db:
        db.execute("BEGIN IMMEDIATE")
        validate(db, schema, 1)
        for i, stmt in enumerate(STEPS):
            db.execute(stmt)
            if exit_at == i:
                os._exit(17)  # child only, skip connection close and rollback
        validate(db, schema, 2)
        db.commit()
        if exit_at == len(STEPS):
            os._exit(17)


class MigrationRehearsal(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    @contextmanager
    def source(self, schema):
        path = self.root / (schema + ".db")
        with connection(path, "rwc") as db:
            self.assertEqual(db.execute("PRAGMA journal_mode=WAL").fetchone(), ("wal",))
            db.executescript((DDL / schema).read_text())
            db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            with db:
                if schema == "storage.sql":
                    db.execute("INSERT INTO revisions VALUES ('home',7,'digest','user','change','utc')")
                    db.execute("INSERT INTO operations VALUES "
                               "('op','user','home','apply','k','d',7,8,'plan','t','c','cp','committed')")
                    db.execute("INSERT INTO streams VALUES ('policy',1)")
                    db.execute("INSERT INTO outbox VALUES ('event','policy',1,'op','{}')")
                else:
                    db.execute("INSERT INTO authority VALUES ('network','legacy',9,'blocked')")
                    db.execute("UPDATE authority SET state='enabled'")
                    db.execute("INSERT INTO attempts VALUES "
                               "('op','apply','network','legacy',9,'p','r','prepared')")
                    db.execute("UPDATE authority SET state='draining'")
            self.assertGreater(Path(str(path) + "-wal").stat().st_size, 0)
            yield path

    def check_reopened(self, path, schema, version):
        with connection(path, "ro") as db:
            validate(db, schema, version)
            self.assertEqual(db.execute("PRAGMA journal_mode").fetchone(), ("wal",))
            if version == 2:
                self.assertEqual(db.execute("SELECT * FROM migrations").fetchall(), [(2, "v1")])
            if schema == "storage.sql":
                self.assertEqual(db.execute("SELECT * FROM revisions").fetchall(),
                                 [("home", 7, "digest", "user", "change", "utc")])
                self.assertEqual(db.execute("SELECT * FROM outbox").fetchall(),
                                 [("event", "policy", 1, "op", "{}")])
                self.assertEqual(db.execute("SELECT * FROM streams").fetchall(), [("policy", 1)])
            else:
                self.assertEqual(db.execute("SELECT * FROM authority").fetchall(),
                                 [("network", "legacy", 9, "draining")])
                self.assertEqual(db.execute("SELECT * FROM attempts").fetchall(),
                                 [("op", "apply", "network", "legacy", 9, "p", "r", "prepared")])

    def test_interruption_and_reopen(self):
        child = """import runpy, sys
m = runpy.run_path(sys.argv[1])
m['migrate'](m['Path'](sys.argv[2]), sys.argv[3], int(sys.argv[4]))
"""
        for schema in SCHEMAS:
            with self.source(schema) as source:
                for step in range(len(STEPS) + 1):
                    with self.subTest(schema=schema, step=step):
                        candidate = self.root / f"{schema}-{step}.db"
                        copy_v1(source, candidate, schema)
                        self.check_reopened(candidate, schema, 1)
                        run = subprocess.run([sys.executable, "-I", "-c", child, __file__,
                                              str(candidate), schema, str(step)],
                                             capture_output=True, timeout=10)
                        self.assertEqual(run.returncode, 17, run.stderr)
                        if step < len(STEPS):
                            self.check_reopened(candidate, schema, 1)
                            migrate(candidate, schema)
                        self.check_reopened(candidate, schema, 2)
                        with self.assertRaisesRegex(ValueError, "user_version"):
                            migrate(candidate, schema)
                        self.check_reopened(candidate, schema, 2)
                        self.check_reopened(source, schema, 1)
            self.check_reopened(source, schema, 1)

    def test_wrong_version_and_database_are_rejected(self):
        for schema in SCHEMAS:
            with self.source(schema) as source:
                target = self.root / (schema + "-wrong.db")
                wrong = next(s for s in SCHEMAS if s != schema)
                with self.assertRaisesRegex(ValueError, "unexpected schema"):
                    copy_v1(source, target, wrong)
                self.assertFalse(target.exists())
                copy_v1(source, target, schema)
                with self.assertRaises(FileExistsError):
                    copy_v1(source, target, schema)
                for version in (0, 2, 99):
                    with connection(target, "rw") as db:
                        db.execute(f"PRAGMA user_version={version}")
                    with self.assertRaisesRegex(ValueError, "user_version"):
                        migrate(target, schema)
                    with connection(target, "ro") as db:
                        self.assertEqual(db.execute("PRAGMA user_version").fetchone(), (version,))
                        self.assertFalse(db.execute("SELECT 1 FROM sqlite_schema WHERE name='migrations'").fetchall())
                self.check_reopened(source, schema, 1)

    def test_damaged_copy_cannot_migrate(self):
        for schema in SCHEMAS:
            with self.source(schema) as source:
                target = self.root / (schema + "-invalid.db")
                copy_v1(source, target, schema)
                with connection(target, "rw") as db, db:
                    if schema == "executor.sql":
                        db.execute("DROP TRIGGER advance_epoch")
                        reason = "unexpected schema"
                    else:
                        db.execute("PRAGMA foreign_keys=OFF")
                        db.execute("DELETE FROM streams")
                        reason = "broken reference"
                with self.assertRaisesRegex(ValueError, reason):
                    migrate(target, schema)
                self.check_reopened(source, schema, 1)

    def test_busy_writer_blocks_upgrade_and_allows_retry(self):
        for schema in SCHEMAS:
            with self.source(schema) as source:
                target = self.root / (schema + "-busy.db")
                copy_v1(source, target, schema)
                with connection(target, "rw") as writer:
                    writer.execute("BEGIN IMMEDIATE")
                    with self.assertRaises(sqlite3.OperationalError) as error:
                        migrate(target, schema)
                    self.assertEqual(error.exception.sqlite_errorcode, sqlite3.SQLITE_BUSY)
                    self.check_reopened(target, schema, 1)
                    writer.rollback()
                migrate(target, schema)
                self.check_reopened(target, schema, 2)
                self.check_reopened(source, schema, 1)

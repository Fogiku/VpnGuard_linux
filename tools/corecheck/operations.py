"""K05 executable model for disposable storage.sql fixtures, never the agent DB.

The harness supplies an authenticated actor, canonical candidate, compiler plan,
trusted UTC seconds and an independent read-back after fencing the executor.
There is no Linux writer or retry loop here.
"""
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
import hashlib
import json
import re
import sqlite3
import uuid


class Conflict(Exception):
    pass


class Expired(Exception):
    pass


class Phase(str, Enum):
    ACCEPTED = "accepted"
    APPLYING = "applying"
    VERIFYING = "verifying"
    RECOVERY = "recovery_required"
    COMMITTED = "committed"
    COMPENSATED = "compensated"


@dataclass(frozen=True)
class Request:
    actor: str
    scope: str
    key: str
    base: int
    candidate: str
    deadline: int

    def intent(self):
        return digest(["policy.apply", self.scope, self.base, self.candidate])


@dataclass(frozen=True)
class Plan:
    generation: int
    target: str
    previous: str
    resources: tuple[str, ...]

    def checkpoint(self):
        return digest([self.generation, self.target, self.previous, sorted(self.resources)])


@dataclass(frozen=True)
class Operation:
    id: str
    phase: Phase
    deadline: str


@dataclass(frozen=True)
class Evidence:
    operation_id: str
    generation: int
    observed: str
    recorded: int
    expires: int
    fenced: bool
    verified: bool


def digest(value):
    return hashlib.sha256(json.dumps(value, separators=(",", ":")).encode()).hexdigest()


def utc(seconds):
    if type(seconds) is not int or not 0 <= seconds < 253402300800:
        raise ValueError("invalid UTC seconds")
    return datetime.fromtimestamp(seconds, timezone.utc).isoformat()


@contextmanager
def transaction(db):
    if db.in_transaction or db.execute("PRAGMA foreign_keys").fetchone() != (1,) or (
        db.execute("PRAGMA user_version").fetchone() != (1,)
    ):
        raise ValueError("expected an idle v1 fixture with foreign keys")
    db.execute("BEGIN IMMEDIATE")
    try:
        yield
        db.execute("COMMIT")
    except BaseException:
        if db.in_transaction:
            db.execute("ROLLBACK")
        raise


def lookup(db, req):
    row = db.execute(
        "SELECT id,phase,deadline,intent_digest FROM operations "
        "WHERE actor=? AND scope=? AND action='policy.apply' AND idem_key=?",
        (req.actor, req.scope, req.key),
    ).fetchone()
    if not row:
        return None
    if row[3] != req.intent():
        raise Conflict("key reused with a different intent")
    return Operation(row[0], Phase(row[1]), row[2])


def pending(db, after=""):
    """Read one bounded startup page. IDs locate checkpoints, never authorize writes."""
    rows = db.execute(
        "SELECT id,phase,deadline FROM operations WHERE action='policy.apply' "
        "AND phase NOT IN ('committed','compensated') AND id>? ORDER BY id LIMIT 64", (after,)
    )
    return tuple(Operation(key, Phase(phase), deadline) for key, phase, deadline in rows)


def check_base(db, req, plan):
    current = db.execute("SELECT max(revision) FROM revisions WHERE scope=?", (req.scope,)).fetchone()
    if current != (req.base,):
        raise Conflict("stale revision")
    applied = db.execute("SELECT revision,plan_digest FROM applied WHERE scope=?", (req.scope,)).fetchone()
    if (applied or req.base != 0) and applied != (req.base, plan.previous):
        raise Conflict("checkpoint differs from applied")


def admit(db, req, plan, now):
    """Return (durable status, created). A replay only reads existing progress."""
    with transaction(db):
        existing = lookup(db, req)
        if existing:
            return existing, False
        if utc(req.deadline) <= utc(now):
            raise Expired
        if (type(req.base) is not int or not 0 <= req.base < 2**63 - 1
                or type(plan.generation) is not int or not 0 < plan.generation < 2**63
                or not isinstance(plan.resources, tuple) or not 1 <= len(plan.resources) <= 32
                or any(not isinstance(s, str) or not s.strip() or len(s) > 128
                       for s in (req.actor, req.scope, req.key, *plan.resources))
                or len(set(plan.resources)) != len(plan.resources)
                or plan.previous == plan.target
                or any(not re.fullmatch("[0-9a-f]{64}", s)
                       for s in (req.candidate, plan.previous, plan.target))):
            raise ValueError("invalid operation")
        check_base(db, req, plan)
        last = db.execute("SELECT max(generation) FROM operations WHERE scope=?", (req.scope,)).fetchone()[0]
        if last is not None and last >= plan.generation:
            raise Conflict("generation already used")
        op = Operation(uuid.uuid4().hex, Phase.ACCEPTED, utc(req.deadline))
        try:
            db.execute("INSERT INTO operations VALUES (?,?,?,'policy.apply',?,?,?,?,?,?,?,?,'accepted')",
                       (op.id, req.actor, req.scope, req.key, req.intent(), req.base,
                        plan.generation, plan.target, op.deadline, op.id, plan.checkpoint()))
            db.executemany("INSERT INTO reservations VALUES (?,?)",
                           [(resource, op.id) for resource in sorted(plan.resources)])
        except sqlite3.IntegrityError as exc:
            raise Conflict("scope or resource unavailable") from exc
        audit(db, op.id, Phase.ACCEPTED, utc(now))
        return op, True


def checked(db, req, plan):
    op = lookup(db, req)
    if not op:
        raise Conflict("operation missing")
    if op.phase in (Phase.COMPENSATED, Phase.COMMITTED):
        return op
    check_base(db, req, plan)
    saved = db.execute("SELECT generation,plan_digest,checkpoint_digest FROM operations WHERE id=?",
                       (op.id,)).fetchone()
    reserved = db.execute("SELECT resource FROM reservations WHERE operation_id=? ORDER BY resource",
                          (op.id,)).fetchall()
    if (saved != (plan.generation, plan.target, plan.checkpoint())
            or [r[0] for r in reserved] != sorted(plan.resources)):
        raise Conflict("checkpoint or reservations changed")
    return op


def _advance(db, op, phase):
    changed = db.execute("UPDATE operations SET phase=? WHERE id=? AND phase=?",
                         (phase.value, op.id, op.phase.value))
    if changed.rowcount != 1:
        raise Conflict("phase changed")
    return Operation(op.id, phase, op.deadline)


def claim(db, req, plan, now):
    """Only the winner of this transition may simulate one external effect."""
    with transaction(db):
        op = checked(db, req, plan)
        if op.phase != Phase.ACCEPTED:
            raise Conflict("already claimed")
        if op.deadline <= utc(now):
            raise Expired
        audit(db, op.id, Phase.APPLYING, utc(now))
        return _advance(db, op, Phase.APPLYING)


def verifying(db, req, plan):
    with transaction(db):
        op = checked(db, req, plan)
        if op.phase != Phase.APPLYING:
            raise Conflict("not applying")
        return _advance(db, op, Phase.VERIFYING)


def _publish(db, req, plan, op, stamp):
    revision = req.base + 1
    db.execute("INSERT INTO revisions VALUES (?,?,?,?,?,?)",
               (req.scope, revision, req.candidate, req.actor, "verified", stamp))
    db.execute("INSERT INTO applied VALUES (?,?,?,?,?) ON CONFLICT(scope) DO UPDATE SET "
               "revision=excluded.revision,generation=excluded.generation,"
               "operation_id=excluded.operation_id,plan_digest=excluded.plan_digest",
               (req.scope, revision, plan.generation, op.id, plan.target))
    seq = db.execute("UPDATE streams SET watermark=watermark+1 WHERE stream='policy' RETURNING watermark").fetchone()
    if not seq:
        raise Conflict("missing policy stream")
    payload = json.dumps({"type": "policy.committed", "scope": req.scope, "revision": revision})
    db.execute("INSERT INTO outbox VALUES (?,'policy',?,?,?)", (op.id, seq[0], op.id, payload))


def resolve(db, req, plan, evidence, now):
    """Finalize from independently verified facts, including after process loss."""
    with transaction(db):
        op = checked(db, req, plan)
        if op.phase in (Phase.COMMITTED, Phase.COMPENSATED):
            return op
        stamp = utc(now)
        boundary = db.execute(
            "SELECT result,recorded_utc FROM audit WHERE operation_id=? AND result IN ('accepted','applying') "
            "ORDER BY sequence DESC LIMIT 1", (op.id,)
        ).fetchone()
        last = db.execute("SELECT recorded_utc FROM audit WHERE operation_id=? ORDER BY sequence DESC LIMIT 1",
                          (op.id,)).fetchone()
        valid = (boundary is not None and evidence is not None and evidence.operation_id == op.id
                 and evidence.generation == plan.generation
                 and evidence.fenced is True and evidence.verified is True
                 and max(boundary[1], last[0]) < utc(evidence.recorded) <= stamp < utc(evidence.expires))
        if valid and evidence.observed == plan.previous:
            result = Phase.COMPENSATED
        elif (valid and boundary[0] == Phase.APPLYING and evidence.observed == plan.target and stamp < op.deadline
              and op.phase in (Phase.APPLYING, Phase.VERIFYING, Phase.RECOVERY)):
            result = Phase.COMMITTED
            _publish(db, req, plan, op, stamp)
        else:
            result = Phase.RECOVERY
        if result == op.phase:
            return op
        if result != Phase.RECOVERY:
            db.execute("DELETE FROM reservations WHERE operation_id=?", (op.id,))
        audit(db, op.id, result, stamp)
        return _advance(db, op, result)


def audit(db, op_id, result, stamp):
    last = db.execute("SELECT digest FROM audit ORDER BY sequence DESC LIMIT 1").fetchone()
    prev = last[0] if last else "genesis"
    fields = [op_id, result.value, stamp, prev]
    db.execute("INSERT INTO audit VALUES (NULL,?,?,?,?,?)", (*fields, digest(fields)))

-- Stage 01 design fixture. Core metadata only. No live 1.9 migration.
PRAGMA foreign_keys = ON;
PRAGMA user_version = 1;
CREATE TABLE revisions (
    scope TEXT NOT NULL, revision INTEGER NOT NULL CHECK(revision >= 0),
    candidate_digest TEXT NOT NULL, actor TEXT NOT NULL, reason TEXT NOT NULL,
    created_utc TEXT NOT NULL, PRIMARY KEY(scope, revision)
) STRICT;

CREATE TABLE operations (
    id TEXT PRIMARY KEY, actor TEXT NOT NULL, scope TEXT NOT NULL, action TEXT NOT NULL,
    idem_key TEXT NOT NULL, intent_digest TEXT NOT NULL, base_revision INTEGER NOT NULL,
    generation INTEGER NOT NULL CHECK(generation > 0), plan_digest TEXT NOT NULL,
    deadline TEXT NOT NULL, correlation TEXT NOT NULL, checkpoint_digest TEXT NOT NULL,
    phase TEXT NOT NULL CHECK(phase IN ('accepted','applying','verifying','committed',
                                        'compensating','compensated','recovery_required')),
    UNIQUE(actor, scope, action, idem_key), UNIQUE(id, scope, generation, plan_digest),
    FOREIGN KEY(scope, base_revision) REFERENCES revisions(scope, revision)
) STRICT;
CREATE UNIQUE INDEX single_transition ON operations(scope)
    WHERE phase NOT IN ('committed','compensated');

CREATE TABLE reservations (
    resource TEXT PRIMARY KEY, operation_id TEXT NOT NULL REFERENCES operations(id)
) STRICT;
CREATE TABLE applied (
    scope TEXT PRIMARY KEY, revision INTEGER NOT NULL, generation INTEGER NOT NULL,
    operation_id TEXT NOT NULL, plan_digest TEXT NOT NULL,
    FOREIGN KEY(scope, revision) REFERENCES revisions(scope, revision),
    FOREIGN KEY(operation_id, scope, generation, plan_digest)
        REFERENCES operations(id, scope, generation, plan_digest)
) STRICT;
CREATE TABLE audit (
    sequence INTEGER PRIMARY KEY, operation_id TEXT NOT NULL REFERENCES operations(id),
    result TEXT NOT NULL, recorded_utc TEXT NOT NULL, previous_hash TEXT NOT NULL, digest TEXT NOT NULL
) STRICT;
CREATE TABLE streams (
    stream TEXT PRIMARY KEY, watermark INTEGER NOT NULL CHECK(watermark >= 0)
) STRICT;
CREATE TABLE outbox (
    event_id TEXT PRIMARY KEY, stream TEXT NOT NULL REFERENCES streams(stream),
    sequence INTEGER NOT NULL CHECK(sequence > 0), operation_id TEXT NOT NULL REFERENCES operations(id),
    payload TEXT NOT NULL, UNIQUE(stream, sequence)
) STRICT;

-- Stage 03. New files only. The prefix above must match the v1 design fixture.
CREATE TABLE checkpoints (
    operation_id TEXT PRIMARY KEY REFERENCES operations(id),
    body BLOB NOT NULL CHECK(length(body) BETWEEN 1 AND 300000)
) STRICT;
CREATE UNIQUE INDEX operation_generation ON operations(scope, generation);
CREATE INDEX audit_by_operation ON audit(operation_id, sequence);
CREATE INDEX held_by_operation ON reservations(operation_id);
INSERT INTO streams VALUES ('policy',0);
PRAGMA user_version=2;

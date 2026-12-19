-- Separate file, writer and permissions. Never restored with Core metadata.
PRAGMA foreign_keys = ON;
PRAGMA user_version = 1;
CREATE TABLE authority (
    domain TEXT PRIMARY KEY, owner TEXT NOT NULL, epoch INTEGER NOT NULL CHECK(epoch > 0),
    state TEXT NOT NULL CHECK(state IN ('blocked','enabled','draining'))
) STRICT, WITHOUT ROWID;

-- Stage 01 fixture only. Start blocked, check external prerequisites, then enable.
-- Replacing the row would forget its epoch, including on an INSERT OR REPLACE.
CREATE TRIGGER register_domain BEFORE INSERT ON authority
WHEN NEW.state <> 'blocked' OR EXISTS (SELECT 1 FROM authority WHERE domain = NEW.domain)
BEGIN SELECT RAISE(ABORT, 'invalid domain registration'); END;
CREATE TRIGGER retain_epoch BEFORE DELETE ON authority
BEGIN SELECT RAISE(ABORT, 'cannot forget authority epoch'); END;

-- Draining and activation must keep the existing identity. Every transfer,
-- including the return to a previous owner, advances the epoch while blocked.
CREATE TRIGGER advance_epoch BEFORE UPDATE ON authority
WHEN NEW.domain <> OLD.domain OR NOT (
    (NEW.owner = OLD.owner AND NEW.epoch = OLD.epoch AND (
        NEW.state = OLD.state
        OR (OLD.state = 'enabled' AND NEW.state = 'draining')
        OR (OLD.state = 'blocked' AND NEW.state = 'enabled')
    ))
    OR (OLD.state IN ('draining','blocked') AND NEW.state = 'blocked' AND NEW.epoch > OLD.epoch)
)
BEGIN SELECT RAISE(ABORT, 'invalid authority transfer'); END;

CREATE TABLE attempts (
    operation_id TEXT NOT NULL, phase TEXT NOT NULL CHECK(phase IN ('apply','compensate')),
    domain TEXT NOT NULL REFERENCES authority(domain), owner TEXT NOT NULL, epoch INTEGER NOT NULL,
    plan_digest TEXT NOT NULL, resource_digest TEXT NOT NULL,
    status TEXT NOT NULL CHECK(status IN ('prepared','executed','unknown','refused')),
    PRIMARY KEY(operation_id,phase)
) STRICT;
CREATE TRIGGER check_writer BEFORE INSERT ON attempts
WHEN NEW.status <> 'prepared' OR EXISTS (
    SELECT 1 FROM attempts WHERE operation_id=NEW.operation_id AND phase=NEW.phase
) OR NOT EXISTS (SELECT 1 FROM authority WHERE domain=NEW.domain AND owner=NEW.owner
    AND epoch=NEW.epoch AND state='enabled')
BEGIN SELECT RAISE(ABORT, 'writer fenced'); END;

-- A recorded attempt keeps its identity. Only its outcome can be resolved.
CREATE TRIGGER keep_attempt BEFORE DELETE ON attempts
BEGIN SELECT RAISE(ABORT, 'attempt history required'); END;
CREATE TRIGGER resolve_attempt BEFORE UPDATE ON attempts
WHEN NEW.operation_id <> OLD.operation_id OR NEW.phase <> OLD.phase
    OR NEW.domain <> OLD.domain OR NEW.owner <> OLD.owner OR NEW.epoch <> OLD.epoch
    OR NEW.plan_digest <> OLD.plan_digest OR NEW.resource_digest <> OLD.resource_digest
    OR (NEW.status <> OLD.status AND (OLD.status IN ('executed','refused') OR NEW.status='prepared'))
BEGIN SELECT RAISE(ABORT, 'invalid attempt transition'); END;

CREATE INDEX unresolved_by_domain ON attempts(domain) WHERE status IN ('prepared','unknown');
CREATE TRIGGER require_resolved BEFORE UPDATE OF epoch ON authority
WHEN NEW.epoch <> OLD.epoch AND EXISTS (
    SELECT 1 FROM attempts WHERE domain=OLD.domain AND status IN ('prepared','unknown')
)
BEGIN SELECT RAISE(ABORT, 'unresolved attempt'); END;

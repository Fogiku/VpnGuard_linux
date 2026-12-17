-- Separate file, writer and permissions. Never restored with Core metadata.
PRAGMA foreign_keys = ON;
PRAGMA user_version = 1;
CREATE TABLE authority (
    domain TEXT PRIMARY KEY, owner TEXT NOT NULL, epoch INTEGER NOT NULL CHECK(epoch > 0),
    state TEXT NOT NULL CHECK(state IN ('blocked','enabled','draining'))
) STRICT;
CREATE TRIGGER advance_epoch BEFORE UPDATE ON authority
WHEN NEW.domain <> OLD.domain OR NEW.epoch < OLD.epoch
    OR (NEW.owner <> OLD.owner AND NEW.epoch <= OLD.epoch)
BEGIN SELECT RAISE(ABORT, 'invalid authority transfer'); END;

CREATE TABLE attempts (
    operation_id TEXT NOT NULL, phase TEXT NOT NULL CHECK(phase IN ('apply','compensate')),
    domain TEXT NOT NULL REFERENCES authority(domain), owner TEXT NOT NULL, epoch INTEGER NOT NULL,
    plan_digest TEXT NOT NULL, resource_digest TEXT NOT NULL,
    status TEXT NOT NULL CHECK(status IN ('prepared','executed','unknown','refused')),
    PRIMARY KEY(operation_id,phase)
) STRICT;
CREATE TRIGGER check_writer BEFORE INSERT ON attempts
WHEN NOT EXISTS (SELECT 1 FROM authority WHERE domain=NEW.domain AND owner=NEW.owner
    AND epoch=NEW.epoch AND state='enabled')
BEGIN SELECT RAISE(ABORT, 'writer fenced'); END;

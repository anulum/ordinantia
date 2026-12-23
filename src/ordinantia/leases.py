# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# ORDINANTIA — durable task lease fencing
"""SQLite storage primitives for already admitted task transitions.

The service supplies the authenticated caller, trusted clock and policy decisions.
Keep event, receipt and state writes in the same transaction as the lease.
This module opens no store and exposes no network or dispatch operations.
"""

from __future__ import annotations

import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime


def configure(db: sqlite3.Connection) -> None:
    """Configure every fresh service connection before starting any transaction."""
    if db.in_transaction:
        raise RuntimeError("connection already in transaction")
    db.execute("PRAGMA foreign_keys = ON")
    db.execute("PRAGMA recursive_triggers = ON")
    db.execute("PRAGMA synchronous = FULL")


CLEANUP_SCHEMA = """
CREATE TABLE IF NOT EXISTS uwg_cleanup (
  item_id TEXT PRIMARY KEY REFERENCES uwg_items(item_id),
  grant_epoch INTEGER NOT NULL CHECK (grant_epoch > 0),
  holder TEXT NOT NULL
) STRICT, WITHOUT ROWID;

CREATE TRIGGER IF NOT EXISTS block_dirty_allocation BEFORE INSERT ON uwg_leases
WHEN EXISTS (SELECT 1 FROM uwg_cleanup WHERE item_id=NEW.item_id)
BEGIN SELECT RAISE(ABORT, 'scratch cleanup pending'); END;
"""

RECEIPT_SCHEMA = """
CREATE TABLE IF NOT EXISTS uwg_receipts (
  item_id TEXT NOT NULL,
  grant_epoch INTEGER NOT NULL,
  prior_seq INTEGER NOT NULL CHECK (prior_seq > 0),
  receipt_sha256 TEXT NOT NULL,
  receipt_jcs TEXT NOT NULL,
  PRIMARY KEY (item_id,grant_epoch),
  FOREIGN KEY (item_id,grant_epoch) REFERENCES uwg_landing_grants(item_id,grant_epoch)
) STRICT, WITHOUT ROWID;
"""

LANDING_SCHEMA = """
CREATE TABLE IF NOT EXISTS uwg_landing_grants (
  item_id TEXT NOT NULL,
  grant_epoch INTEGER NOT NULL CHECK (grant_epoch > 0),
  review_epoch INTEGER NOT NULL CHECK (review_epoch < grant_epoch),
  targets_jcs TEXT NOT NULL,
  PRIMARY KEY (item_id,grant_epoch),
  FOREIGN KEY (item_id,review_epoch) REFERENCES uwg_verifications(item_id,grant_epoch)
) STRICT, WITHOUT ROWID;
"""

VERIFICATION_SCHEMA = """
CREATE TABLE IF NOT EXISTS uwg_verifications (
  item_id TEXT NOT NULL,
  grant_epoch INTEGER NOT NULL,
  review_record_sha256 TEXT NOT NULL,
  record_jcs TEXT NOT NULL,
  envelope_jcs TEXT NOT NULL,
  verified_at_utc TEXT NOT NULL,
  disposition TEXT NOT NULL,
  PRIMARY KEY (item_id,grant_epoch),
  FOREIGN KEY (item_id,grant_epoch) REFERENCES uwg_review_grants(item_id,grant_epoch)
) STRICT, WITHOUT ROWID;
"""

REVIEW_SCHEMA = """
CREATE TABLE IF NOT EXISTS uwg_review_grants (
  item_id TEXT NOT NULL REFERENCES uwg_items(item_id),
  grant_epoch INTEGER NOT NULL CHECK (grant_epoch > 0),
  definition_sha256 TEXT NOT NULL,
  candidate_bundle_sha256 TEXT NOT NULL,
  blind INTEGER NOT NULL CHECK (blind IN (0,1)),
  blind_commit_sha256 TEXT,
  blind_committed_at_utc TEXT,
  revealed_at_utc TEXT,
  result_sha256 TEXT,
  opening_nonce TEXT,
  CHECK ((opening_nonce IS NULL) = (result_sha256 IS NULL)),
  PRIMARY KEY (item_id,grant_epoch),
  CHECK ((blind_commit_sha256 IS NULL) = (blind_committed_at_utc IS NULL)),
  CHECK ((revealed_at_utc IS NULL) = (result_sha256 IS NULL)),
  CHECK (blind=1 OR blind_commit_sha256 IS NULL),
  CHECK (revealed_at_utc IS NULL OR
         (blind_committed_at_utc IS NOT NULL AND revealed_at_utc > blind_committed_at_utc))
) STRICT, WITHOUT ROWID;
"""

SUBMISSION_SCHEMA = """
CREATE TABLE IF NOT EXISTS uwg_build_history (
  item_id TEXT NOT NULL REFERENCES uwg_items(item_id),
  grant_epoch INTEGER NOT NULL CHECK (grant_epoch > 0),
  seat_id TEXT NOT NULL,
  vendor TEXT NOT NULL,
  definition_sha256 TEXT NOT NULL,
  PRIMARY KEY (item_id,grant_epoch)
) STRICT, WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS uwg_submissions (
  item_id TEXT NOT NULL,
  grant_epoch INTEGER NOT NULL,
  candidate_bundle_sha256 TEXT NOT NULL,
  statement_jcs TEXT NOT NULL,
  signature TEXT NOT NULL,
  registration_jcs TEXT NOT NULL,
  registration_signature TEXT NOT NULL,
  PRIMARY KEY (item_id,grant_epoch),
  FOREIGN KEY (item_id,grant_epoch) REFERENCES uwg_build_history(item_id,grant_epoch)
) STRICT, WITHOUT ROWID;
"""

CHECKPOINT_SCHEMA = """
CREATE TABLE IF NOT EXISTS uwg_checkpoints (
  item_id TEXT NOT NULL REFERENCES uwg_items(item_id),
  grant_epoch INTEGER NOT NULL CHECK (grant_epoch > 0),
  vendor TEXT NOT NULL,
  definition_sha256 TEXT NOT NULL,
  checkpoint_sha256 TEXT NOT NULL,
  record_jcs TEXT NOT NULL,
  PRIMARY KEY (item_id, grant_epoch)
) STRICT, WITHOUT ROWID;
"""

LEASE_SCHEMA = """
CREATE TABLE uwg_items (
  item_id                TEXT PRIMARY KEY,
  namespace              TEXT NOT NULL,
  state                  TEXT NOT NULL,
  definition_sha256      TEXT NOT NULL,
  current_epoch          INTEGER NOT NULL DEFAULT 0 CHECK (current_epoch >= 0),
  unclean_attempt_count  INTEGER NOT NULL DEFAULT 0 CHECK (unclean_attempt_count >= 0)
) STRICT, WITHOUT ROWID;

CREATE INDEX idx_uwg_items_namespace ON uwg_items(namespace);

CREATE TRIGGER trg_uwg_items_no_replace
BEFORE INSERT ON uwg_items
WHEN EXISTS (SELECT 1 FROM uwg_items WHERE item_id = NEW.item_id)
BEGIN
  SELECT RAISE(ABORT, 'uwg_items item_id already exists; INSERT OR REPLACE prohibited');
END;

CREATE TRIGGER trg_uwg_items_no_delete
BEFORE DELETE ON uwg_items
BEGIN
  SELECT RAISE(ABORT, 'uwg_items rows are undeletable; current_epoch must be preserved');
END;

CREATE TRIGGER trg_uwg_items_monotonic_epoch
BEFORE UPDATE OF current_epoch ON uwg_items
WHEN NEW.current_epoch < OLD.current_epoch
BEGIN
  SELECT RAISE(ABORT, 'uwg_items.current_epoch must be monotonically non-decreasing');
END;

CREATE TABLE uwg_leases (
  item_id        TEXT NOT NULL REFERENCES uwg_items(item_id),
  lease_kind     TEXT NOT NULL CHECK (lease_kind IN ('exec', 'review')),
  seat_id        TEXT NOT NULL,
  vendor         TEXT NOT NULL,
  capability     TEXT NOT NULL CHECK (capability IN ('build', 'review', 'land', 'publish')),
  fencing_epoch  INTEGER NOT NULL CHECK (fencing_epoch >= 1),
  granted_at_utc TEXT NOT NULL,
  expires_at_utc TEXT NOT NULL,
  scratch_dir    TEXT,
  PRIMARY KEY (item_id, lease_kind)
) STRICT, WITHOUT ROWID;

CREATE TRIGGER trg_uwg_leases_epoch_match
BEFORE INSERT ON uwg_leases
WHEN NOT EXISTS (SELECT 1 FROM uwg_items WHERE item_id = NEW.item_id)
  OR NEW.fencing_epoch != (SELECT current_epoch FROM uwg_items WHERE item_id = NEW.item_id)
BEGIN
  SELECT RAISE(ABORT, 'uwg_leases.fencing_epoch must match existing uwg_items.current_epoch');
END;

CREATE TRIGGER trg_uwg_leases_no_update
BEFORE UPDATE ON uwg_leases
BEGIN
  SELECT RAISE(ABORT, 'uwg_leases rows are immutable; release via DELETE and re-grant');
END;

CREATE TRIGGER trg_uwg_leases_bump_epoch_on_delete
AFTER DELETE ON uwg_leases
BEGIN
  UPDATE uwg_items SET current_epoch = current_epoch + 1 WHERE item_id = OLD.item_id;
END;

CREATE TRIGGER immutable_item_id BEFORE UPDATE OF item_id ON uwg_items
WHEN OLD.item_id != NEW.item_id
BEGIN
  SELECT RAISE(ABORT, 'immutable item identity');
END;

CREATE TRIGGER active_epoch BEFORE UPDATE OF current_epoch ON uwg_items
WHEN NEW.current_epoch != OLD.current_epoch
 AND EXISTS (SELECT 1 FROM uwg_leases WHERE item_id = OLD.item_id)
BEGIN
  SELECT RAISE(ABORT, 'active lease');
END;

CREATE TRIGGER no_takeover BEFORE INSERT ON uwg_leases
WHEN EXISTS (SELECT 1 FROM uwg_leases WHERE item_id = NEW.item_id)
BEGIN
  SELECT RAISE(ABORT, 'active lease');
END;
"""

SCHEMA = "".join(
    (
        LEASE_SCHEMA,
        CLEANUP_SCHEMA,
        CHECKPOINT_SCHEMA,
        SUBMISSION_SCHEMA,
        REVIEW_SCHEMA,
        VERIFICATION_SCHEMA,
        LANDING_SCHEMA,
        RECEIPT_SCHEMA,
    )
)


@dataclass(frozen=True)
class Lease:
    """Policy-approved lease request with an exclusive UTC deadline."""

    item: str
    kind: str
    seat: str
    vendor: str
    capability: str
    expires: datetime


def _utc(value: datetime) -> str:
    if value.utcoffset() is None:
        raise ValueError("timezone required")
    return value.astimezone(UTC).isoformat(timespec="microseconds")


@contextmanager
def transaction(db: sqlite3.Connection) -> Iterator[None]:
    """Serialise writers and roll back failed transitions including failed commits."""
    db.execute("BEGIN IMMEDIATE")
    try:
        yield
        db.execute("COMMIT")
    except BaseException:
        if db.in_transaction:
            db.execute("ROLLBACK")
        raise


def grant(db: sqlite3.Connection, lease: Lease, now: datetime) -> int:
    """Advance the epoch and insert an exclusive lease inside the caller transaction."""
    start, end = _utc(now), _utc(lease.expires)
    if not db.in_transaction or not lease.seat.strip() or end <= start:
        raise ValueError("invalid lease or missing transaction")
    row = db.execute(
        "UPDATE uwg_items SET current_epoch=current_epoch+1 WHERE item_id=? "
        "RETURNING current_epoch",
        (lease.item,),
    ).fetchone()
    if row is None:
        raise LookupError("unknown item")
    epoch = int(row[0])
    db.execute(
        "INSERT INTO uwg_leases (item_id,lease_kind,seat_id,vendor,capability,"
        "fencing_epoch,granted_at_utc,expires_at_utc) VALUES (?,?,?,?,?,?,?,?)",
        (lease.item, lease.kind, lease.seat, lease.vendor, lease.capability, epoch, start, end),
    )
    return epoch


def require_holder(
    db: sqlite3.Connection, item: str, kind: str, caller: str, epoch: int, now: datetime
) -> None:
    """Fence mutations by authenticated seat, item epoch, lease epoch and validity."""
    if not db.in_transaction:
        raise RuntimeError("transaction required")
    row = db.execute(
        "SELECT seat_id,current_epoch,fencing_epoch,granted_at_utc,expires_at_utc "
        "FROM uwg_leases JOIN uwg_items USING(item_id) WHERE item_id=? AND lease_kind=?",
        (item, kind),
    ).fetchone()
    if row is None or row[0] != caller:
        raise PermissionError("CALLER_NOT_LEASE_HOLDER")
    if type(epoch) is not int or epoch != row[1] or epoch != row[2]:
        raise PermissionError("STALE_FENCING_EPOCH")
    if not row[3] <= _utc(now) < row[4]:
        raise PermissionError("LEASE_OUTSIDE_VALIDITY")


def release(
    db: sqlite3.Connection, item: str, kind: str, caller: str, epoch: int, now: datetime
) -> None:
    """Release a current holder's lease and invalidate its token atomically."""
    require_holder(db, item, kind, caller, epoch, now)
    db.execute("DELETE FROM uwg_leases WHERE item_id=? AND lease_kind=?", (item, kind))


def expire(db: sqlite3.Connection, item: str, kind: str, epoch: int, now: datetime) -> bool:
    """Retire only the observed overdue grant, even if the sweeper runs late."""
    if not db.in_transaction or type(epoch) is not int:
        raise ValueError("expected transaction and integer epoch")
    return (
        db.execute(
            "DELETE FROM uwg_leases WHERE item_id=? AND lease_kind=? "
            "AND fencing_epoch=? AND expires_at_utc<=?",
            (item, kind, epoch, _utc(now)),
        ).rowcount
        == 1
    )

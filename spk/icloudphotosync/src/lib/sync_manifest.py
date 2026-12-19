"""
Sync Manifest — SQLite database tracking synced photos.

Each record maps an Apple record_id to a local file, with checksum for dedup.
"""
import logging
import os
import sqlite3
import time

import config_manager

LOGGER = logging.getLogger("sync_manifest")

DB_NAME = "sync_manifest.db"

# Live Photo videos are stored as "<record_id>#live" rows. They count toward
# storage but not toward the number of synced photos.
LIVE_SUFFIX = "#live"
_NOT_LIVE = "record_id NOT LIKE '%" + LIVE_SUFFIX + "'"

_CREATE_SQL = """
CREATE TABLE IF NOT EXISTS synced_photos (
    record_id     TEXT NOT NULL,
    album         TEXT NOT NULL,
    filename      TEXT NOT NULL,
    local_path    TEXT NOT NULL,
    checksum      TEXT,
    size          INTEGER DEFAULT 0,
    created       INTEGER DEFAULT 0,
    synced_at     INTEGER NOT NULL,
    PRIMARY KEY (record_id, album)
);
CREATE INDEX IF NOT EXISTS idx_album ON synced_photos (album);
CREATE INDEX IF NOT EXISTS idx_checksum ON synced_photos (checksum);
CREATE INDEX IF NOT EXISTS idx_local_path ON synced_photos (local_path);
-- Immich upload state: one row per iCloud record, independent of albums
-- and of the local file (kept when the sync manifest is reset, since it
-- describes what exists on the Immich server).
CREATE TABLE IF NOT EXISTS immich_assets (
    record_id        TEXT PRIMARY KEY,
    sha1             TEXT,
    immich_asset_id  TEXT,
    status           TEXT NOT NULL,
    attempts         INTEGER DEFAULT 0,
    last_error       TEXT,
    updated_at       INTEGER NOT NULL,
    favorite_synced  INTEGER DEFAULT 0,
    location_synced  INTEGER DEFAULT 0,
    icloud_checksum  TEXT
);
CREATE TABLE IF NOT EXISTS immich_albums (
    album_key        TEXT PRIMARY KEY,
    immich_album_id  TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS immich_album_assets (
    album_key  TEXT NOT NULL,
    record_id  TEXT NOT NULL,
    PRIMARY KEY (album_key, record_id)
);
"""

IMMICH_DONE = ("uploaded", "duplicate")
IMMICH_MAX_ATTEMPTS = 5


def _db_path(account_id):
    return os.path.join(config_manager.get_account_dir(account_id), DB_NAME)


def _connect(account_id):
    path = _db_path(account_id)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    # timeout: wait up to 30s if another process holds the write lock.
    # WAL: lets readers (status handlers) proceed while a writer (sync)
    # is active, eliminating most "database is locked" errors.
    conn = sqlite3.connect(path, timeout=30.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA synchronous=NORMAL")
    conn.executescript(_CREATE_SQL)
    _add_columns(conn)
    return conn


def _add_columns(conn):
    """Columns added after a table was first created (beta databases)."""
    cols = {r[1] for r in conn.execute("PRAGMA table_info(immich_assets)")}
    for col in ("favorite_synced", "location_synced"):
        if col not in cols:
            conn.execute("ALTER TABLE immich_assets ADD COLUMN %s INTEGER DEFAULT 0" % col)
    if "icloud_checksum" not in cols:
        conn.execute("ALTER TABLE immich_assets ADD COLUMN icloud_checksum TEXT")
        # Beta uploads came from exactly these manifest rows
        conn.execute(
            "UPDATE immich_assets SET icloud_checksum = (SELECT s.checksum FROM synced_photos s "
            "WHERE s.record_id = immich_assets.record_id AND s.checksum IS NOT NULL LIMIT 1)")
    conn.commit()


def is_synced(account_id, record_id, album, checksum=None):
    """Check if a photo is already synced (optionally with matching checksum)."""
    conn = _connect(account_id)
    try:
        if checksum:
            row = conn.execute(
                "SELECT 1 FROM synced_photos WHERE record_id=? AND album=? AND checksum=?",
                (record_id, album, checksum)
            ).fetchone()
        else:
            row = conn.execute(
                "SELECT 1 FROM synced_photos WHERE record_id=? AND album=?",
                (record_id, album)
            ).fetchone()
        return row is not None
    finally:
        conn.close()


def mark_synced(account_id, record_id, album, filename, local_path, checksum=None, size=0, created=0):
    """Record a photo as synced.

    Returns True on success, False on DB error. Callers that depend on the
    record actually being persisted (e.g. before deleting a source file)
    must check the return value rather than assuming success.
    """
    try:
        conn = _connect(account_id)
    except sqlite3.Error:
        LOGGER.exception("mark_synced: DB connect failed for %s/%s", account_id, record_id)
        return False
    try:
        try:
            conn.execute(
                """INSERT OR REPLACE INTO synced_photos
                   (record_id, album, filename, local_path, checksum, size, created, synced_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
                (record_id, album, filename, local_path, checksum, size, created, int(time.time()))
            )
            conn.commit()
            return True
        except sqlite3.Error:
            LOGGER.exception("mark_synced: write failed for %s/%s", account_id, record_id)
            return False
    finally:
        conn.close()


def find_any_synced_path(account_id, record_id):
    """Return a local_path for any existing manifest row with this
    record_id (across all albums). Used to short-circuit a re-download
    by hardlinking an already-downloaded copy from Photostream or a
    sibling album. Returns None if no such row exists.
    """
    conn = _connect(account_id)
    try:
        rows = conn.execute(
            "SELECT local_path FROM synced_photos WHERE record_id=?",
            (record_id,)
        ).fetchall()
        for r in rows:
            p = r["local_path"]
            if p and os.path.exists(p):
                return p
        return None
    finally:
        conn.close()


def get_synced_ids(account_id, album):
    """Get set of record_ids already synced for an album."""
    conn = _connect(account_id)
    try:
        rows = conn.execute(
            "SELECT record_id FROM synced_photos WHERE album=?",
            (album,)
        ).fetchall()
        return {r["record_id"] for r in rows}
    finally:
        conn.close()


def get_synced_checksums(account_id, album):
    """Get dict of record_id -> (checksum, local_path) for an album."""
    conn = _connect(account_id)
    try:
        rows = conn.execute(
            "SELECT record_id, checksum, local_path FROM synced_photos WHERE album=?",
            (album,)
        ).fetchall()
        return {r["record_id"]: (r["checksum"], r["local_path"]) for r in rows}
    finally:
        conn.close()


def get_stats(account_id):
    """Get sync statistics for an account."""
    conn = _connect(account_id)
    try:
        total = conn.execute("SELECT COUNT(*) as c FROM synced_photos WHERE " + _NOT_LIVE).fetchone()["c"]
        albums = conn.execute("SELECT COUNT(DISTINCT album) as c FROM synced_photos").fetchone()["c"]
        last = conn.execute("SELECT MAX(synced_at) as t FROM synced_photos").fetchone()["t"]
        total_size = conn.execute("SELECT SUM(size) as s FROM synced_photos").fetchone()["s"] or 0
        return {
            "total_synced": total,
            "albums_synced": albums,
            "last_sync": last or 0,
            "total_size": total_size,
        }
    finally:
        conn.close()


def count_unique_records(account_id):
    """Count distinct photos (record_ids) across all albums for an account."""
    conn = _connect(account_id)
    try:
        row = conn.execute("SELECT COUNT(DISTINCT record_id) as c FROM synced_photos WHERE " + _NOT_LIVE).fetchone()
        return row["c"] if row else 0
    finally:
        conn.close()


def remove_album(account_id, album):
    """Remove all sync records for an album."""
    conn = _connect(account_id)
    try:
        conn.execute("DELETE FROM synced_photos WHERE album=?", (album,))
        conn.commit()
    finally:
        conn.close()


def rename_album(account_id, old, new):
    """Move an album's sync records to a new album key, unless the new key
    already has records. Returns the number of moved rows."""
    conn = _connect(account_id)
    try:
        if conn.execute("SELECT 1 FROM synced_photos WHERE album=? LIMIT 1",
                        (new,)).fetchone():
            return 0
        cur = conn.execute("UPDATE synced_photos SET album=? WHERE album=?",
                           (new, old))
        conn.commit()
        return cur.rowcount
    finally:
        conn.close()


def all_rows(account_id):
    """Return all synced rows for an account, ordered so duplicate inodes
    (hardlinks) are seen in a stable order. local_path sort groups paths
    under the same root and keeps Photostream before Albums alphabetically.
    """
    conn = _connect(account_id)
    try:
        rows = conn.execute(
            "SELECT record_id, album, filename, local_path, size FROM synced_photos "
            "ORDER BY local_path"
        ).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


def update_path(account_id, record_id, album, new_path):
    """Update local_path for a specific synced row."""
    conn = _connect(account_id)
    try:
        conn.execute(
            "UPDATE synced_photos SET local_path=? WHERE record_id=? AND album=?",
            (new_path, record_id, album)
        )
        conn.commit()
    finally:
        conn.close()


def clear_all(account_id):
    """Remove all sync records for an account (e.g. when target_dir changes)."""
    conn = _connect(account_id)
    try:
        conn.execute("DELETE FROM synced_photos")
        conn.commit()
    finally:
        conn.close()


# --- Immich upload state ---

def immich_pending(account_id, album):
    """Rows of an album whose file is not (yet) in Immich.

    Live Photo videos ("<id>#live") come first so the still image can be
    linked to an already uploaded video.
    """
    conn = _connect(account_id)
    try:
        rows = conn.execute(
            "SELECT s.record_id, s.filename, s.local_path, s.created, s.checksum "
            "FROM synced_photos s LEFT JOIN immich_assets i ON i.record_id = s.record_id "
            "WHERE s.album = ? AND (i.record_id IS NULL OR "
            "(i.status = 'error' AND i.attempts < ?) OR "
            # edited in iCloud after the upload: new file, new asset
            "(i.status IN ('uploaded', 'duplicate') AND s.checksum IS NOT NULL "
            "AND i.icloud_checksum IS NOT NULL AND s.checksum != i.icloud_checksum)) "
            "ORDER BY (s.record_id LIKE '%" + LIVE_SUFFIX + "') DESC, s.record_id",
            (album, IMMICH_MAX_ATTEMPTS)
        ).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


def immich_asset_ids(account_id, record_ids):
    """record_id -> Immich asset id for records already in Immich."""
    if not record_ids:
        return {}
    conn = _connect(account_id)
    try:
        out = {}
        ids = list(record_ids)
        for i in range(0, len(ids), 500):
            chunk = ids[i:i + 500]
            rows = conn.execute(
                "SELECT record_id, immich_asset_id FROM immich_assets "
                "WHERE status IN ('uploaded', 'duplicate') AND record_id IN (%s)"
                % ",".join("?" * len(chunk)), chunk
            ).fetchall()
            out.update({r["record_id"]: r["immich_asset_id"] for r in rows})
        return out
    finally:
        conn.close()


def immich_mark(account_id, record_id, status, sha1=None, asset_id=None, error=None,
                icloud_checksum=None):
    """Store the Immich outcome of one record; errors count attempts."""
    conn = _connect(account_id)
    try:
        old = conn.execute("SELECT immich_asset_id FROM immich_assets WHERE record_id=?",
                           (record_id,)).fetchone()
        if old and asset_id and old["immich_asset_id"] and old["immich_asset_id"] != asset_id:
            # The photo was re-uploaded (edited in iCloud): the new asset
            # has to be added to its albums again
            conn.execute("DELETE FROM immich_album_assets WHERE record_id=?", (record_id,))
        conn.execute(
            "INSERT INTO immich_assets (record_id, sha1, immich_asset_id, status, attempts, "
            "last_error, updated_at, icloud_checksum) VALUES (?, ?, ?, ?, ?, ?, ?, ?) "
            "ON CONFLICT(record_id) DO UPDATE SET "
            "sha1 = COALESCE(excluded.sha1, sha1), "
            "immich_asset_id = COALESCE(excluded.immich_asset_id, immich_asset_id), "
            "icloud_checksum = COALESCE(excluded.icloud_checksum, icloud_checksum), "
            "status = excluded.status, "
            "attempts = CASE WHEN excluded.status = 'error' THEN attempts + 1 ELSE attempts END, "
            "last_error = excluded.last_error, updated_at = excluded.updated_at",
            (record_id, sha1, asset_id, status, 1 if status == "error" else 0,
             error, int(time.time()), icloud_checksum)
        )
        conn.commit()
    finally:
        conn.close()


def immich_album_id(account_id, album_key):
    conn = _connect(account_id)
    try:
        row = conn.execute("SELECT immich_album_id FROM immich_albums WHERE album_key=?",
                           (album_key,)).fetchone()
        return row["immich_album_id"] if row else None
    finally:
        conn.close()


def immich_set_album_id(account_id, album_key, immich_album_id):
    conn = _connect(account_id)
    try:
        conn.execute("INSERT OR REPLACE INTO immich_albums (album_key, immich_album_id) VALUES (?, ?)",
                     (album_key, immich_album_id))
        conn.commit()
    finally:
        conn.close()


def immich_album_missing(account_id, album_key):
    """(record_id, asset_id) of an album's uploaded records not yet added
    to its Immich album."""
    conn = _connect(account_id)
    try:
        rows = conn.execute(
            "SELECT s.record_id, i.immich_asset_id FROM synced_photos s "
            "JOIN immich_assets i ON i.record_id = s.record_id "
            "LEFT JOIN immich_album_assets a ON a.album_key = s.album AND a.record_id = s.record_id "
            "WHERE s.album = ? AND i.status IN ('uploaded', 'duplicate') "
            "AND i.immich_asset_id IS NOT NULL AND a.record_id IS NULL",
            (album_key,)
        ).fetchall()
        return [(r["record_id"], r["immich_asset_id"]) for r in rows]
    finally:
        conn.close()


def immich_mark_in_album(account_id, album_key, record_ids):
    conn = _connect(account_id)
    try:
        conn.executemany("INSERT OR IGNORE INTO immich_album_assets (album_key, record_id) VALUES (?, ?)",
                         [(album_key, r) for r in record_ids])
        conn.commit()
    finally:
        conn.close()


def immich_failed(account_id):
    """Records that gave up after IMMICH_MAX_ATTEMPTS."""
    conn = _connect(account_id)
    try:
        rows = conn.execute(
            "SELECT i.record_id, i.last_error, i.attempts, s.filename, s.local_path "
            "FROM immich_assets i LEFT JOIN synced_photos s ON s.record_id = i.record_id "
            "WHERE i.status = 'error' AND i.attempts >= ? GROUP BY i.record_id",
            (IMMICH_MAX_ATTEMPTS,)
        ).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


def immich_retry_failed(account_id):
    """Give records that exhausted their attempts a fresh start."""
    conn = _connect(account_id)
    try:
        cur = conn.execute("UPDATE immich_assets SET attempts = 0 WHERE status = 'error'")
        conn.commit()
        return cur.rowcount
    finally:
        conn.close()


def immich_extras_todo(account_id, record_ids):
    """For records in Immich: {record_id: (asset_id, favorite_synced, location_synced)}"""
    if not record_ids:
        return {}
    conn = _connect(account_id)
    try:
        out = {}
        ids = list(record_ids)
        for i in range(0, len(ids), 500):
            chunk = ids[i:i + 500]
            rows = conn.execute(
                "SELECT record_id, immich_asset_id, favorite_synced, location_synced "
                "FROM immich_assets WHERE status IN ('uploaded', 'duplicate') "
                "AND immich_asset_id IS NOT NULL AND record_id IN (%s)"
                % ",".join("?" * len(chunk)), chunk
            ).fetchall()
            out.update({r["record_id"]: (r["immich_asset_id"], r["favorite_synced"],
                                         r["location_synced"]) for r in rows})
        return out
    finally:
        conn.close()


def immich_mark_flag(account_id, record_ids, flag):
    """Set favorite_synced or location_synced for records."""
    if flag not in ("favorite_synced", "location_synced"):
        raise ValueError(flag)
    conn = _connect(account_id)
    try:
        conn.executemany("UPDATE immich_assets SET %s = 1 WHERE record_id = ?" % flag,
                         [(r,) for r in record_ids])
        conn.commit()
    finally:
        conn.close()


def immich_done(account_id):
    """record_id -> iCloud checksum of every record that is in Immich.

    With the local copy deleted after upload, this — not the file — tells
    the sync that a photo needs no download.
    """
    conn = _connect(account_id)
    try:
        rows = conn.execute(
            "SELECT record_id, icloud_checksum FROM immich_assets "
            "WHERE status IN ('uploaded', 'duplicate') AND immich_asset_id IS NOT NULL "
            "AND icloud_checksum IS NOT NULL").fetchall()
        return {r["record_id"]: r["icloud_checksum"] for r in rows}
    finally:
        conn.close()


def immich_cleanup_candidates(account_id, album):
    """record_id -> [local paths] of the album's records whose current
    version is in Immich, with every manifest path of the record (hardlinks
    in other album folders included)."""
    conn = _connect(account_id)
    try:
        done = conn.execute(
            "SELECT DISTINCT s.record_id FROM synced_photos s "
            "JOIN immich_assets i ON i.record_id = s.record_id "
            "WHERE s.album = ? AND i.status IN ('uploaded', 'duplicate') "
            "AND i.immich_asset_id IS NOT NULL AND s.checksum = i.icloud_checksum",
            (album,)).fetchall()
        out = {}
        for r in done:
            paths = conn.execute("SELECT DISTINCT local_path FROM synced_photos WHERE record_id=?",
                                 (r["record_id"],)).fetchall()
            out[r["record_id"]] = [p["local_path"] for p in paths if p["local_path"]]
        return out
    finally:
        conn.close()


def has_record(account_id, record_id):
    conn = _connect(account_id)
    try:
        return conn.execute("SELECT 1 FROM synced_photos WHERE record_id=? LIMIT 1",
                            (record_id,)).fetchone() is not None
    finally:
        conn.close()


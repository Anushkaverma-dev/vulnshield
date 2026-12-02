import sqlite3
from datetime import datetime, timezone

SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    target_url      TEXT    NOT NULL,
    modules         TEXT    NOT NULL DEFAULT '',
    status          TEXT    NOT NULL DEFAULT 'pending'
                    CHECK (status IN ('pending', 'running', 'completed', 'failed', 'cancelled')),
    security_score  INTEGER,
    started_at      TEXT,
    completed_at    TEXT,
    created_at      TEXT    NOT NULL
);

CREATE TABLE IF NOT EXISTS findings (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id         INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    vuln_type       TEXT    NOT NULL,
    severity        TEXT    NOT NULL
                    CHECK (severity IN ('Critical', 'High', 'Medium', 'Low', 'Informational')),
    confidence      TEXT    NOT NULL DEFAULT 'potential'
                    CHECK (confidence IN ('confirmed', 'potential')),
    endpoint        TEXT    NOT NULL,
    description     TEXT    NOT NULL,
    evidence        TEXT,
    recommendation  TEXT,
    detected_at     TEXT    NOT NULL
);

CREATE TABLE IF NOT EXISTS scan_progress (
    scan_id         INTEGER PRIMARY KEY REFERENCES scans(id) ON DELETE CASCADE,
    current_module  TEXT,
    progress        INTEGER NOT NULL DEFAULT 0,
    status          TEXT    NOT NULL DEFAULT 'pending',
    updated_at      TEXT    NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_findings_scan ON findings(scan_id);
"""


def utcnow():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def get_connection(db_path):
    conn = sqlite3.connect(db_path, check_same_thread=False, timeout=10)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA journal_mode = WAL")
    return conn


def init_db(db_path):
    conn = get_connection(db_path)
    try:
        conn.executescript(SCHEMA)
        conn.commit()
    finally:
        conn.close()


if __name__ == "__main__":
    from config import Config

    init_db(Config.DATABASE_PATH)
    print(f"Database initialised at {Config.DATABASE_PATH}")

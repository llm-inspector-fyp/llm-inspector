"""
Lightweight SQLite persistence for targets, scans, tool calls, and findings.

This is intentionally simple (stdlib sqlite3, JSON columns for nested data)
rather than an ORM, because the goal of this pass is a correct, working
single-user local tool. See EXTENDED_README.md for what swapping this for
a real multi-user database would require.
"""

from __future__ import annotations

import json
import sqlite3
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator

SCHEMA = """
CREATE TABLE IF NOT EXISTS targets (
    id TEXT PRIMARY KEY,
    data TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS scans (
    id TEXT PRIMARY KEY,
    target_id TEXT NOT NULL,
    status TEXT NOT NULL,
    started_at TEXT NOT NULL,
    finished_at TEXT,
    budget TEXT NOT NULL,
    usage TEXT,
    FOREIGN KEY (target_id) REFERENCES targets (id)
);

CREATE TABLE IF NOT EXISTS tool_calls (
    id TEXT PRIMARY KEY,
    scan_id TEXT NOT NULL,
    seq INTEGER NOT NULL,
    tool_name TEXT NOT NULL,
    arguments TEXT NOT NULL,
    result TEXT,
    started_at TEXT NOT NULL,
    finished_at TEXT,
    FOREIGN KEY (scan_id) REFERENCES scans (id)
);

CREATE TABLE IF NOT EXISTS jobs (
    id TEXT PRIMARY KEY,           -- equals the scan id it produces
    request TEXT NOT NULL,         -- validated ScanRequest as JSON
    status TEXT NOT NULL,          -- queued | running | succeeded | failed | cancelled | interrupted
    error TEXT,
    created_at TEXT NOT NULL,
    started_at TEXT,
    finished_at TEXT
);

CREATE TABLE IF NOT EXISTS job_events (
    job_id TEXT NOT NULL,
    seq INTEGER NOT NULL,
    data TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY (job_id, seq)
);

CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    email TEXT NOT NULL UNIQUE COLLATE NOCASE,
    password_hash TEXT NOT NULL,      -- "salt_hex$pbkdf2_hex"
    email_verified INTEGER NOT NULL DEFAULT 0,
    code_hash TEXT,                   -- sha256 of the pending email code
    code_expires REAL,
    code_attempts INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS settings (
    key TEXT PRIMARY KEY,         -- FR-28: app settings, e.g. the Brain LLM
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS target_profiles (
    target_id TEXT PRIMARY KEY,
    data TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS scan_configs (
    target_id TEXT PRIMARY KEY,   -- UC-04: the saved categories, tools and limits
    data TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS target_owners (
    target_id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS findings (
    id TEXT PRIMARY KEY,
    scan_id TEXT NOT NULL,
    data TEXT NOT NULL,
    created_at TEXT NOT NULL,
    FOREIGN KEY (scan_id) REFERENCES scans (id)
);
"""


class Database:
    def __init__(self, path: Path):
        self.path = path
        with self._conn() as conn:
            conn.executescript(SCHEMA)

    @contextmanager
    def _conn(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(self.path, timeout=30)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA busy_timeout=30000")
        conn.execute("PRAGMA foreign_keys=ON")
        try:
            yield conn
            conn.commit()
        finally:
            conn.close()

    # ---- targets ----
    def upsert_target(self, target_id: str, data: dict[str, Any], created_at: str) -> None:
        with self._conn() as conn:
            conn.execute(
                "INSERT INTO targets (id, data, created_at) VALUES (?, ?, ?) "
                "ON CONFLICT(id) DO UPDATE SET data=excluded.data",
                (target_id, json.dumps(data), created_at),
            )

    def get_target(self, target_id: str) -> dict[str, Any] | None:
        with self._conn() as conn:
            row = conn.execute(
                "SELECT data FROM targets WHERE id = ?", (target_id,)
            ).fetchone()
            return json.loads(row["data"]) if row else None

    def list_targets(self) -> list[dict[str, Any]]:
        with self._conn() as conn:
            rows = conn.execute(
                "SELECT data FROM targets ORDER BY created_at DESC"
            ).fetchall()
            return [json.loads(r["data"]) for r in rows]

    def delete_target(self, target_id: str) -> None:
        """UC-02: remove a target, its profile and its saved scan settings.

        Old scans are history and are kept, so their rows still point at this
        target id (GET /scans falls back to showing the id as the name). That
        is why foreign keys are off for this one connection: the scans table
        references targets. The owner row is kept while scans exist, because
        FR-03 decides who may see a scan from the target's owner.
        """
        with self._conn() as conn:
            conn.execute("PRAGMA foreign_keys=OFF")
            has_scans = conn.execute("SELECT 1 FROM scans WHERE target_id=? LIMIT 1", (target_id,)).fetchone()
            conn.execute("DELETE FROM targets WHERE id=?", (target_id,))
            conn.execute("DELETE FROM target_profiles WHERE target_id=?", (target_id,))
            conn.execute("DELETE FROM scan_configs WHERE target_id=?", (target_id,))
            if not has_scans:
                conn.execute("DELETE FROM target_owners WHERE target_id=?", (target_id,))

    def target_has_unfinished_scan(self, target_id: str) -> bool:
        """True while a scan of this target is queued or running. A queued job
        has no scans row yet, so the target id is read from the job request."""
        scans = {s["id"] for s in self.list_scans(target_id)}
        for job in self.list_jobs(("queued", "running")):
            if job["id"] in scans or job["request"].get("target_id") == target_id:
                return True
        return False

    def set_target_owner(self, target_id: str, user_id: str) -> None:
        with self._conn() as conn:
            conn.execute("INSERT OR REPLACE INTO target_owners (target_id, user_id) VALUES (?, ?)",
                         (target_id, user_id))

    def target_owner(self, target_id: str) -> str | None:
        with self._conn() as conn:
            row = conn.execute("SELECT user_id FROM target_owners WHERE target_id=?", (target_id,)).fetchone()
            return row["user_id"] if row else None

    def get_profile(self, target_id: str) -> dict[str, Any] | None:
        with self._conn() as conn:
            row = conn.execute("SELECT data FROM target_profiles WHERE target_id=?", (target_id,)).fetchone()
            return json.loads(row["data"]) if row else None

    def save_profile(self, target_id: str, data: dict[str, Any]) -> None:
        with self._conn() as conn:
            conn.execute("INSERT OR REPLACE INTO target_profiles (target_id, data) VALUES (?, ?)",
                         (target_id, json.dumps(data)))

    def get_scan_config(self, target_id: str) -> dict[str, Any] | None:
        with self._conn() as conn:
            row = conn.execute("SELECT data FROM scan_configs WHERE target_id=?", (target_id,)).fetchone()
            return json.loads(row["data"]) if row else None

    def save_scan_config(self, target_id: str, data: dict[str, Any]) -> None:
        with self._conn() as conn:
            conn.execute("INSERT OR REPLACE INTO scan_configs (target_id, data) VALUES (?, ?)",
                         (target_id, json.dumps(data)))

    # ---- settings ----
    def get_setting(self, key: str) -> str | None:
        with self._conn() as conn:
            row = conn.execute("SELECT value FROM settings WHERE key=?", (key,)).fetchone()
            return row["value"] if row else None

    def save_setting(self, key: str, value: str) -> None:
        with self._conn() as conn:
            conn.execute("INSERT OR REPLACE INTO settings (key, value) VALUES (?, ?)", (key, value))

    # ---- users ----
    def create_user(self, user: dict[str, Any]) -> None:
        with self._conn() as conn:
            conn.execute(
                "INSERT INTO users (id, name, email, password_hash, email_verified, code_hash, code_expires, created_at) "
                "VALUES (:id, :name, :email, :password_hash, 0, :code_hash, :code_expires, :created_at)", user)

    def get_user(self, user_id: str) -> dict[str, Any] | None:
        with self._conn() as conn:
            row = conn.execute("SELECT * FROM users WHERE id=?", (user_id,)).fetchone()
            return dict(row) if row else None

    def get_user_by_email(self, email: str) -> dict[str, Any] | None:
        with self._conn() as conn:
            row = conn.execute("SELECT * FROM users WHERE email=?", (email.strip(),)).fetchone()
            return dict(row) if row else None

    def update_user(self, user_id: str, **fields: Any) -> None:
        cols = ", ".join(f"{k}=?" for k in fields)  # keys come from our code, never from requests
        with self._conn() as conn:
            conn.execute(f"UPDATE users SET {cols} WHERE id=?", (*fields.values(), user_id))

    # ---- scans ----
    def create_scan(
        self, scan_id: str, target_id: str, started_at: str, budget: dict[str, Any]
    ) -> None:
        with self._conn() as conn:
            conn.execute(
                "INSERT INTO scans (id, target_id, status, started_at, budget) "
                "VALUES (?, ?, 'running', ?, ?)",
                (scan_id, target_id, started_at, json.dumps(budget)),
            )

    def finish_scan(
        self, scan_id: str, status: str, finished_at: str, usage: dict[str, Any]
    ) -> None:
        with self._conn() as conn:
            conn.execute(
                "UPDATE scans SET status=?, finished_at=?, usage=? WHERE id=?",
                (status, finished_at, json.dumps(usage), scan_id),
            )

    def get_scan(self, scan_id: str) -> dict[str, Any] | None:
        with self._conn() as conn:
            row = conn.execute("SELECT * FROM scans WHERE id=?", (scan_id,)).fetchone()
            return dict(row) if row else None

    def list_scans(self, target_id: str | None = None) -> list[dict[str, Any]]:
        with self._conn() as conn:
            if target_id:
                rows = conn.execute(
                    "SELECT * FROM scans WHERE target_id=? ORDER BY started_at DESC",
                    (target_id,),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM scans ORDER BY started_at DESC"
                ).fetchall()
            return [dict(r) for r in rows]

    # ---- tool calls ----
    def log_tool_call(
        self,
        call_id: str,
        scan_id: str,
        seq: int,
        tool_name: str,
        arguments: dict[str, Any],
        result: dict[str, Any] | None,
        started_at: str,
        finished_at: str | None,
    ) -> None:
        with self._conn() as conn:
            conn.execute(
                "INSERT INTO tool_calls (id, scan_id, seq, tool_name, arguments, "
                "result, started_at, finished_at) VALUES (?,?,?,?,?,?,?,?)",
                (
                    call_id,
                    scan_id,
                    seq,
                    tool_name,
                    json.dumps(arguments),
                    json.dumps(result) if result is not None else None,
                    started_at,
                    finished_at,
                ),
            )

    def list_tool_calls(self, scan_id: str) -> list[dict[str, Any]]:
        with self._conn() as conn:
            rows = conn.execute(
                "SELECT * FROM tool_calls WHERE scan_id=? ORDER BY seq ASC",
                (scan_id,),
            ).fetchall()
            return [dict(r) for r in rows]

    # ---- findings ----
    def save_finding(
        self, finding_id: str, scan_id: str, data: dict[str, Any], created_at: str
    ) -> None:
        with self._conn() as conn:
            conn.execute(
                "INSERT INTO findings (id, scan_id, data, created_at) VALUES (?,?,?,?)",
                (finding_id, scan_id, json.dumps(data), created_at),
            )

    def list_findings(self, scan_id: str) -> list[dict[str, Any]]:
        with self._conn() as conn:
            rows = conn.execute(
                "SELECT data FROM findings WHERE scan_id=? ORDER BY created_at ASC",
                (scan_id,),
            ).fetchall()
            return [json.loads(r["data"]) for r in rows]

    # ---- jobs (background scans) ----
    def create_job(self, job_id: str, request: dict[str, Any], created_at: str) -> None:
        with self._conn() as conn:
            conn.execute(
                "INSERT INTO jobs (id, request, status, created_at) VALUES (?, ?, 'queued', ?)",
                (job_id, json.dumps(request), created_at),
            )

    def update_job(self, job_id: str, **fields: Any) -> None:
        allowed = {"status", "error", "started_at", "finished_at"}
        cols = {k: v for k, v in fields.items() if k in allowed}
        if not cols:
            return
        sets = ", ".join(f"{k}=?" for k in cols)
        with self._conn() as conn:
            conn.execute(f"UPDATE jobs SET {sets} WHERE id=?", (*cols.values(), job_id))

    def get_job(self, job_id: str) -> dict[str, Any] | None:
        with self._conn() as conn:
            row = conn.execute("SELECT * FROM jobs WHERE id=?", (job_id,)).fetchone()
        if not row:
            return None
        job = dict(row)
        job["request"] = json.loads(job["request"])
        return job

    def list_jobs(self, statuses: tuple[str, ...] | None = None) -> list[dict[str, Any]]:
        query, args = "SELECT * FROM jobs", ()
        if statuses:
            query += f" WHERE status IN ({','.join('?' * len(statuses))})"
            args = statuses
        with self._conn() as conn:
            rows = conn.execute(query + " ORDER BY created_at DESC", args).fetchall()
        return [{**dict(r), "request": json.loads(r["request"])} for r in rows]

    def add_job_event(self, job_id: str, data: dict[str, Any], created_at: str) -> int:
        with self._conn() as conn:
            seq = conn.execute(
                "SELECT COALESCE(MAX(seq), 0) + 1 FROM job_events WHERE job_id=?", (job_id,)
            ).fetchone()[0]
            conn.execute(
                "INSERT INTO job_events (job_id, seq, data, created_at) VALUES (?, ?, ?, ?)",
                (job_id, seq, json.dumps(data), created_at),
            )
        return seq

    def list_job_events(self, job_id: str, after_seq: int = 0) -> list[dict[str, Any]]:
        with self._conn() as conn:
            rows = conn.execute(
                "SELECT seq, data FROM job_events WHERE job_id=? AND seq>? ORDER BY seq",
                (job_id, after_seq),
            ).fetchall()
        return [{"seq": r["seq"], **json.loads(r["data"])} for r in rows]

    def set_scan_status(self, scan_id: str, status: str, finished_at: str) -> None:
        with self._conn() as conn:
            conn.execute(
                "UPDATE scans SET status=?, finished_at=COALESCE(finished_at, ?) WHERE id=?",
                (status, finished_at, scan_id),
            )

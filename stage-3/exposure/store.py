"""Crash-safe SQLite persistence layer for Stage 2 (WAL + synchronous=FULL)."""

from __future__ import annotations

import os
import sqlite3
import threading
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Iterator

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS meta (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    highest_accepted_day INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS callers (
    caller_id TEXT PRIMARY KEY,
    role TEXT NOT NULL CHECK (role IN ('feed', 'scanner', 'ops', 'team')),
    team_id TEXT UNIQUE,
    current_token TEXT NOT NULL UNIQUE
);

CREATE TABLE IF NOT EXISTS used_tokens (
    token TEXT PRIMARY KEY
);

CREATE TABLE IF NOT EXISTS teams (
    team_id TEXT PRIMARY KEY
);

CREATE TABLE IF NOT EXISTS deployments (
    deployment_id TEXT PRIMARY KEY,
    team_id TEXT NOT NULL REFERENCES teams(team_id),
    criticality INTEGER NOT NULL CHECK (criticality BETWEEN 1 AND 5),
    windows_json TEXT NOT NULL,
    last_scan_day INTEGER
);

CREATE INDEX IF NOT EXISTS idx_deployments_team
    ON deployments (team_id);

CREATE TABLE IF NOT EXISTS releases (
    ecosystem TEXT NOT NULL CHECK (ecosystem IN ('plain', 'wren', 'heron', 'crane')),
    package TEXT NOT NULL,
    canon_key TEXT NOT NULL,
    version TEXT NOT NULL,
    day INTEGER NOT NULL,
    yanked_day INTEGER,
    PRIMARY KEY (ecosystem, package, canon_key)
);

CREATE INDEX IF NOT EXISTS idx_releases_eco_pkg
    ON releases (ecosystem, package);

CREATE TABLE IF NOT EXISTS advisories (
    advisory_id TEXT PRIMARY KEY,
    ecosystem TEXT NOT NULL CHECK (ecosystem IN ('plain', 'wren', 'heron', 'crane')),
    package TEXT NOT NULL,
    ranges_json TEXT NOT NULL,
    severity INTEGER NOT NULL CHECK (severity BETWEEN 0 AND 100),
    likelihood INTEGER NOT NULL CHECK (likelihood BETWEEN 0 AND 1000),
    published_day INTEGER NOT NULL,
    exploited_day INTEGER
);

CREATE INDEX IF NOT EXISTS idx_advisories_eco_pkg
    ON advisories (ecosystem, package);

CREATE TABLE IF NOT EXISTS deployment_packages (
    deployment_id TEXT NOT NULL REFERENCES deployments(deployment_id),
    ecosystem TEXT NOT NULL CHECK (ecosystem IN ('plain', 'wren', 'heron', 'crane')),
    package TEXT NOT NULL,
    version TEXT NOT NULL,
    canon_key TEXT NOT NULL,
    PRIMARY KEY (deployment_id, ecosystem, package)
);

CREATE INDEX IF NOT EXISTS idx_dep_pkg_eco_pkg
    ON deployment_packages (ecosystem, package);

CREATE TABLE IF NOT EXISTS exposures (
    deployment_id TEXT NOT NULL REFERENCES deployments(deployment_id),
    advisory_id TEXT NOT NULL REFERENCES advisories(advisory_id),
    ecosystem TEXT NOT NULL CHECK (ecosystem IN ('plain', 'wren', 'heron', 'crane')),
    package TEXT NOT NULL,
    opened_day INTEGER NOT NULL,
    fix_by TEXT NOT NULL,
    PRIMARY KEY (deployment_id, advisory_id)
);

CREATE INDEX IF NOT EXISTS idx_exposures_advisory
    ON exposures (advisory_id);

CREATE INDEX IF NOT EXISTS idx_exposures_ecosystem
    ON exposures (ecosystem, deployment_id, advisory_id);

CREATE TABLE IF NOT EXISTS freezes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    deployment_id TEXT NOT NULL REFERENCES deployments(deployment_id),
    from_day INTEGER NOT NULL,
    until_day INTEGER NOT NULL,
    day INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_freezes_deployment
    ON freezes (deployment_id);

CREATE TABLE IF NOT EXISTS plans (
    day INTEGER PRIMARY KEY,
    slots INTEGER NOT NULL CHECK (slots BETWEEN 0 AND 1000),
    upgrades_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS idempotency_keys (
    caller_id TEXT NOT NULL REFERENCES callers(caller_id),
    idempotency_key TEXT NOT NULL,
    method TEXT NOT NULL,
    path TEXT NOT NULL,
    request_body TEXT NOT NULL,
    response_status INTEGER NOT NULL,
    response_body TEXT NOT NULL,
    PRIMARY KEY (caller_id, idempotency_key)
);
"""


@dataclass(frozen=True)
class Caller:
    caller_id: str
    role: str
    team_id: str | None


class ExposureStore:
    """Thread-safe, crash-safe SQLite store for Stage 2 Exposure state."""

    def __init__(self, data_dir: str) -> None:
        self.data_dir = os.path.abspath(data_dir)
        os.makedirs(self.data_dir, exist_ok=True)
        self.db_path = os.path.join(self.data_dir, "exposure.db")
        self._write_lock = threading.Lock()
        self._local = threading.local()
        self._init_db()

    def _connect(self, set_wal: bool = False) -> sqlite3.Connection:
        conn = sqlite3.connect(
            self.db_path,
            timeout=30.0,
            isolation_level=None,
            check_same_thread=True,
        )
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout = 15000;")
        if set_wal:
            conn.execute("PRAGMA journal_mode = WAL;")
        conn.execute("PRAGMA synchronous = FULL;")
        conn.execute("PRAGMA foreign_keys = ON;")
        conn.execute("PRAGMA temp_store = MEMORY;")
        return conn

    def _get_conn(self) -> sqlite3.Connection:
        conn: sqlite3.Connection | None = getattr(self._local, "conn", None)
        if conn is None:
            conn = self._connect(set_wal=False)
            self._local.conn = conn
        return conn

    def _init_db(self) -> None:
        with self._write_lock:
            conn = self._connect(set_wal=True)
            try:
                conn.execute("BEGIN IMMEDIATE")
                try:
                    for stmt in SCHEMA_SQL.strip().split(";"):
                        s = stmt.strip()
                        if s:
                            conn.execute(s)
                    conn.execute(
                        "INSERT OR IGNORE INTO meta (id, highest_accepted_day) VALUES (1, 0)"
                    )
                    conn.execute("COMMIT")
                except BaseException:
                    conn.execute("ROLLBACK")
                    raise
            finally:
                conn.close()

    @contextmanager
    def write_transaction(self) -> Iterator[sqlite3.Connection]:
        """Serialized BEGIN IMMEDIATE transaction committed on clean exit."""
        with self._write_lock:
            conn = self._get_conn()
            conn.execute("BEGIN IMMEDIATE")
            try:
                yield conn
                if conn.in_transaction:
                    conn.execute("COMMIT")
            except BaseException:
                if conn.in_transaction:
                    conn.execute("ROLLBACK")
                raise

    @contextmanager
    def read_transaction(self) -> Iterator[sqlite3.Connection]:
        """Consistent read snapshot (non-blocking under WAL)."""
        conn = self._get_conn()
        conn.execute("BEGIN DEFERRED")
        try:
            yield conn
        finally:
            if conn.in_transaction:
                conn.execute("ROLLBACK")

    def close_thread_connection(self) -> None:
        conn: sqlite3.Connection | None = getattr(self._local, "conn", None)
        if conn is not None:
            try:
                conn.close()
            finally:
                self._local.conn = None

    @staticmethod
    def get_caller_by_token(conn: sqlite3.Connection, token: str) -> Caller | None:
        row = conn.execute(
            "SELECT caller_id, role, team_id FROM callers WHERE current_token = ?",
            (token,),
        ).fetchone()
        if row is None:
            return None
        return Caller(
            caller_id=row["caller_id"],
            role=row["role"],
            team_id=row["team_id"],
        )

    @staticmethod
    def get_highest_accepted_day(conn: sqlite3.Connection) -> int:
        row = conn.execute(
            "SELECT highest_accepted_day FROM meta WHERE id = 1"
        ).fetchone()
        return int(row["highest_accepted_day"]) if row is not None else 0

    @staticmethod
    def advance_highest_accepted_day(conn: sqlite3.Connection, day: int) -> None:
        conn.execute(
            "UPDATE meta SET highest_accepted_day = MAX(highest_accepted_day, ?) WHERE id = 1",
            (day,),
        )

    @staticmethod
    def get_idempotency_record(
        conn: sqlite3.Connection, caller_id: str, idempotency_key: str
    ) -> sqlite3.Row | None:
        return conn.execute(
            """
            SELECT method, path, request_body, response_status, response_body
            FROM idempotency_keys
            WHERE caller_id = ? AND idempotency_key = ?
            """,
            (caller_id, idempotency_key),
        ).fetchone()

    @staticmethod
    def save_idempotency_record(
        conn: sqlite3.Connection,
        caller_id: str,
        idempotency_key: str,
        method: str,
        path: str,
        request_body: str,
        response_status: int,
        response_body: str,
    ) -> None:
        conn.execute(
            """
            INSERT INTO idempotency_keys (
                caller_id, idempotency_key, method, path,
                request_body, response_status, response_body
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                caller_id,
                idempotency_key,
                method,
                path,
                request_body,
                response_status,
                response_body,
            ),
        )

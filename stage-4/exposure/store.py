"""Crash-safe SQLite persistence layer for Stage 4 (WAL + synchronous=FULL)."""

from __future__ import annotations

import json
import os
import sqlite3
import threading
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Iterator

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS meta (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    highest_accepted_day INTEGER NOT NULL,
    min_as_of_day INTEGER NOT NULL DEFAULT 0,
    min_known_day INTEGER NOT NULL DEFAULT 0,
    min_scan_day INTEGER NOT NULL DEFAULT 0,
    next_seq INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS day_rise (
    seq INTEGER PRIMARY KEY,
    new_day INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_day_rise_new_day
    ON day_rise (new_day, seq);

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
    seq INTEGER NOT NULL DEFAULT 0,
    yanked_day INTEGER,
    yanked_seq INTEGER,
    requires_json TEXT NOT NULL DEFAULT '[]',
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
    published_seq INTEGER NOT NULL DEFAULT 0,
    exploited_day INTEGER,
    exploited_seq INTEGER,
    exploited_req_day INTEGER,
    amended_day INTEGER,
    withdrawn_day INTEGER
);

CREATE INDEX IF NOT EXISTS idx_advisories_eco_pkg
    ON advisories (ecosystem, package);

CREATE TABLE IF NOT EXISTS advisory_revisions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    advisory_id TEXT NOT NULL REFERENCES advisories(advisory_id),
    kind TEXT NOT NULL CHECK (kind IN ('publish', 'amend', 'withdraw')),
    day INTEGER NOT NULL,
    seq INTEGER NOT NULL DEFAULT 0,
    ranges_json TEXT NOT NULL,
    severity INTEGER NOT NULL CHECK (severity BETWEEN 0 AND 100)
);

CREATE INDEX IF NOT EXISTS idx_advisory_revisions_adv_day_seq
    ON advisory_revisions (advisory_id, day, seq, id);

CREATE INDEX IF NOT EXISTS idx_advisory_revisions_day_seq
    ON advisory_revisions (day, seq, id);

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
    opened_seq INTEGER NOT NULL DEFAULT 0,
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

CREATE TABLE IF NOT EXISTS acceptances (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    deployment_id TEXT NOT NULL REFERENCES deployments(deployment_id),
    advisory_id TEXT NOT NULL REFERENCES advisories(advisory_id),
    from_day INTEGER NOT NULL,
    until_day INTEGER NOT NULL,
    seq INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_acceptances_pair
    ON acceptances (deployment_id, advisory_id, from_day, until_day, seq);

CREATE INDEX IF NOT EXISTS idx_acceptances_days
    ON acceptances (from_day, until_day, seq, deployment_id, advisory_id);

CREATE TABLE IF NOT EXISTS plans (
    day INTEGER PRIMARY KEY,
    slots INTEGER NOT NULL CHECK (slots BETWEEN 0 AND 1000),
    upgrades_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS exposure_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    deployment_id TEXT NOT NULL REFERENCES deployments(deployment_id),
    advisory_id TEXT NOT NULL REFERENCES advisories(advisory_id),
    ecosystem TEXT NOT NULL CHECK (ecosystem IN ('plain', 'wren', 'heron', 'crane')),
    package TEXT NOT NULL,
    opened_day INTEGER NOT NULL,
    opened_seq INTEGER NOT NULL DEFAULT 0,
    closed_day INTEGER,
    closed_seq INTEGER
);

CREATE INDEX IF NOT EXISTS idx_exposure_log_pair
    ON exposure_log (deployment_id, advisory_id, opened_day, opened_seq);

CREATE INDEX IF NOT EXISTS idx_exposure_log_open
    ON exposure_log (deployment_id, advisory_id) WHERE closed_day IS NULL;

CREATE INDEX IF NOT EXISTS idx_exposure_log_days
    ON exposure_log (opened_day, closed_day, deployment_id, advisory_id);

CREATE INDEX IF NOT EXISTS idx_exposure_log_adv
    ON exposure_log (advisory_id, closed_day);

CREATE TABLE IF NOT EXISTS deployment_scans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    deployment_id TEXT NOT NULL REFERENCES deployments(deployment_id),
    day INTEGER NOT NULL,
    seq INTEGER NOT NULL DEFAULT 0,
    packages_json TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_deployment_scans_dep_day_seq
    ON deployment_scans (deployment_id, day, seq, id);

CREATE TABLE IF NOT EXISTS deployment_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    deployment_id TEXT NOT NULL REFERENCES deployments(deployment_id),
    day INTEGER NOT NULL,
    seq INTEGER NOT NULL DEFAULT 0,
    criticality INTEGER NOT NULL,
    windows_json TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_deployment_history_dep_day_seq
    ON deployment_history (deployment_id, day, seq, id);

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


def rebuild_history_from_current_state(conn: sqlite3.Connection) -> None:
    """Rebuild baseline history tables from the current (non-historical) state."""
    conn.execute("DELETE FROM exposure_log")
    conn.execute("DELETE FROM deployment_scans")
    conn.execute("DELETE FROM deployment_history")
    conn.execute("DELETE FROM advisory_revisions")
    conn.execute(
        "INSERT INTO deployment_history (deployment_id, day, seq, criticality, windows_json) "
        "SELECT deployment_id, 0, 0, criticality, windows_json FROM deployments "
        "ORDER BY deployment_id"
    )
    conn.execute(
        "INSERT INTO advisory_revisions (advisory_id, kind, day, seq, ranges_json, severity) "
        "SELECT advisory_id, 'publish', published_day, published_seq, ranges_json, severity "
        "FROM advisories ORDER BY advisory_id"
    )
    conn.execute(
        "INSERT INTO exposure_log "
        "(deployment_id, advisory_id, ecosystem, package, opened_day, opened_seq, closed_day, closed_seq) "
        "SELECT deployment_id, advisory_id, ecosystem, package, opened_day, opened_seq, NULL, NULL "
        "FROM exposures ORDER BY deployment_id, advisory_id"
    )
    deps = conn.execute(
        "SELECT deployment_id, last_scan_day FROM deployments "
        "WHERE last_scan_day IS NOT NULL ORDER BY deployment_id"
    ).fetchall()
    for dep in deps:
        pkgs = conn.execute(
            "SELECT ecosystem, package, version, canon_key FROM deployment_packages "
            "WHERE deployment_id = ? ORDER BY ecosystem, package",
            (dep["deployment_id"],),
        ).fetchall()
        conn.execute(
            "INSERT INTO deployment_scans (deployment_id, day, seq, packages_json) "
            "VALUES (?, ?, 0, ?)",
            (
                dep["deployment_id"],
                int(dep["last_scan_day"]),
                json.dumps(
                    [
                        [r["ecosystem"], r["package"], r["version"], r["canon_key"]]
                        for r in pkgs
                    ],
                    separators=(",", ":"),
                    ensure_ascii=False,
                ),
            ),
        )


def rebuild_history_if_missing(conn: sqlite3.Connection) -> None:
    """Backfill history for a database that predates the history tables."""
    has_deps = conn.execute("SELECT 1 FROM deployments LIMIT 1").fetchone()
    if has_deps is None:
        return
    has_hist = conn.execute("SELECT 1 FROM deployment_history LIMIT 1").fetchone()
    if has_hist is None:
        rebuild_history_from_current_state(conn)


@dataclass(frozen=True)
class Caller:
    caller_id: str
    role: str
    team_id: str | None


class ExposureStore:
    """Thread-safe, crash-safe SQLite store for Stage 4 Exposure state."""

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
                        "CREATE INDEX IF NOT EXISTS idx_releases_has_req "
                        "ON releases (day) WHERE requires_json != '[]'"
                    )
                    conn.execute(
                        "INSERT OR IGNORE INTO meta "
                        "(id, highest_accepted_day, min_as_of_day, min_known_day, min_scan_day, next_seq) "
                        "VALUES (1, 0, 0, 0, 0, 0)"
                    )
                    rebuild_history_if_missing(conn)
                    conn.execute("COMMIT")
                except BaseException:
                    conn.execute("ROLLBACK")
                    raise
            finally:
                conn.close()

    @contextmanager
    def write_transaction(self) -> Iterator[sqlite3.Connection]:
        """Serialized BEGIN IMMEDIATE transaction committed on clean exit."""
        conn = self._get_conn()
        with self._write_lock:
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
    def get_meta(conn: sqlite3.Connection) -> tuple[int, int, int, int, int]:
        row = conn.execute(
            "SELECT highest_accepted_day, min_as_of_day, min_known_day, min_scan_day, next_seq "
            "FROM meta WHERE id = 1"
        ).fetchone()
        if row is None:
            return 0, 0, 0, 0, 0
        return (
            int(row["highest_accepted_day"]),
            int(row["min_as_of_day"]),
            int(row["min_known_day"]),
            int(row["min_scan_day"]),
            int(row["next_seq"]),
        )

    @staticmethod
    def get_highest_accepted_day(conn: sqlite3.Connection) -> int:
        row = conn.execute(
            "SELECT highest_accepted_day FROM meta WHERE id = 1"
        ).fetchone()
        return int(row["highest_accepted_day"]) if row is not None else 0

    @staticmethod
    def get_min_as_of_day(conn: sqlite3.Connection) -> int:
        row = conn.execute(
            "SELECT min_as_of_day FROM meta WHERE id = 1"
        ).fetchone()
        return int(row["min_as_of_day"]) if row is not None else 0

    @staticmethod
    def get_min_scan_day(conn: sqlite3.Connection) -> int:
        row = conn.execute(
            "SELECT min_scan_day FROM meta WHERE id = 1"
        ).fetchone()
        return int(row["min_scan_day"]) if row is not None else 0

    @staticmethod
    def commit_accepted_meta(
        conn: sqlite3.Connection, day: int, seq: int, prev_highest_day: int
    ) -> None:
        """Advance next_seq, and record day_rise if day > prev_highest_day."""
        if day > prev_highest_day:
            conn.execute(
                "UPDATE meta SET highest_accepted_day = ?, next_seq = ? WHERE id = 1",
                (day, seq),
            )
            conn.execute(
                "INSERT INTO day_rise (seq, new_day) VALUES (?, ?)",
                (seq, day),
            )
        else:
            conn.execute(
                "UPDATE meta SET next_seq = ? WHERE id = 1",
                (seq,),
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

"""Stage 3 read side: `requires` graph (`via`) and end-of-day views (`as_of`).

History is durable and sequence ordered in SQLite:

* ``exposure_log``       every exposure ever opened, with ``closed_day`` once closed;
* ``deployment_scans``   every accepted scan (its day and the packages it reported);
* ``deployment_history`` the criticality/windows a deployment had from each change;
* ``releases.day`` / ``requires_json`` and ``advisories.exploited_day`` carry their own day.

Accepted days never decrease, so "after every accepted request whose day is at most
``as_of``" is exactly the rows whose day is at most ``as_of``.
"""

from __future__ import annotations

import json
import sqlite3
from typing import Any

# (ecosystem, package) -> (version text, canonical key)
Running = dict[tuple[str, str], tuple[str, str]]
# (ecosystem, package, canonical key) -> names of the packages the release requires
RequiresMap = dict[tuple[str, str, str], list[str]]


def load_requires_map(conn: sqlite3.Connection, as_of: int | None) -> RequiresMap:
    """Requirements of every release that lists any (only releases with day <= as_of)."""
    sql = (
        "SELECT ecosystem, package, canon_key, requires_json FROM releases "
        "WHERE requires_json != '[]'"
    )
    params: tuple[Any, ...] = ()
    if as_of is not None:
        sql += " AND day <= ?"
        params = (as_of,)
    result: RequiresMap = {}
    for row in conn.execute(sql, params):
        names = [item["package"] for item in json.loads(row["requires_json"])]
        if names:
            result[(row["ecosystem"], row["package"], row["canon_key"])] = names
    return result


def compute_via(
    running: Running, requires_map: RequiresMap
) -> dict[tuple[str, str], list[str]]:
    """`via` for every running package: top-level packages that reach it.

    A package requires another when the release of the version the deployment runs
    lists it, whether or not the requirement holds; only packages the deployment runs
    are nodes. Reachability stays inside one ecosystem.
    """
    by_eco: dict[str, dict[str, str]] = {}
    for (eco, pkg), (_text, canon) in running.items():
        by_eco.setdefault(eco, {})[pkg] = canon

    result: dict[tuple[str, str], list[str]] = {}
    for eco, pkgs in by_eco.items():
        edges: dict[str, list[str]] = {}
        required: set[str] = set()
        for pkg, canon in pkgs.items():
            targets = [
                name
                for name in requires_map.get((eco, pkg, canon), ())
                if name != pkg and name in pkgs
            ]
            edges[pkg] = targets
            required.update(targets)
        via: dict[str, set[str]] = {pkg: set() for pkg in pkgs}
        for top in pkgs:
            if top in required:
                continue
            stack = [top]
            seen = {top}
            while stack:
                node = stack.pop()
                via[node].add(top)
                for nxt in edges[node]:
                    if nxt not in seen:
                        seen.add(nxt)
                        stack.append(nxt)
        for pkg in pkgs:
            result[(eco, pkg)] = sorted(via[pkg])
    return result


def live_running_batch(
    conn: sqlite3.Connection, deployment_ids: list[str]
) -> dict[str, Running]:
    result: dict[str, Running] = {dep_id: {} for dep_id in deployment_ids}
    for offset in range(0, len(deployment_ids), 500):
        chunk = deployment_ids[offset : offset + 500]
        placeholders = ",".join("?" for _ in chunk)
        rows = conn.execute(
            f"SELECT deployment_id, ecosystem, package, version, canon_key "
            f"FROM deployment_packages WHERE deployment_id IN ({placeholders})",
            chunk,
        ).fetchall()
        for r in rows:
            result[r["deployment_id"]][(r["ecosystem"], r["package"])] = (
                r["version"],
                r["canon_key"],
            )
    return result


def scan_at(
    conn: sqlite3.Connection, deployment_id: str, as_of: int
) -> tuple[int, list[list[str]]] | None:
    """Latest scan with day <= as_of: (day, [[eco, pkg, version, canon_key], ...])."""
    row = conn.execute(
        "SELECT day, packages_json FROM deployment_scans "
        "WHERE deployment_id = ? AND day <= ? ORDER BY day DESC, id DESC LIMIT 1",
        (deployment_id, as_of),
    ).fetchone()
    if row is None:
        return None
    return int(row["day"]), json.loads(row["packages_json"])


def running_at(conn: sqlite3.Connection, deployment_id: str, as_of: int | None) -> Running:
    if as_of is None:
        return live_running_batch(conn, [deployment_id])[deployment_id]
    scan = scan_at(conn, deployment_id, as_of)
    if scan is None:
        return {}
    return {(p[0], p[1]): (p[2], p[3]) for p in scan[1]}


def via_for_deployments(
    conn: sqlite3.Connection,
    deployment_ids: list[str],
    as_of: int | None,
) -> tuple[dict[str, Running], dict[str, dict[tuple[str, str], list[str]]]]:
    """Running packages and `via` per deployment, as of the end of `as_of` (or now)."""
    if not deployment_ids:
        return {}, {}
    requires_map = load_requires_map(conn, as_of)
    if as_of is None:
        running_by_dep = live_running_batch(conn, deployment_ids)
    else:
        running_by_dep = {
            dep_id: running_at(conn, dep_id, as_of) for dep_id in deployment_ids
        }
    via_by_dep = {
        dep_id: compute_via(running, requires_map)
        for dep_id, running in running_by_dep.items()
    }
    return running_by_dep, via_by_dep


def exposure_dict(
    row: sqlite3.Row,
    version: str,
    via: list[str],
    as_of_day: int,
) -> dict[str, Any]:
    fix_by = int(row["fix_by"])
    exploited_day = row["exploited_day"]
    return {
        "deployment_id": row["deployment_id"],
        "advisory_id": row["advisory_id"],
        "ecosystem": row["ecosystem"],
        "package": row["package"],
        "version": version,
        "via": via,
        "opened_day": int(row["opened_day"]),
        "fix_by": fix_by,
        "exploited": exploited_day is not None and int(exploited_day) <= as_of_day,
        "overdue": as_of_day > fix_by,
    }


def criticality_map_at(conn: sqlite3.Connection, as_of: int) -> dict[str, int]:
    """Criticality each deployment had at the end of `as_of` (change history)."""
    result: dict[str, int] = {}
    for row in conn.execute(
        "SELECT deployment_id, criticality FROM deployment_history "
        "WHERE day <= ? ORDER BY day ASC, id ASC",
        (as_of,),
    ):
        result[row["deployment_id"]] = int(row["criticality"])
    return result


def summary_as_of(conn: sqlite3.Connection, d: int) -> dict[str, int]:
    """Counts and risk of the exposures open at the end of day `d` (exact integers)."""
    d_str = str(d)
    d_len = len(d_str)
    # fix_by is stored as text (it may exceed 64 bits): compare by length, then text.
    overdue_sql = "(? > LENGTH(l.fix_by) OR (? = LENGTH(l.fix_by) AND ? > l.fix_by))"
    rows = conn.execute(
        f"""
        SELECT
            l.deployment_id AS deployment_id,
            COUNT(*) AS n,
            COALESCE(SUM(CASE WHEN {overdue_sql} THEN 1 ELSE 0 END), 0) AS overdue,
            COALESCE(SUM(CASE WHEN a.exploited_day IS NOT NULL
                              AND a.exploited_day <= ? THEN 1 ELSE 0 END), 0) AS exploited,
            COALESCE(SUM(
                a.severity
                * (CASE WHEN a.exploited_day IS NOT NULL AND a.exploited_day <= ?
                        THEN 10 ELSE 1 END)
                * (CASE WHEN {overdue_sql} THEN 5 ELSE 1 END)
            ), 0) AS weight
        FROM exposure_log l
        JOIN advisories a ON a.advisory_id = l.advisory_id
        WHERE l.opened_day <= ? AND (l.closed_day IS NULL OR l.closed_day > ?)
        GROUP BY l.deployment_id
        """,
        (d_len, d_len, d_str, d, d, d_len, d_len, d_str, d, d),
    ).fetchall()
    crit = criticality_map_at(conn, d)
    open_n = overdue = exploited = risk = 0
    for r in rows:
        open_n += int(r["n"])
        overdue += int(r["overdue"])
        exploited += int(r["exploited"])
        risk += crit[r["deployment_id"]] * int(r["weight"])
    return {
        "day": d,
        "open_exposures": open_n,
        "overdue": overdue,
        "exploited_open": exploited,
        "risk": risk,
    }


def deployment_as_of(
    conn: sqlite3.Connection, deployment_id: str, as_of: int
) -> dict[str, Any]:
    dep = conn.execute(
        "SELECT team_id FROM deployments WHERE deployment_id = ?", (deployment_id,)
    ).fetchone()
    assert dep is not None
    hist = conn.execute(
        "SELECT criticality, windows_json FROM deployment_history "
        "WHERE deployment_id = ? AND day <= ? ORDER BY day DESC, id DESC LIMIT 1",
        (deployment_id, as_of),
    ).fetchone()
    assert hist is not None
    scan = scan_at(conn, deployment_id, as_of)
    packages: list[dict[str, str]] = []
    last_scan_day: int | None = None
    if scan is not None:
        last_scan_day = scan[0]
        packages = [
            {"ecosystem": p[0], "package": p[1], "version": p[2]}
            for p in sorted(scan[1], key=lambda p: (p[0], p[1]))
        ]
    return {
        "deployment_id": deployment_id,
        "team_id": dep["team_id"],
        "criticality": int(hist["criticality"]),
        "windows": json.loads(hist["windows_json"]),
        "packages": packages,
        "last_scan_day": last_scan_day,
    }

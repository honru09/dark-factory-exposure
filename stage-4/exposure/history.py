"""Stage 4 temporal engine: (day, seq) timeline replay, dynamic fix_by, `via`, and `as_of` reads.

History is durable and moment-ordered by (day, seq) in SQLite:

* ``exposure_log``       every exposure interval with (opened_day, opened_seq) and (closed_day, closed_seq);
* ``deployment_scans``   every accepted scan with (day, seq) and its packages;
* ``deployment_history`` every deployment change with (day, seq) and criticality/windows;
* ``advisory_revisions`` publish, amend, and withdraw events with (day, seq), ranges, and severity;
* ``releases``           carries day, seq, and requires_json;
* ``advisories``         carries current ranges/severity, published_day/seq, exploited_day/seq/req_day,
                         amended_day, and withdrawn_day.
"""

from __future__ import annotations

import functools
import json
import sqlite3
from typing import Any

from .validation import parse_stored_ranges, sla_days_for_severity
from .versions import ParsedVersion, parse_version, version_in_ranges

# (ecosystem, package) -> (version text, canonical key)
Running = dict[tuple[str, str], tuple[str, str]]
# (ecosystem, package, canonical key) -> names of the packages the release requires
RequiresMap = dict[tuple[str, str, str], tuple[str, ...]]


@functools.lru_cache(maxsize=8192)
def _decode_requires_names(requires_json: str) -> tuple[str, ...]:
    return tuple(item["package"] for item in json.loads(requires_json))


def load_requires_map(conn: sqlite3.Connection) -> RequiresMap:
    """Requirements of every release that lists any.

    Release `requires` is immutable by (ecosystem, package, canon_key), and
    `compute_via` only inspects packages present in `running`, so late scans
    referencing later-dated releases resolve their full `via` graph on earlier
    `as_of` days.
    """
    sql = (
        "SELECT ecosystem, package, canon_key, requires_json FROM releases "
        "WHERE requires_json != '[]'"
    )
    cur = conn.cursor()
    cur.row_factory = None
    result: RequiresMap = {}
    for eco, pkg, ck, req_json in cur.execute(sql):
        names = _decode_requires_names(req_json)
        if names:
            result[(eco, pkg, ck)] = names
    return result


def compute_via(
    running: Running, requires_map: RequiresMap
) -> dict[tuple[str, str], list[str]]:
    """`via` for every running package: top-level packages that reach it."""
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
    cur = conn.cursor()
    cur.row_factory = None
    for offset in range(0, len(deployment_ids), 500):
        chunk = deployment_ids[offset : offset + 500]
        placeholders = ",".join("?" for _ in chunk)
        rows = cur.execute(
            f"SELECT deployment_id, ecosystem, package, version, canon_key "
            f"FROM deployment_packages WHERE deployment_id IN ({placeholders})",
            chunk,
        ).fetchall()
        for dep_id, eco, pkg, ver, ck in rows:
            result[dep_id][(eco, pkg)] = (ver, ck)
    return result


def scan_at(
    conn: sqlite3.Connection, deployment_id: str, as_of: int
) -> tuple[int, list[list[str]]] | None:
    """Latest scan with day <= as_of in (day, seq) order: (day, [[eco, pkg, version, ck], ...])."""
    cur = conn.cursor()
    cur.row_factory = None
    row = cur.execute(
        "SELECT day, packages_json FROM deployment_scans "
        "WHERE deployment_id = ? AND day <= ? "
        "ORDER BY day DESC, seq DESC, id DESC LIMIT 1",
        (deployment_id, as_of),
    ).fetchone()
    if row is None:
        return None
    return int(row[0]), json.loads(row[1])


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
    requires_map = load_requires_map(conn)
    if as_of is None:
        running_by_dep = live_running_batch(conn, deployment_ids)
    else:
        cur = conn.cursor()
        cur.row_factory = None
        running_by_dep = {}
        for dep_id in deployment_ids:
            row = cur.execute(
                "SELECT packages_json FROM deployment_scans "
                "WHERE deployment_id = ? AND day <= ? "
                "ORDER BY day DESC, seq DESC, id DESC LIMIT 1",
                (dep_id, as_of),
            ).fetchone()
            if row is None:
                running_by_dep[dep_id] = {}
            else:
                running_by_dep[dep_id] = {
                    (p[0], p[1]): (p[2], p[3]) for p in json.loads(row[0])
                }
    via_by_dep = {
        dep_id: compute_via(running, requires_map)
        for dep_id, running in running_by_dep.items()
    }
    return running_by_dep, via_by_dep


def advisory_severity_at_batch(
    conn: sqlite3.Connection, advisory_ids: list[str], as_of: int
) -> dict[str, int]:
    """Severity of each listed advisory at the end of `as_of`."""
    if not advisory_ids:
        return {}
    cur = conn.cursor()
    cur.row_factory = None
    result: dict[str, int] = {}
    for offset in range(0, len(advisory_ids), 500):
        chunk = advisory_ids[offset : offset + 500]
        placeholders = ",".join("?" for _ in chunk)
        rows = cur.execute(
            f"SELECT advisory_id, severity FROM ("
            f"  SELECT advisory_id, severity, "
            f"         ROW_NUMBER() OVER ("
            f"           PARTITION BY advisory_id "
            f"           ORDER BY day DESC, seq DESC, id DESC"
            f"         ) AS rn "
            f"  FROM advisory_revisions "
            f"  WHERE advisory_id IN ({placeholders}) AND day <= ?"
            f") WHERE rn = 1",
            [*chunk, as_of],
        ).fetchall()
        for adv_id, sev in rows:
            result[adv_id] = int(sev)
    return result


def criticality_map_at(conn: sqlite3.Connection, as_of: int) -> dict[str, int]:
    """Criticality each deployment had at the end of `as_of` in (day, seq) order."""
    cur = conn.cursor()
    cur.row_factory = None
    rows = cur.execute(
        "SELECT d.deployment_id, ("
        "  SELECT h.criticality FROM deployment_history h "
        "  WHERE h.deployment_id = d.deployment_id AND h.day <= ? "
        "  ORDER BY h.day DESC, h.seq DESC, h.id DESC LIMIT 1"
        ") FROM deployments d",
        (as_of,),
    ).fetchall()
    return {dep_id: int(crit) for dep_id, crit in rows if crit is not None}


def summary_as_of(conn: sqlite3.Connection, d: int) -> dict[str, int]:
    """Counts and risk of exposures open at end of day `d` using dynamic Rule-5 fix_by."""
    cur = conn.cursor()
    cur.row_factory = None
    sla_sql = (
        "CASE WHEN ar.severity >= 90 THEN 7 "
        "WHEN ar.severity >= 70 THEN 30 "
        "WHEN ar.severity >= 40 THEN 90 "
        "ELSE 180 END"
    )
    # 0 <= l.opened_day <= d <= MAX_INT64, so (d - l.opened_day) never overflows int64
    # and (d - l.opened_day) > sla is exact for d > l.opened_day + sla even near MAX_INT64.
    overdue_sql = f"(? - l.opened_day) > ({sla_sql})"
    rows = cur.execute(
        f"""
        WITH adv_at_d AS (
            SELECT advisory_id, severity
            FROM (
                SELECT advisory_id, severity,
                       ROW_NUMBER() OVER (
                           PARTITION BY advisory_id
                           ORDER BY day DESC, seq DESC, id DESC
                       ) AS rn
                FROM advisory_revisions
                WHERE day <= ?
            )
            WHERE rn = 1
        )
        SELECT
            l.deployment_id,
            COUNT(*),
            COALESCE(SUM(CASE WHEN {overdue_sql} THEN 1 ELSE 0 END), 0),
            COALESCE(SUM(CASE WHEN a.exploited_day IS NOT NULL
                              AND a.exploited_day <= ? THEN 1 ELSE 0 END), 0),
            COALESCE(SUM(
                ar.severity
                * (CASE WHEN a.exploited_day IS NOT NULL AND a.exploited_day <= ?
                        THEN 10 ELSE 1 END)
                * (CASE WHEN {overdue_sql} THEN 5 ELSE 1 END)
            ), 0)
        FROM exposure_log l
        JOIN advisories a ON a.advisory_id = l.advisory_id
        JOIN adv_at_d ar ON ar.advisory_id = l.advisory_id
        WHERE l.opened_day <= ? AND (l.closed_day IS NULL OR l.closed_day > ?)
        GROUP BY l.deployment_id
        """,
        (d, d, d, d, d, d, d),
    ).fetchall()
    if not rows:
        return {
            "day": d,
            "open_exposures": 0,
            "overdue": 0,
            "exploited_open": 0,
            "risk": 0,
        }
    crit = criticality_map_at(conn, d)
    open_n = overdue = exploited = risk = 0
    for dep_id, n, ov, ex, wt in rows:
        open_n += int(n)
        overdue += int(ov)
        exploited += int(ex)
        risk += crit[dep_id] * int(wt)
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
    cur = conn.cursor()
    cur.row_factory = None
    dep = cur.execute(
        "SELECT team_id FROM deployments WHERE deployment_id = ?", (deployment_id,)
    ).fetchone()
    assert dep is not None
    hist = cur.execute(
        "SELECT criticality, windows_json FROM deployment_history "
        "WHERE deployment_id = ? AND day <= ? "
        "ORDER BY day DESC, seq DESC, id DESC LIMIT 1",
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
        "team_id": dep[0],
        "criticality": int(hist[0]),
        "windows": json.loads(hist[1]),
        "packages": packages,
        "last_scan_day": last_scan_day,
    }


def replay_late_scan(
    conn: sqlite3.Connection,
    dep_id: str,
    scan_day: int,
    scan_seq: int,
    parsed_pkgs: list[tuple[str, str, ParsedVersion]],
) -> None:
    """Update live deployment state (if latest) and replay affected (dep_id, adv_id) timelines.

    Assumes the new scan row has already been inserted into `deployment_scans`.
    """
    cur = conn.cursor()
    cur.row_factory = None
    scans = cur.execute(
        "SELECT day, seq, packages_json FROM deployment_scans "
        "WHERE deployment_id = ? ORDER BY day ASC, seq ASC, id ASC",
        (dep_id,),
    ).fetchall()

    pos = -1
    for idx in range(len(scans) - 1, -1, -1):
        if int(scans[idx][0]) == scan_day and int(scans[idx][1]) == scan_seq:
            pos = idx
            break
    assert pos >= 0

    # Update live deployment_packages and last_scan_day iff this scan is the latest in (day, seq) order.
    if pos == len(scans) - 1:
        conn.execute(
            "DELETE FROM deployment_packages WHERE deployment_id = ?",
            (dep_id,),
        )
        if parsed_pkgs:
            conn.executemany(
                "INSERT INTO deployment_packages "
                "(deployment_id, ecosystem, package, version, canon_key) "
                "VALUES (?, ?, ?, ?, ?)",
                [
                    (dep_id, eco, pkg, pv.text, pv.canon_key)
                    for eco, pkg, pv in parsed_pkgs
                ],
            )
        conn.execute(
            "UPDATE deployments SET last_scan_day = ? WHERE deployment_id = ?",
            (scan_day, dep_id),
        )

    # Determine the exact set of (ecosystem, package) whose timeline changed in [scan_moment, next_scan_moment).
    prev_canon: dict[tuple[str, str], str] = {}
    if pos > 0:
        for p in json.loads(scans[pos - 1][2]):
            prev_canon[(p[0], p[1])] = p[3]
    new_canon: dict[tuple[str, str], str] = {
        (eco, pkg): pv.canon_key for eco, pkg, pv in parsed_pkgs
    }
    changed_eps = {
        ep
        for ep in (prev_canon.keys() | new_canon.keys())
        if prev_canon.get(ep) != new_canon.get(ep)
    }
    if not changed_eps:
        return

    # Find ALL advisories (including withdrawn ones!) for changed_eps.
    eps_by_eco: dict[str, list[str]] = {}
    for eco, pkg in changed_eps:
        eps_by_eco.setdefault(eco, []).append(pkg)

    affected_advs: list[tuple[str, str, str]] = []  # (adv_id, eco, pkg)
    needed_eps: set[tuple[str, str]] = set()
    for eco, pkg_names in eps_by_eco.items():
        for offset in range(0, len(pkg_names), 500):
            chunk = pkg_names[offset : offset + 500]
            placeholders = ",".join("?" for _ in chunk)
            rows = cur.execute(
                f"SELECT advisory_id, ecosystem, package FROM advisories "
                f"WHERE ecosystem = ? AND package IN ({placeholders})",
                [eco, *chunk],
            ).fetchall()
            for adv_id, a_eco, a_pkg in rows:
                affected_advs.append((adv_id, a_eco, a_pkg))
                needed_eps.add((a_eco, a_pkg))

    if not affected_advs:
        return

    # Extract change-point scan events per needed (eco, pkg).
    pv_cache: dict[tuple[str, str], ParsedVersion] = {}
    for eco, pkg, pv in parsed_pkgs:
        pv_cache[(eco, pv.text)] = pv

    def _get_pv(eco: str, text: str) -> ParsedVersion:
        k = (eco, text)
        pv = pv_cache.get(k)
        if pv is None:
            pv = parse_version(eco, text)
            pv_cache[k] = pv
        return pv

    scan_events: dict[tuple[str, str], list[tuple[int, int, ParsedVersion | None]]] = {
        ep: [] for ep in needed_eps
    }
    last_ck: dict[tuple[str, str], str | None] = {ep: None for ep in needed_eps}

    for s_day_raw, s_seq_raw, pkgs_json in scans:
        s_day = int(s_day_raw)
        s_seq = int(s_seq_raw)
        present: dict[tuple[str, str], tuple[str, str]] = {}
        for p in json.loads(pkgs_json):
            ep = (p[0], p[1])
            if ep in needed_eps:
                present[ep] = (p[2], p[3])
        for ep in needed_eps:
            item = present.get(ep)
            ck = None if item is None else item[1]
            if ck != last_ck[ep]:
                last_ck[ep] = ck
                pv = None if item is None else _get_pv(ep[0], item[0])
                scan_events[ep].append((s_day, s_seq, pv))

    # Load all revisions for affected advisories in ascending (day, seq, id) order.
    revs_by_adv: dict[str, list[tuple[int, int, str, str]]] = {
        adv_id: [] for adv_id, _e, _p in affected_advs
    }
    adv_ids = [adv_id for adv_id, _e, _p in affected_advs]
    for offset in range(0, len(adv_ids), 500):
        chunk = adv_ids[offset : offset + 500]
        placeholders = ",".join("?" for _ in chunk)
        rows = cur.execute(
            f"SELECT advisory_id, day, seq, kind, ranges_json FROM advisory_revisions "
            f"WHERE advisory_id IN ({placeholders}) "
            f"ORDER BY advisory_id ASC, day ASC, seq ASC, id ASC",
            chunk,
        ).fetchall()
        for adv_id, r_day, r_seq, kind, rng_json in rows:
            revs_by_adv[adv_id].append((int(r_day), int(r_seq), kind, rng_json))

    # Replay each (dep_id, adv_id) pair in exact (day, seq) order.
    log_inserts: list[tuple[str, str, str, str, int, int, int | None, int | None]] = []
    exp_upserts: list[tuple[str, str, str, str, int, int]] = []
    exp_deletes: list[tuple[str, str]] = []

    for adv_id, eco, pkg in affected_advs:
        s_list = scan_events[(eco, pkg)]
        r_list = revs_by_adv[adv_id]
        si = 0
        ri = 0
        ns = len(s_list)
        nr = len(r_list)

        running_ver: ParsedVersion | None = None
        active_ranges = None
        is_exposed = False
        open_day = 0
        open_seq = 0
        intervals: list[tuple[int, int, int | None, int | None]] = []

        while si < ns or ri < nr:
            if ri >= nr or (
                si < ns and (s_list[si][0], s_list[si][1]) < (r_list[ri][0], r_list[ri][1])
            ):
                ev_day, ev_seq, running_ver = s_list[si]
                si += 1
            else:
                ev_day, ev_seq, kind, rng_json = r_list[ri]
                ri += 1
                if kind == "withdraw":
                    active_ranges = None
                else:
                    active_ranges = parse_stored_ranges(eco, rng_json)

            now_exposed = (
                running_ver is not None
                and active_ranges is not None
                and version_in_ranges(eco, running_ver, active_ranges)
            )
            if not is_exposed and now_exposed:
                is_exposed = True
                open_day = ev_day
                open_seq = ev_seq
            elif is_exposed and not now_exposed:
                intervals.append((open_day, open_seq, ev_day, ev_seq))
                is_exposed = False

        if is_exposed:
            intervals.append((open_day, open_seq, None, None))

        for o_day, o_seq, c_day, c_seq in intervals:
            log_inserts.append((dep_id, adv_id, eco, pkg, o_day, o_seq, c_day, c_seq))

        if intervals and intervals[-1][2] is None:
            exp_upserts.append(
                (dep_id, adv_id, eco, pkg, intervals[-1][0], intervals[-1][1])
            )
        else:
            exp_deletes.append((dep_id, adv_id))

    # Atomically replace exposure_log and live exposures for affected (dep_id, adv_id) pairs.
    conn.executemany(
        "DELETE FROM exposure_log WHERE deployment_id = ? AND advisory_id = ?",
        [(dep_id, adv_id) for adv_id, _e, _p in affected_advs],
    )
    if log_inserts:
        conn.executemany(
            "INSERT INTO exposure_log "
            "(deployment_id, advisory_id, ecosystem, package, opened_day, opened_seq, closed_day, closed_seq) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            log_inserts,
        )
    if exp_deletes:
        conn.executemany(
            "DELETE FROM exposures WHERE deployment_id = ? AND advisory_id = ?",
            exp_deletes,
        )
    if exp_upserts:
        conn.executemany(
            "INSERT INTO exposures "
            "(deployment_id, advisory_id, ecosystem, package, opened_day, opened_seq) "
            "VALUES (?, ?, ?, ?, ?, ?) "
            "ON CONFLICT(deployment_id, advisory_id) DO UPDATE "
            "SET opened_day = excluded.opened_day, opened_seq = excluded.opened_seq",
            exp_upserts,
        )

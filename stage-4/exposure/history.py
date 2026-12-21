"""Stage 4 temporal & bitemporal engine: (day, seq) replay, `as_of`, `known`, dynamic fix_by, acceptances.

History is durable and moment-ordered by (day, seq) in SQLite:

* ``exposure_log``       every exposure interval with (opened_day, opened_seq) and (closed_day, closed_seq);
* ``deployment_scans``   every accepted scan with (day, seq) and its packages;
* ``deployment_history`` every deployment change with (day, seq) and criticality/windows;
* ``advisory_revisions`` publish, amend, and withdraw events with (day, seq), ranges, and severity;
* ``acceptances``        accepted-risk windows (from_day, until_day, seq);
* ``day_rise``           (seq, new_day) whenever highest_accepted_day increases (for `known` cutoff);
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


def resolve_known_max_seq(conn: sqlite3.Connection, known: int) -> int | None:
    """Return max accepted seq before the first request with day > `known`, or None if all."""
    row = conn.execute(
        "SELECT MIN(seq) FROM day_rise WHERE new_day > ?",
        (known,),
    ).fetchone()
    if row is None or row[0] is None:
        return None
    return int(row[0]) - 1


def load_requires_map(
    conn: sqlite3.Connection, max_seq: int | None = None
) -> RequiresMap:
    """Requirements of every release that lists any (respecting `max_seq` when `known` is given).

    Release `requires` is immutable by (ecosystem, package, canon_key), and
    `compute_via` only inspects packages present in `running`, so late scans
    referencing later-dated releases resolve their full `via` graph on earlier
    `as_of` days while `max_seq` excludes releases accepted after day `known`.
    """
    sql = (
        "SELECT ecosystem, package, canon_key, requires_json FROM releases "
        "WHERE requires_json != '[]'"
    )
    params: tuple[Any, ...] = ()
    if max_seq is not None:
        sql += " AND seq <= ?"
        params = (max_seq,)
    cur = conn.cursor()
    cur.row_factory = None
    result: RequiresMap = {}
    for eco, pkg, ck, req_json in cur.execute(sql, params):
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
    conn: sqlite3.Connection,
    deployment_id: str,
    as_of: int,
    max_seq: int | None = None,
) -> tuple[int, list[list[str]]] | None:
    """Latest scan with day <= as_of (and seq <= max_seq) in (day, seq) order."""
    cur = conn.cursor()
    cur.row_factory = None
    if max_seq is None:
        row = cur.execute(
            "SELECT day, packages_json FROM deployment_scans "
            "WHERE deployment_id = ? AND day <= ? "
            "ORDER BY day DESC, seq DESC, id DESC LIMIT 1",
            (deployment_id, as_of),
        ).fetchone()
    else:
        row = cur.execute(
            "SELECT day, packages_json FROM deployment_scans "
            "WHERE deployment_id = ? AND day <= ? AND seq <= ? "
            "ORDER BY day DESC, seq DESC, id DESC LIMIT 1",
            (deployment_id, as_of, max_seq),
        ).fetchone()
    if row is None:
        return None
    return int(row[0]), json.loads(row[1])


def running_at(
    conn: sqlite3.Connection,
    deployment_id: str,
    as_of: int | None,
    max_seq: int | None = None,
) -> Running:
    if as_of is None:
        return live_running_batch(conn, [deployment_id])[deployment_id]
    scan = scan_at(conn, deployment_id, as_of, max_seq=max_seq)
    if scan is None:
        return {}
    return {(p[0], p[1]): (p[2], p[3]) for p in scan[1]}


def via_for_deployments(
    conn: sqlite3.Connection,
    deployment_ids: list[str],
    as_of: int | None,
    max_seq: int | None = None,
) -> tuple[dict[str, Running], dict[str, dict[tuple[str, str], list[str]]]]:
    """Running packages and `via` per deployment, as of `(as_of, max_seq)` (or live)."""
    if not deployment_ids:
        return {}, {}
    requires_map = load_requires_map(conn, max_seq=max_seq)
    if as_of is None:
        running_by_dep = live_running_batch(conn, deployment_ids)
    else:
        cur = conn.cursor()
        cur.row_factory = None
        running_by_dep = {}
        for dep_id in deployment_ids:
            if max_seq is None:
                row = cur.execute(
                    "SELECT packages_json FROM deployment_scans "
                    "WHERE deployment_id = ? AND day <= ? "
                    "ORDER BY day DESC, seq DESC, id DESC LIMIT 1",
                    (dep_id, as_of),
                ).fetchone()
            else:
                row = cur.execute(
                    "SELECT packages_json FROM deployment_scans "
                    "WHERE deployment_id = ? AND day <= ? AND seq <= ? "
                    "ORDER BY day DESC, seq DESC, id DESC LIMIT 1",
                    (dep_id, as_of, max_seq),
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
    conn: sqlite3.Connection,
    advisory_ids: list[str],
    as_of: int,
    max_seq: int | None = None,
) -> dict[str, int]:
    """Severity of each listed advisory at the end of `(as_of, max_seq)`."""
    if not advisory_ids:
        return {}
    cur = conn.cursor()
    cur.row_factory = None
    result: dict[str, int] = {}
    seq_clause = "" if max_seq is None else " AND seq <= ?"
    for offset in range(0, len(advisory_ids), 500):
        chunk = advisory_ids[offset : offset + 500]
        placeholders = ",".join("?" for _ in chunk)
        params: list[Any] = [*chunk, as_of]
        if max_seq is not None:
            params.append(max_seq)
        rows = cur.execute(
            f"SELECT advisory_id, severity FROM ("
            f"  SELECT advisory_id, severity, "
            f"         ROW_NUMBER() OVER ("
            f"           PARTITION BY advisory_id "
            f"           ORDER BY day DESC, seq DESC, id DESC"
            f"         ) AS rn "
            f"  FROM advisory_revisions "
            f"  WHERE advisory_id IN ({placeholders}) AND day <= ?{seq_clause}"
            f") WHERE rn = 1",
            params,
        ).fetchall()
        for adv_id, sev in rows:
            result[adv_id] = int(sev)
    return result


def accepted_until_map(
    conn: sqlite3.Connection,
    day_read: int,
    max_seq: int | None = None,
    deployment_ids: list[str] | None = None,
) -> dict[tuple[str, str], int]:
    """Map (deployment_id, advisory_id) -> MAX(until_day) for acceptances covering `day_read`."""
    cur = conn.cursor()
    cur.row_factory = None
    seq_clause = "" if max_seq is None else " AND seq <= ?"
    result: dict[tuple[str, str], int] = {}

    if deployment_ids is None:
        params: list[Any] = [day_read, day_read]
        if max_seq is not None:
            params.append(max_seq)
        rows = cur.execute(
            f"SELECT deployment_id, advisory_id, MAX(until_day) "
            f"FROM acceptances "
            f"WHERE from_day <= ? AND until_day >= ?{seq_clause} "
            f"GROUP BY deployment_id, advisory_id",
            params,
        ).fetchall()
        for dep_id, adv_id, until_day in rows:
            result[(dep_id, adv_id)] = int(until_day)
        return result

    if not deployment_ids:
        return result

    for offset in range(0, len(deployment_ids), 500):
        chunk = deployment_ids[offset : offset + 500]
        placeholders = ",".join("?" for _ in chunk)
        params = [*chunk, day_read, day_read]
        if max_seq is not None:
            params.append(max_seq)
        rows = cur.execute(
            f"SELECT deployment_id, advisory_id, MAX(until_day) "
            f"FROM acceptances "
            f"WHERE deployment_id IN ({placeholders}) "
            f"AND from_day <= ? AND until_day >= ?{seq_clause} "
            f"GROUP BY deployment_id, advisory_id",
            params,
        ).fetchall()
        for dep_id, adv_id, until_day in rows:
            result[(dep_id, adv_id)] = int(until_day)
    return result


def criticality_map_at(
    conn: sqlite3.Connection, as_of: int, max_seq: int | None = None
) -> dict[str, int]:
    """Criticality each deployment had at the end of `(as_of, max_seq)`."""
    cur = conn.cursor()
    cur.row_factory = None
    if max_seq is None:
        rows = cur.execute(
            "SELECT d.deployment_id, ("
            "  SELECT h.criticality FROM deployment_history h "
            "  WHERE h.deployment_id = d.deployment_id AND h.day <= ? "
            "  ORDER BY h.day DESC, h.seq DESC, h.id DESC LIMIT 1"
            ") FROM deployments d",
            (as_of,),
        ).fetchall()
    else:
        rows = cur.execute(
            "SELECT d.deployment_id, ("
            "  SELECT h.criticality FROM deployment_history h "
            "  WHERE h.deployment_id = d.deployment_id AND h.day <= ? AND h.seq <= ? "
            "  ORDER BY h.day DESC, h.seq DESC, h.id DESC LIMIT 1"
            ") FROM deployments d",
            (as_of, max_seq),
        ).fetchall()
    return {dep_id: int(crit) for dep_id, crit in rows if crit is not None}


def dirty_deployments_for_known(
    conn: sqlite3.Connection, as_of: int, max_seq: int
) -> set[str]:
    """Deployments that received any scan accepted after `max_seq` with day <= `as_of`."""
    cur = conn.cursor()
    cur.row_factory = None
    rows = cur.execute(
        "SELECT DISTINCT deployment_id FROM deployment_scans "
        "WHERE seq > ? AND day <= ?",
        (max_seq, as_of),
    ).fetchall()
    return {r[0] for r in rows}


def replay_deployments_at_known(
    conn: sqlite3.Connection,
    dep_ids: list[str],
    as_of: int,
    max_seq: int,
    eco_filter: str | None = None,
) -> dict[str, list[tuple[str, str, str, int, int, int | None, str]]]:
    """Replay open exposures at `(as_of, max_seq)` for the given deployments.

    Returns dep_id -> sorted list of
      (advisory_id, ecosystem, package, opened_day, severity_at_d, eff_exploited_day, version_str).
    """
    result: dict[str, list[tuple[str, str, str, int, int, int | None, str]]] = {
        d: [] for d in dep_ids
    }
    if not dep_ids:
        return result

    cur = conn.cursor()
    cur.row_factory = None

    # 1. Load all scans for dep_ids with day <= as_of AND seq <= max_seq.
    scans_by_dep: dict[str, list[tuple[int, int, str]]] = {d: [] for d in dep_ids}
    for offset in range(0, len(dep_ids), 500):
        chunk = dep_ids[offset : offset + 500]
        placeholders = ",".join("?" for _ in chunk)
        rows = cur.execute(
            f"SELECT deployment_id, day, seq, packages_json FROM deployment_scans "
            f"WHERE deployment_id IN ({placeholders}) AND day <= ? AND seq <= ? "
            f"ORDER BY deployment_id ASC, day ASC, seq ASC, id ASC",
            [*chunk, as_of, max_seq],
        ).fetchall()
        for dep_id, s_day, s_seq, pkgs_json in rows:
            scans_by_dep[dep_id].append((int(s_day), int(s_seq), pkgs_json))

    # 2. Extract end-of-(as_of, max_seq) running packages per deployment.
    running_end_by_dep: dict[str, dict[tuple[str, str], tuple[str, str]]] = {}
    needed_eps: set[tuple[str, str]] = set()
    for dep_id in dep_ids:
        sc = scans_by_dep[dep_id]
        if not sc:
            continue
        rmap: dict[tuple[str, str], tuple[str, str]] = {}
        for p in json.loads(sc[-1][2]):
            eco, pkg, ver, ck = p[0], p[1], p[2], p[3]
            if eco_filter is not None and eco != eco_filter:
                continue
            rmap[(eco, pkg)] = (ver, ck)
            needed_eps.add((eco, pkg))
        if rmap:
            running_end_by_dep[dep_id] = rmap

    if not needed_eps:
        return result

    # 3. Load all candidate advisories (including later-withdrawn ones!) for needed_eps.
    eps_by_eco: dict[str, list[str]] = {}
    for eco, pkg in needed_eps:
        eps_by_eco.setdefault(eco, []).append(pkg)

    adv_meta: dict[str, tuple[str, str, int | None]] = {}  # aid -> (eco, pkg, eff_exp_day)
    for eco, pkg_names in eps_by_eco.items():
        for offset in range(0, len(pkg_names), 500):
            chunk = pkg_names[offset : offset + 500]
            placeholders = ",".join("?" for _ in chunk)
            rows = cur.execute(
                f"SELECT advisory_id, ecosystem, package, exploited_day, exploited_seq "
                f"FROM advisories WHERE ecosystem = ? AND package IN ({placeholders})",
                [eco, *chunk],
            ).fetchall()
            for aid, a_eco, a_pkg, exp_day, exp_seq in rows:
                eff_exp = (
                    int(exp_day)
                    if (
                        exp_day is not None
                        and exp_seq is not None
                        and int(exp_seq) <= max_seq
                    )
                    else None
                )
                adv_meta[aid] = (a_eco, a_pkg, eff_exp)

    if not adv_meta:
        return result

    # 4. Load all advisory_revisions with day <= as_of AND seq <= max_seq.
    revs_by_adv: dict[str, list[tuple[int, int, str, str, int]]] = {}
    adv_ids = list(adv_meta.keys())
    for offset in range(0, len(adv_ids), 500):
        chunk = adv_ids[offset : offset + 500]
        placeholders = ",".join("?" for _ in chunk)
        rows = cur.execute(
            f"SELECT advisory_id, day, seq, kind, ranges_json, severity "
            f"FROM advisory_revisions "
            f"WHERE advisory_id IN ({placeholders}) AND day <= ? AND seq <= ? "
            f"ORDER BY advisory_id ASC, day ASC, seq ASC, id ASC",
            [*chunk, as_of, max_seq],
        ).fetchall()
        for aid, r_day, r_seq, kind, rng_json, sev in rows:
            revs_by_adv.setdefault(aid, []).append(
                (int(r_day), int(r_seq), kind, rng_json, int(sev))
            )

    # Index advisories that are ACTIVE (not withdrawn) at the end of (as_of, max_seq).
    # (eco, pkg) -> list of (aid, end_ranges, end_sev, eff_exp_day)
    active_by_ep: dict[tuple[str, str], list[tuple[str, Any, int, int | None]]] = {}
    for aid, rlist in revs_by_adv.items():
        last_r = rlist[-1]
        if last_r[2] == "withdraw":
            continue
        eco, pkg, eff_exp = adv_meta[aid]
        end_ranges = parse_stored_ranges(eco, last_r[3])
        active_by_ep.setdefault((eco, pkg), []).append((aid, end_ranges, last_r[4], eff_exp))

    if not active_by_ep:
        return result

    pv_cache: dict[tuple[str, str], ParsedVersion] = {}

    def _get_pv(eco: str, text: str) -> ParsedVersion:
        k = (eco, text)
        pv = pv_cache.get(k)
        if pv is None:
            pv = parse_version(eco, text)
            pv_cache[k] = pv
        return pv

    # 5. Load any pre-history opened_day baselines (from v2/v1 or 2-hop v2->v3->v4 imports)
    # where the earliest recorded scan for a deployment is (first_day, seq=0) while
    # exposure_log preserved an earlier opened_day < first_day with opened_seq=0.
    first_scan_zero: dict[str, int] = {}
    for dep_id in running_end_by_dep:
        sc = scans_by_dep[dep_id]
        if sc and sc[0][1] == 0:
            first_scan_zero[dep_id] = sc[0][0]

    pre_open: dict[tuple[str, str], int] = {}
    if first_scan_zero:
        zero_deps = sorted(first_scan_zero.keys())
        for offset in range(0, len(zero_deps), 500):
            chunk = zero_deps[offset : offset + 500]
            placeholders = ",".join("?" for _ in chunk)
            rows = cur.execute(
                f"SELECT deployment_id, advisory_id, MIN(opened_day) "
                f"FROM exposure_log "
                f"WHERE deployment_id IN ({placeholders}) AND opened_seq = 0 "
                f"GROUP BY deployment_id, advisory_id",
                chunk,
            ).fetchall()
            for dep_id, aid, min_oday in rows:
                od = int(min_oday)
                if od < first_scan_zero[dep_id]:
                    pre_open[(dep_id, aid)] = od

    # 6. For each deployment, match running_end against active_by_ep and replay ONLY open pairs.
    for dep_id, running_end in running_end_by_dep.items():
        matching: list[tuple[str, str, str, int, int | None, str]] = []
        replay_eps: set[tuple[str, str]] = set()
        for (eco, pkg), (ver_str, _ck) in running_end.items():
            cands = active_by_ep.get((eco, pkg))
            if not cands:
                continue
            pv = _get_pv(eco, ver_str)
            for aid, end_ranges, end_sev, eff_exp in cands:
                if version_in_ranges(eco, pv, end_ranges):
                    matching.append((aid, eco, pkg, end_sev, eff_exp, ver_str))
                    replay_eps.add((eco, pkg))

        if not matching:
            continue

        # Build scan change-points for replay_eps across scans_by_dep[dep_id].
        scan_events: dict[tuple[str, str], list[tuple[int, int, ParsedVersion | None]]] = {
            ep: [] for ep in replay_eps
        }
        last_ck: dict[tuple[str, str], str | None] = {ep: None for ep in replay_eps}
        for s_day, s_seq, pkgs_json in scans_by_dep[dep_id]:
            present: dict[tuple[str, str], tuple[str, str]] = {}
            for p in json.loads(pkgs_json):
                ep = (p[0], p[1])
                if ep in replay_eps:
                    present[ep] = (p[2], p[3])
            for ep in replay_eps:
                item = present.get(ep)
                ck = None if item is None else item[1]
                if ck != last_ck[ep]:
                    last_ck[ep] = ck
                    pv = None if item is None else _get_pv(ep[0], item[0])
                    scan_events[ep].append((s_day, s_seq, pv))

        first_day_zero = first_scan_zero.get(dep_id)
        matching.sort(key=lambda t: t[0])
        dep_out: list[tuple[str, str, str, int, int, int | None, str]] = []
        for aid, eco, pkg, end_sev, eff_exp, ver_str in matching:
            s_list = scan_events[(eco, pkg)]
            r_list = revs_by_adv[aid]
            si = ri = 0
            ns = len(s_list)
            nr = len(r_list)
            running_ver: ParsedVersion | None = None
            active_ranges = None
            is_exposed = False
            open_day = 0
            open_seq = 0
            interval_count = 0

            while si < ns or ri < nr:
                if ri >= nr or (
                    si < ns
                    and (s_list[si][0], s_list[si][1]) < (r_list[ri][0], r_list[ri][1])
                ):
                    ev_day, ev_seq, running_ver = s_list[si]
                    si += 1
                else:
                    ev_day, ev_seq, kind, rng_json, _sev = r_list[ri]
                    ri += 1
                    active_ranges = (
                        None if kind == "withdraw" else parse_stored_ranges(eco, rng_json)
                    )

                now_exposed = (
                    running_ver is not None
                    and active_ranges is not None
                    and version_in_ranges(eco, running_ver, active_ranges)
                )
                if not is_exposed and now_exposed:
                    is_exposed = True
                    open_day = ev_day
                    open_seq = ev_seq
                    interval_count += 1
                elif is_exposed and not now_exposed:
                    is_exposed = False

            assert is_exposed, f"invariant violation replaying ({dep_id}, {aid})"
            if (
                first_day_zero is not None
                and interval_count == 1
                and open_day == first_day_zero
                and open_seq == 0
            ):
                pre_d = pre_open.get((dep_id, aid))
                if pre_d is not None:
                    open_day = pre_d
            dep_out.append((aid, eco, pkg, open_day, end_sev, eff_exp, ver_str))

        result[dep_id] = dep_out

    return result


def summary_as_of(
    conn: sqlite3.Connection, d: int, max_seq: int | None = None
) -> dict[str, int]:
    """Counts and risk of exposures open at `(d, max_seq)` with dynamic Rule-5 fix_by & acceptances."""
    cur = conn.cursor()
    cur.row_factory = None
    sla_sql = (
        "CASE WHEN ar.severity >= 90 THEN 7 "
        "WHEN ar.severity >= 70 THEN 30 "
        "WHEN ar.severity >= 40 THEN 90 "
        "ELSE 180 END"
    )
    overdue_sql = f"(? - l.opened_day) > ({sla_sql})"

    dirty_deps: set[str] = (
        dirty_deployments_for_known(conn, d, max_seq) if max_seq is not None else set()
    )

    rev_seq_sql = "" if max_seq is None else " AND seq <= ?"
    acc_seq_sql = "" if max_seq is None else " AND ac.seq <= ?"
    exp_seq_sql = (
        ""
        if max_seq is None
        else " AND a.exploited_seq IS NOT NULL AND a.exploited_seq <= ?"
    )
    acc_exists_sql = (
        f"EXISTS (SELECT 1 FROM acceptances ac "
        f"WHERE ac.deployment_id = l.deployment_id "
        f"AND ac.advisory_id = l.advisory_id "
        f"AND ac.from_day <= ? AND ac.until_day >= ?{acc_seq_sql})"
    )

    dirty_excl_sql = ""
    dirty_list = sorted(dirty_deps)
    if dirty_list:
        placeholders = ",".join("?" for _ in dirty_list)
        dirty_excl_sql = f" AND l.deployment_id NOT IN ({placeholders})"

    params: list[Any] = [d]
    if max_seq is not None:
        params.append(max_seq)
    # overdue count: acc_exists + overdue_sql
    params.extend([d, d])
    if max_seq is not None:
        params.append(max_seq)
    params.append(d)
    # exploited count
    params.append(d)
    if max_seq is not None:
        params.append(max_seq)
    # risk: acc_exists + exploited + overdue_sql
    params.extend([d, d])
    if max_seq is not None:
        params.append(max_seq)
    params.append(d)
    if max_seq is not None:
        params.append(max_seq)
    params.append(d)
    # WHERE l.opened_day <= d AND (l.closed_day IS NULL OR l.closed_day > d)
    params.extend([d, d])
    if dirty_list:
        params.extend(dirty_list)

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
                WHERE day <= ?{rev_seq_sql}
            )
            WHERE rn = 1
        )
        SELECT
            l.deployment_id,
            COUNT(*),
            COALESCE(SUM(CASE WHEN NOT ({acc_exists_sql}) AND {overdue_sql} THEN 1 ELSE 0 END), 0),
            COALESCE(SUM(CASE WHEN a.exploited_day IS NOT NULL
                              AND a.exploited_day <= ?{exp_seq_sql} THEN 1 ELSE 0 END), 0),
            COALESCE(SUM(
                CASE WHEN ({acc_exists_sql}) THEN 0 ELSE
                    ar.severity
                    * (CASE WHEN a.exploited_day IS NOT NULL AND a.exploited_day <= ?{exp_seq_sql}
                            THEN 10 ELSE 1 END)
                    * (CASE WHEN {overdue_sql} THEN 5 ELSE 1 END)
                END
            ), 0)
        FROM exposure_log l
        JOIN advisories a ON a.advisory_id = l.advisory_id
        JOIN adv_at_d ar ON ar.advisory_id = l.advisory_id
        WHERE l.opened_day <= ? AND (l.closed_day IS NULL OR l.closed_day > ?){dirty_excl_sql}
        GROUP BY l.deployment_id
        """,
        params,
    ).fetchall()

    crit = criticality_map_at(conn, d, max_seq=max_seq) if (rows or dirty_list) else {}
    open_n = overdue = exploited = risk = 0
    for dep_id, n, ov, ex, wt in rows:
        open_n += int(n)
        overdue += int(ov)
        exploited += int(ex)
        risk += crit[dep_id] * int(wt)

    if dirty_list:
        assert max_seq is not None
        replayed = replay_deployments_at_known(conn, dirty_list, d, max_seq)
        acc_map = accepted_until_map(conn, d, max_seq=max_seq, deployment_ids=dirty_list)
        for dep_id in dirty_list:
            exps = replayed.get(dep_id)
            if not exps:
                continue
            c = crit[dep_id]
            for aid, _eco, _pkg, opened_day, sev, eff_exp, _ver in exps:
                open_n += 1
                is_exp = eff_exp is not None and eff_exp <= d
                if is_exp:
                    exploited += 1
                is_acc = (dep_id, aid) in acc_map
                if not is_acc:
                    fix_by = opened_day + sla_days_for_severity(sev)
                    is_ov = d > fix_by
                    if is_ov:
                        overdue += 1
                    risk += c * sev * (10 if is_exp else 1) * (5 if is_ov else 1)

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

    # Preserve pre-history opened_day baselines (from v2/v1 or 2-hop v2->v3->v4 imports)
    # before deleting exposure_log: when the earliest scan is (first_day, seq=0), an
    # interval that opens at (first_day, 0) inherits any earlier seq=0 opened_day.
    first_scan_day = int(scans[0][0])
    first_scan_seq = int(scans[0][1])
    pre_open: dict[str, int] = {}
    if first_scan_seq == 0:
        for offset in range(0, len(adv_ids), 500):
            chunk = adv_ids[offset : offset + 500]
            placeholders = ",".join("?" for _ in chunk)
            rows = cur.execute(
                f"SELECT advisory_id, MIN(opened_day) FROM exposure_log "
                f"WHERE deployment_id = ? AND advisory_id IN ({placeholders}) "
                f"AND opened_seq = 0 AND opened_day < ? "
                f"GROUP BY advisory_id",
                [dep_id, *chunk, first_scan_day],
            ).fetchall()
            for adv_id, min_oday in rows:
                pre_open[adv_id] = int(min_oday)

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

        if (
            intervals
            and first_scan_seq == 0
            and intervals[0][0] == first_scan_day
            and intervals[0][1] == 0
            and adv_id in pre_open
        ):
            _, _, c0_day, c0_seq = intervals[0]
            intervals[0] = (pre_open[adv_id], 0, c0_day, c0_seq)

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

"""Exact-integer multi-day patch planner (§1 rules 3–4, §10, §11, §14)."""

from __future__ import annotations

import bisect
import json
import sqlite3
from dataclasses import dataclass
from typing import Any

from .validation import VersionTuple, parse_stored_ranges

EXPLOITED_SCALE = 10_000
BASE_UNEXPLOITED_SCALE = 1_000


@dataclass(frozen=True)
class _AdvInfo:
    advisory_id: str
    severity: int
    likelihood: int
    is_exploited: bool
    exp_scale: int
    today_exp_mult: int


def _deferral_gap(windows: list[int], dow: int) -> int:
    """Days from today until this deployment's next maintenance window (1..7)."""
    return min(((w - dow) % 7) or 7 for w in windows)


def compute_plan(
    conn: sqlite3.Connection, day: int, slots: int
) -> list[dict[str, str]]:
    """Compute a deterministic, spec-compliant patch plan using exact integer math.

    Guarantees §1 rules 3 & 4:
      - Only in-window deployments (day % 7 in deployment.windows)
      - Only currently installed packages
      - Only strictly newer released versions (target > current)
      - At most `slots` upgrades and at most one per (deployment_id, package)
      - Fewer than `slots` upgrades only when no further allowed upgrade closes >= 1 open exposure
    """
    if slots <= 0:
        return []

    dow = day % 7

    # 1. Identify in-window deployments and their deferral gap to next window.
    dep_rows = conn.execute(
        "SELECT deployment_id, criticality, windows_json FROM deployments"
    ).fetchall()
    in_window: dict[str, tuple[int, int]] = {}
    for row in dep_rows:
        windows: list[int] = json.loads(row["windows_json"])
        if dow in windows:
            in_window[row["deployment_id"]] = (
                int(row["criticality"]),
                _deferral_gap(windows, dow),
            )
    if not in_window:
        return []

    # 2. Load open exposures on in-window deployments grouped by (deployment_id, package).
    exp_rows = conn.execute(
        """
        SELECT
            e.deployment_id,
            e.advisory_id,
            e.package,
            e.fix_by,
            dp.major,
            dp.minor,
            dp.patch
        FROM exposures e
        JOIN deployment_packages dp
            ON dp.deployment_id = e.deployment_id AND dp.package = e.package
        """
    ).fetchall()

    # Map (dep_id, pkg) -> (cur_ver_tuple, list[(adv_id, fix_by_int)])
    open_by_dp: dict[tuple[str, str], tuple[VersionTuple, list[tuple[str, int]]]] = {}
    relevant_packages: set[str] = set()
    for row in exp_rows:
        dep_id = row["deployment_id"]
        if dep_id not in in_window:
            continue
        pkg = row["package"]
        key = (dep_id, pkg)
        fix_by = int(row["fix_by"])
        entry = open_by_dp.get(key)
        if entry is None:
            cur_ver: VersionTuple = (
                int(row["major"]),
                int(row["minor"]),
                int(row["patch"]),
            )
            open_by_dp[key] = (cur_ver, [(row["advisory_id"], fix_by)])
            relevant_packages.add(pkg)
        else:
            entry[1].append((row["advisory_id"], fix_by))

    if not relevant_packages:
        return []

    # 3. Load sorted releases for relevant packages (already ordered by index).
    rel_tuples_by_pkg: dict[str, list[VersionTuple]] = {
        pkg: [] for pkg in relevant_packages
    }
    rel_strs_by_pkg: dict[str, list[str]] = {pkg: [] for pkg in relevant_packages}

    pkg_list = sorted(relevant_packages)
    for offset in range(0, len(pkg_list), 500):
        chunk = pkg_list[offset : offset + 500]
        placeholders = ",".join("?" for _ in chunk)
        rows = conn.execute(
            f"SELECT package, version, major, minor, patch FROM releases "
            f"WHERE package IN ({placeholders}) "
            f"ORDER BY package ASC, major ASC, minor ASC, patch ASC",
            chunk,
        ).fetchall()
        for r in rows:
            p = r["package"]
            rel_tuples_by_pkg[p].append((int(r["major"]), int(r["minor"]), int(r["patch"])))
            rel_strs_by_pkg[p].append(r["version"])

    # 4. Load advisories for relevant packages and precompute release vulnerability bitmasks.
    advs_by_pkg: dict[str, list[_AdvInfo]] = {pkg: [] for pkg in relevant_packages}
    adv_bit_by_pkg: dict[str, dict[str, int]] = {pkg: {} for pkg in relevant_packages}
    rel_masks_by_pkg: dict[str, list[int]] = {
        pkg: [0] * len(rel_tuples_by_pkg[pkg]) for pkg in relevant_packages
    }

    for offset in range(0, len(pkg_list), 500):
        chunk = pkg_list[offset : offset + 500]
        placeholders = ",".join("?" for _ in chunk)
        adv_rows = conn.execute(
            f"SELECT advisory_id, package, ranges_json, severity, likelihood, exploited_day "
            f"FROM advisories WHERE package IN ({placeholders})",
            chunk,
        ).fetchall()
        for r in adv_rows:
            p = r["package"]
            ver_tuples = rel_tuples_by_pkg[p]
            adv_list = advs_by_pkg[p]
            bit_idx = len(adv_list)
            exp_day = r["exploited_day"]
            is_exploited = exp_day is not None and int(exp_day) <= day
            likelihood = int(r["likelihood"])
            adv_info = _AdvInfo(
                advisory_id=r["advisory_id"],
                severity=int(r["severity"]),
                likelihood=likelihood,
                is_exploited=is_exploited,
                exp_scale=(
                    EXPLOITED_SCALE
                    if is_exploited
                    else (BASE_UNEXPLOITED_SCALE + likelihood)
                ),
                today_exp_mult=10 if is_exploited else 1,
            )
            adv_list.append(adv_info)
            adv_bit_by_pkg[p][adv_info.advisory_id] = bit_idx

            if not ver_tuples:
                continue
            bit_flag = 1 << bit_idx
            masks = rel_masks_by_pkg[p]
            ranges = parse_stored_ranges(r["ranges_json"])
            n_rels = len(ver_tuples)
            for intro, fixed in ranges:
                lo = 0 if intro is None else bisect.bisect_left(ver_tuples, intro)
                hi = n_rels if fixed is None else bisect.bisect_left(ver_tuples, fixed)
                for i in range(lo, hi):
                    masks[i] |= bit_flag

    # 5. Score the best strictly newer release for each eligible (deployment_id, package).
    # Candidate tuple for sorting:
    #   (-net_score, -net_today, remaining_count, deployment_id, package, version_str)
    candidates: list[tuple[int, int, int, str, str, str]] = []

    for (dep_id, pkg), (cur_ver, open_list) in open_by_dp.items():
        ver_tuples = rel_tuples_by_pkg[pkg]
        if not ver_tuples:
            continue
        start_idx = bisect.bisect_right(ver_tuples, cur_ver)
        n_rels = len(ver_tuples)
        if start_idx >= n_rels:
            continue

        crit, gap = in_window[dep_id]
        adv_list = advs_by_pkg[pkg]
        adv_bit_map = adv_bit_by_pkg[pkg]
        rel_masks = rel_masks_by_pkg[pkg]
        rel_strs = rel_strs_by_pkg[pkg]

        # Build open bitmask and precompute per-open-bit avoided multi-day & today scores.
        open_mask = 0
        open_multi_score: dict[int, int] = {}
        open_today_weight: dict[int, int] = {}
        end_day = day + gap - 1
        for adv_id, fix_by in open_list:
            bit_idx = adv_bit_map[adv_id]
            open_mask |= 1 << bit_idx
            adv = adv_list[bit_idx]
            overdue_days = max(0, min(gap, end_day - fix_by))
            time_factor = gap + 4 * overdue_days
            open_multi_score[bit_idx] = crit * adv.severity * adv.exp_scale * time_factor
            today_overdue_mult = 5 if day > fix_by else 1
            open_today_weight[bit_idx] = (
                crit * adv.severity * adv.today_exp_mult * today_overdue_mult
            )

        best_key: tuple[int, int, int, VersionTuple] | None = None
        best_ver_str: str | None = None
        best_remaining = 0
        best_net_score = 0
        best_net_today = 0

        # Traverse newest -> oldest: for any identical vulnerability bitmask, the newest
        # release strictly wins the tie-breaker, so each distinct mask is scored once.
        seen_masks: set[int] = set()
        for idx in range(n_rels - 1, start_idx - 1, -1):
            target_mask = rel_masks[idx]
            if target_mask in seen_masks:
                continue
            seen_masks.add(target_mask)

            closed_mask = open_mask & ~target_mask
            if closed_mask == 0:
                continue

            # Sum avoided loss from all closed open exposures.
            net_score = 0
            net_today = 0
            m = closed_mask
            while m:
                lsb = m & -m
                bit_idx = lsb.bit_length() - 1
                net_score += open_multi_score[bit_idx]
                net_today += open_today_weight[bit_idx]
                m ^= lsb

            # Subtract regression cost from any newly opened exposures.
            opened_mask = target_mask & ~open_mask
            m = opened_mask
            while m:
                lsb = m & -m
                bit_idx = lsb.bit_length() - 1
                adv = adv_list[bit_idx]
                # Newly opened exposure has fix_by = day + sla >= day + 7, so 0 overdue days in [day, day + gap - 1].
                net_score -= crit * adv.severity * adv.exp_scale * gap
                net_today -= crit * adv.severity * adv.today_exp_mult
                m ^= lsb

            remaining_count = target_mask.bit_count()
            cand_key = (net_score, net_today, -remaining_count, ver_tuples[idx])
            if best_key is None or cand_key > best_key:
                best_key = cand_key
                best_ver_str = rel_strs[idx]
                best_net_score = net_score
                best_net_today = net_today
                best_remaining = remaining_count

        if best_ver_str is not None:
            candidates.append(
                (
                    -best_net_score,
                    -best_net_today,
                    best_remaining,
                    dep_id,
                    pkg,
                    best_ver_str,
                )
            )

    candidates.sort()
    chosen = candidates[:slots]
    return [
        {"deployment_id": dep_id, "package": pkg, "version": ver_str}
        for _neg_score, _neg_today, _rem, dep_id, pkg, ver_str in chosen
    ]

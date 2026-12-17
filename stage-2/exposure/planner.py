"""Exact-integer Stage 2 shared-slot, freeze-aware, yank-aware patch planner."""

from __future__ import annotations

import bisect
import heapq
import json
import sqlite3
from dataclasses import dataclass

from .validation import parse_stored_ranges, sla_days_for_severity
from .versions import ParsedVersion, parse_version

EXPLOITED_SCALE = 10_000
BASE_UNEXPLOITED_SCALE = 1_000
MAX_DEFER_GAP = 90


@dataclass(frozen=True)
class _AdvInfo:
    advisory_id: str
    severity: int
    likelihood: int
    is_exploited: bool
    exp_scale: int
    today_exp_mult: int


def _merge_intervals(intervals: list[tuple[int, int]]) -> list[tuple[int, int]]:
    if not intervals:
        return []
    intervals.sort()
    merged: list[tuple[int, int]] = [intervals[0]]
    for lo, hi in intervals[1:]:
        prev_lo, prev_hi = merged[-1]
        if lo <= prev_hi + 1:
            if hi > prev_hi:
                merged[-1] = (prev_lo, hi)
        else:
            merged.append((lo, hi))
    return merged


def _is_frozen_on(merged_freezes: list[tuple[int, int]], day: int) -> bool:
    for lo, hi in merged_freezes:
        if lo > day:
            return False
        if lo <= day <= hi:
            return True
    return False


def _freeze_aware_gap(
    windows: list[int], merged_freezes: list[tuple[int, int]], day: int
) -> int:
    """Days from `day` to the next unfrozen maintenance window (1..MAX_DEFER_GAP)."""
    if not merged_freezes:
        dow = day % 7
        return min(((w - dow) % 7) or 7 for w in windows)

    cap = day + MAX_DEFER_GAP
    cur = day + 1
    f_idx = 0
    n_f = len(merged_freezes)
    while cur <= cap:
        cur_dow = cur % 7
        delta = min((w - cur_dow) % 7 for w in windows)
        cand = cur + delta
        if cand > cap:
            return MAX_DEFER_GAP
        while f_idx < n_f and merged_freezes[f_idx][1] < cand:
            f_idx += 1
        if f_idx < n_f and merged_freezes[f_idx][0] <= cand <= merged_freezes[f_idx][1]:
            cur = merged_freezes[f_idx][1] + 1
        else:
            return cand - day
    return MAX_DEFER_GAP


def compute_plan(
    conn: sqlite3.Connection, day: int, slots: int
) -> list[dict[str, str]]:
    """Compute a deterministic Stage 2 patch plan using exact integer arithmetic.

    Guarantees Stage 2 Rules 3 & 4:
      - Only in-window deployments (day % 7 in windows) that are NOT frozen on `day`
      - Only currently installed (ecosystem, package) pairs
      - Only unyanked released versions strictly newer than installed version
      - Emits original released version text
      - At most one upgrade per (deployment_id, ecosystem, package)
      - Slot counting: each `plain` upgrade = 1 slot; all upgrades of the same
        (wren|heron|crane, package, target_canon) share 1 slot together
      - Total slots <= slots; fewer than slots ONLY when no further allowed upgrade
        closes >= 1 open exposure
    """
    if slots <= 0:
        return []

    dow = day % 7

    # 1. Load future/active freezes grouped by deployment_id.
    freeze_rows = conn.execute(
        "SELECT deployment_id, from_day, until_day FROM freezes WHERE until_day >= ?",
        (day,),
    ).fetchall()
    raw_freezes: dict[str, list[tuple[int, int]]] = {}
    for r in freeze_rows:
        raw_freezes.setdefault(r["deployment_id"], []).append(
            (int(r["from_day"]), int(r["until_day"]))
        )
    freezes_by_dep: dict[str, list[tuple[int, int]]] = {
        dep_id: _merge_intervals(iv) for dep_id, iv in raw_freezes.items()
    }

    # 2. Identify eligible deployments (in-window AND unfrozen today) with freeze-aware gap.
    dep_rows = conn.execute(
        "SELECT deployment_id, criticality, windows_json FROM deployments"
    ).fetchall()
    eligible_deps: dict[str, tuple[int, int]] = {}
    for row in dep_rows:
        dep_id = row["deployment_id"]
        windows: list[int] = json.loads(row["windows_json"])
        if dow not in windows:
            continue
        dep_freezes = freezes_by_dep.get(dep_id, [])
        if _is_frozen_on(dep_freezes, day):
            continue
        eligible_deps[dep_id] = (
            int(row["criticality"]),
            _freeze_aware_gap(windows, dep_freezes, day),
        )
    if not eligible_deps:
        return []

    # 3. Load open exposures on eligible deployments grouped by (dep_id, eco, pkg).
    exp_rows = conn.execute(
        """
        SELECT
            e.deployment_id,
            e.advisory_id,
            e.ecosystem,
            e.package,
            e.fix_by,
            dp.version
        FROM exposures e
        JOIN deployment_packages dp
            ON dp.deployment_id = e.deployment_id
           AND dp.ecosystem = e.ecosystem
           AND dp.package = e.package
        """
    ).fetchall()

    open_by_dp: dict[
        tuple[str, str, str], tuple[ParsedVersion, list[tuple[str, int]]]
    ] = {}
    relevant_pkgs: set[tuple[str, str]] = set()
    for row in exp_rows:
        dep_id = row["deployment_id"]
        if dep_id not in eligible_deps:
            continue
        eco = row["ecosystem"]
        pkg = row["package"]
        dp_key = (dep_id, eco, pkg)
        fix_by = int(row["fix_by"])
        entry = open_by_dp.get(dp_key)
        if entry is None:
            cur_pv = parse_version(eco, row["version"])
            open_by_dp[dp_key] = (cur_pv, [(row["advisory_id"], fix_by)])
            relevant_pkgs.add((eco, pkg))
        else:
            entry[1].append((row["advisory_id"], fix_by))

    if not relevant_pkgs:
        return []

    # 4. Load unyanked releases for relevant (ecosystem, package) sorted in ecosystem order.
    pkgs_by_eco: dict[str, list[str]] = {}
    for eco, pkg in relevant_pkgs:
        pkgs_by_eco.setdefault(eco, []).append(pkg)

    rel_parsed_by_ep: dict[tuple[str, str], list[ParsedVersion]] = {
        ep: [] for ep in relevant_pkgs
    }
    rel_strs_by_ep: dict[tuple[str, str], list[str]] = {
        ep: [] for ep in relevant_pkgs
    }

    for eco, pkg_list in pkgs_by_eco.items():
        pkg_list.sort()
        for offset in range(0, len(pkg_list), 500):
            chunk = pkg_list[offset : offset + 500]
            placeholders = ",".join("?" for _ in chunk)
            rows = conn.execute(
                f"SELECT package, version FROM releases "
                f"WHERE ecosystem = ? AND yanked_day IS NULL AND package IN ({placeholders})",
                [eco, *chunk],
            ).fetchall()
            grouped: dict[str, list[ParsedVersion]] = {}
            for r in rows:
                p = r["package"]
                grouped.setdefault(p, []).append(parse_version(eco, r["version"]))
            for p, pvs in grouped.items():
                pvs.sort()
                rel_parsed_by_ep[(eco, p)] = pvs
                rel_strs_by_ep[(eco, p)] = [pv.text for pv in pvs]

    # 5. Load advisories for relevant (ecosystem, package) and precompute release bitmasks.
    advs_by_ep: dict[tuple[str, str], list[_AdvInfo]] = {ep: [] for ep in relevant_pkgs}
    adv_bit_by_ep: dict[tuple[str, str], dict[str, int]] = {
        ep: {} for ep in relevant_pkgs
    }
    rel_masks_by_ep: dict[tuple[str, str], list[int]] = {
        ep: [0] * len(rel_parsed_by_ep[ep]) for ep in relevant_pkgs
    }

    for eco, pkg_list in pkgs_by_eco.items():
        for offset in range(0, len(pkg_list), 500):
            chunk = pkg_list[offset : offset + 500]
            placeholders = ",".join("?" for _ in chunk)
            adv_rows = conn.execute(
                f"SELECT advisory_id, package, ranges_json, severity, likelihood, exploited_day "
                f"FROM advisories WHERE ecosystem = ? AND package IN ({placeholders})",
                [eco, *chunk],
            ).fetchall()
            for r in adv_rows:
                ep = (eco, r["package"])
                pvs = rel_parsed_by_ep[ep]
                adv_list = advs_by_ep[ep]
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
                adv_bit_by_ep[ep][adv_info.advisory_id] = bit_idx

                if not pvs:
                    continue
                bit_flag = 1 << bit_idx
                masks = rel_masks_by_ep[ep]
                ranges = parse_stored_ranges(eco, r["ranges_json"])
                n_rels = len(pvs)
                for intro, fixed in ranges:
                    lo = 0 if intro is None else bisect.bisect_left(pvs, intro)
                    hi = n_rels if fixed is None else bisect.bisect_left(pvs, fixed)
                    for i in range(lo, hi):
                        masks[i] |= bit_flag

    # Precompute dominant target release indices per (eco, pkg):
    # For any identical vulnerability bitmask, the newest unyanked release dominates
    # older ones with the same bitmask (strictly larger set of upgradable deployments
    # and strictly newer tie-breaker).
    dom_indices_by_ep: dict[tuple[str, str], list[int]] = {}
    for ep, masks in rel_masks_by_ep.items():
        seen_masks: set[int] = set()
        doms: list[int] = []
        for idx in range(len(masks) - 1, -1, -1):
            m = masks[idx]
            if m not in seen_masks:
                seen_masks.add(m)
                doms.append(idx)
        doms.reverse()
        dom_indices_by_ep[ep] = doms

    # 6. Build plain single-slot candidates, shared-slot cohorts, and Rule-4 fallback options.
    dp_keys: list[tuple[str, str, str]] = sorted(open_by_dp.keys())
    # cohort_key = (eco, pkg, target_idx) -> list[(dp_id, net_score, net_today, remaining)]
    cohorts: dict[tuple[str, str, int], list[tuple[int, int, int, int]]] = {}
    # plain single-slot beneficial candidates: (dp_id, target_idx, net_score, net_today, remaining)
    plain_positive: list[tuple[int, int, int, int, int]] = []
    # For every dp_id with >=1 exposure-closing target, store all valid fallback targets sorted best-first:
    # dp_id -> list[(net_score, net_today, -remaining, target_idx)]
    all_valid_by_dp: dict[int, list[tuple[int, int, int, int]]] = {}

    for dp_id, dp_key in enumerate(dp_keys):
        dep_id, eco, pkg = dp_key
        ep = (eco, pkg)
        pvs = rel_parsed_by_ep[ep]
        if not pvs:
            continue
        cur_pv, open_list = open_by_dp[dp_key]
        start_idx = bisect.bisect_right(pvs, cur_pv)
        n_rels = len(pvs)
        if start_idx >= n_rels:
            continue

        crit, gap = eligible_deps[dep_id]
        adv_list = advs_by_ep[ep]
        adv_bit_map = adv_bit_by_ep[ep]
        rel_masks = rel_masks_by_ep[ep]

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
            open_multi_score[bit_idx] = (
                crit * adv.severity * adv.exp_scale * time_factor
            )
            today_overdue_mult = 5 if day > fix_by else 1
            open_today_weight[bit_idx] = (
                crit * adv.severity * adv.today_exp_mult * today_overdue_mult
            )

        doms = dom_indices_by_ep[ep]
        dom_pos = bisect.bisect_left(doms, start_idx)
        if dom_pos >= len(doms):
            continue

        valid_targets: list[tuple[int, int, int, int]] = []
        best_plain: tuple[int, int, int, int] | None = None

        for idx in doms[dom_pos:]:
            target_mask = rel_masks[idx]
            closed_mask = open_mask & ~target_mask
            if closed_mask == 0:
                continue

            net_score = 0
            net_today = 0
            m = closed_mask
            while m:
                lsb = m & -m
                bit_idx = lsb.bit_length() - 1
                net_score += open_multi_score[bit_idx]
                net_today += open_today_weight[bit_idx]
                m ^= lsb

            opened_mask = target_mask & ~open_mask
            m = opened_mask
            while m:
                lsb = m & -m
                bit_idx = lsb.bit_length() - 1
                adv = adv_list[bit_idx]
                new_fix_by = day + sla_days_for_severity(adv.severity)
                new_overdue_days = max(0, min(gap, end_day - new_fix_by))
                new_time_factor = gap + 4 * new_overdue_days
                net_score -= crit * adv.severity * adv.exp_scale * new_time_factor
                net_today -= crit * adv.severity * adv.today_exp_mult
                m ^= lsb

            remaining_count = target_mask.bit_count()
            t_tuple = (net_score, net_today, -remaining_count, idx)
            valid_targets.append(t_tuple)

            if eco == "plain":
                if best_plain is None or t_tuple > best_plain:
                    best_plain = t_tuple
            else:
                # Include in shared-slot cohort when beneficial or zero-regression zero-weight closure
                if net_score > 0 or (net_score == 0 and opened_mask == 0):
                    cohorts.setdefault((eco, pkg, idx), []).append(
                        (dp_id, net_score, net_today, remaining_count)
                    )

        if valid_targets:
            valid_targets.sort(reverse=True)
            all_valid_by_dp[dp_id] = valid_targets

        if eco == "plain" and best_plain is not None:
            b_score, b_today, b_neg_rem, b_idx = best_plain
            if b_score > 0:
                plain_positive.append((dp_id, b_idx, b_score, b_today, -b_neg_rem))

    # 7. Greedy per-slot selection via max-heap with exact lazy invalidation.
    # Heap key (min-heap on negated priority):
    #   (-total_score, -total_today, total_remaining, kind_tie, eco, pkg, tie_id, extra)
    # kind_tie: 0 for cohort, 1 for plain
    heap: list[tuple[int, int, int, int, str, str, int, int]] = []
    # extra: for plain = target_idx; for cohort = pkg_epoch at push time
    # tie_id: for plain = dp_id; for cohort = -target_idx (newest version wins ties)
    pkg_epoch: dict[tuple[str, str], int] = {}

    for dp_id, target_idx, score, today_w, rem in plain_positive:
        dep_id, eco, pkg = dp_keys[dp_id]
        heapq.heappush(
            heap, (-score, -today_w, rem, 1, eco, pkg, dp_id, target_idx)
        )

    for (eco, pkg, target_idx), members in cohorts.items():
        tot_score = 0
        tot_today = 0
        tot_rem = 0
        for _dp_id, sc, td, rm in members:
            tot_score += sc
            tot_today += td
            tot_rem += rm
        if tot_score <= 0:
            continue
        heapq.heappush(
            heap, (-tot_score, -tot_today, tot_rem, 0, eco, pkg, -target_idx, 0)
        )

    upgraded: list[bool] = [False] * len(dp_keys)
    chosen_upgrades: list[tuple[str, str, str, str]] = []
    active_shared_slots: set[tuple[str, str, int]] = set()
    used_slots = 0

    while used_slots < slots and heap:
        neg_sc, neg_td, tot_rem, kind, eco, pkg, tie_id, extra = heapq.heappop(heap)
        if kind == 1:
            # Plain single-slot upgrade
            dp_id = tie_id
            target_idx = extra
            if upgraded[dp_id]:
                continue
            dep_id, _, _ = dp_keys[dp_id]
            upgraded[dp_id] = True
            used_slots += 1
            chosen_upgrades.append(
                (dep_id, eco, pkg, rel_strs_by_ep[(eco, pkg)][target_idx])
            )
        else:
            # Shared-slot cohort for (eco, pkg, target_idx)
            target_idx = -tie_id
            ep = (eco, pkg)
            cur_epoch = pkg_epoch.get(ep, 0)
            if extra != cur_epoch:
                # Recompute over remaining un-upgraded deployments in this cohort
                new_sc = 0
                new_td = 0
                new_rem = 0
                for m_dp_id, sc, td, rm in cohorts[(eco, pkg, target_idx)]:
                    if not upgraded[m_dp_id]:
                        new_sc += sc
                        new_td += td
                        new_rem += rm
                if new_sc > 0:
                    heapq.heappush(
                        heap,
                        (-new_sc, -new_td, new_rem, 0, eco, pkg, -target_idx, cur_epoch),
                    )
                continue

            members = [
                m_dp_id
                for m_dp_id, _sc, _td, _rm in cohorts[(eco, pkg, target_idx)]
                if not upgraded[m_dp_id]
            ]
            if not members:
                continue
            ver_str = rel_strs_by_ep[ep][target_idx]
            for m_dp_id in members:
                dep_id, _, _ = dp_keys[m_dp_id]
                upgraded[m_dp_id] = True
                chosen_upgrades.append((dep_id, eco, pkg, ver_str))
            active_shared_slots.add((eco, pkg, target_idx))
            pkg_epoch[ep] = cur_epoch + 1
            used_slots += 1

    # 8. Rule-4 fallback: if used_slots < slots, no un-upgraded (dep, eco, pkg) may remain
    #    with an allowed exposure-closing upgrade.
    if used_slots < slots:
        remaining_fallbacks: list[tuple[int, int, int, str, str, str, int]] = []
        for dp_id, valid_targets in all_valid_by_dp.items():
            if upgraded[dp_id]:
                continue
            dep_id, eco, pkg = dp_keys[dp_id]
            best_sc, best_td, best_neg_rem, best_idx = valid_targets[0]
            remaining_fallbacks.append(
                (-best_sc, -best_td, -best_neg_rem, dep_id, eco, pkg, dp_id)
            )
        remaining_fallbacks.sort()

        # Pass 1: take least-harmful upgrades that consume 1 slot until slots are full.
        deferred_zero_slot: list[tuple[int, int]] = []
        for _nsc, _ntd, _rem, dep_id, eco, pkg, dp_id in remaining_fallbacks:
            if used_slots >= slots:
                break
            if upgraded[dp_id]:
                continue
            valid_targets = all_valid_by_dp[dp_id]
            if eco == "plain":
                target_idx = valid_targets[0][3]
                upgraded[dp_id] = True
                used_slots += 1
                chosen_upgrades.append(
                    (dep_id, eco, pkg, rel_strs_by_ep[(eco, pkg)][target_idx])
                )
            else:
                # Prefer a non-active slot if available so we fill slot budget without
                # needlessly regressing extra deployments; otherwise defer to pass 2.
                chosen_new: int | None = None
                for _sc, _td, _nr, tidx in valid_targets:
                    if (eco, pkg, tidx) not in active_shared_slots:
                        chosen_new = tidx
                        break
                if chosen_new is not None:
                    upgraded[dp_id] = True
                    active_shared_slots.add((eco, pkg, chosen_new))
                    used_slots += 1
                    chosen_upgrades.append(
                        (dep_id, eco, pkg, rel_strs_by_ep[(eco, pkg)][chosen_new])
                    )
                else:
                    deferred_zero_slot.append((dp_id, valid_targets[0][3]))

        # Pass 2: if used_slots is STILL < slots, add any remaining Rule-4 witnesses
        # that piggyback onto already-active shared slots (0 additional slots).
        if used_slots < slots:
            for dp_id, target_idx in deferred_zero_slot:
                if upgraded[dp_id]:
                    continue
                dep_id, eco, pkg = dp_keys[dp_id]
                upgraded[dp_id] = True
                chosen_upgrades.append(
                    (dep_id, eco, pkg, rel_strs_by_ep[(eco, pkg)][target_idx])
                )

    chosen_upgrades.sort(key=lambda item: (item[0], item[1], item[2]))
    return [
        {
            "deployment_id": dep_id,
            "ecosystem": eco,
            "package": pkg,
            "version": ver_str,
        }
        for dep_id, eco, pkg, ver_str in chosen_upgrades
    ]

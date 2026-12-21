"""Exact-integer Stage 3 dependency-aware coordinated patch planner.

Implements Stage 3 Rules 3 & 4 (simultaneous per-deployment upgrades, outgoing and
incoming `requires` checks across all releases including yanked non-upgraded packages,
shared slots for wren/heron/crane, yanks, freezes, exact slot-maximality) with exact
integer multi-day risk scoring and <1 s max-scale latency.
"""

from __future__ import annotations

import bisect
import heapq
import json
import sqlite3
from collections import deque
from dataclasses import dataclass
from typing import Any

from .validation import parse_stored_ranges, sla_days_for_severity
from .versions import ParsedVersion, parse_version

EXPLOITED_SCALE = 10_000
BASE_UNEXPLOITED_SCALE = 1_000
MAX_DEFER_GAP = 90
PHASE1_NODE_LIMIT = 100
PHASE1_MAX_SOLUTIONS = 1
PHASE1_MAX_SEEDS_FAIL = 4
PHASE1_MAX_SEEDS_PER_STATE = 5


@dataclass(frozen=True)
class _AdvInfo:
    advisory_id: str
    severity: int
    likelihood: int
    is_exploited: bool
    exp_scale: int
    today_exp_mult: int
    sev_exp_scale: int
    sev_today_mult: int
    new_fix_by: int


@dataclass(frozen=True)
class _BundleSol:
    """A Rule-3-valid set of local upgrades on one connected component."""

    upgrades: tuple[tuple[int, int], ...]  # sorted (local_pkg_id, global_rel_idx)
    net_score: int
    net_today: int
    rem_count: int
    opened_any: bool
    extra_slots: int
    slot_keys: frozenset[tuple[str, str, int]]  # non-plain (eco, pkg, global_idx)
    plain_count: int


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
        if (
            f_idx < n_f
            and merged_freezes[f_idx][0] <= cand <= merged_freezes[f_idx][1]
        ):
            cur = merged_freezes[f_idx][1] + 1
        else:
            return cand - day
    return MAX_DEFER_GAP


def _pv_in_bounds(
    pv: ParsedVersion,
    intro: ParsedVersion | None,
    fixed: ParsedVersion | None,
) -> bool:
    return (intro is None or pv >= intro) and (fixed is None or pv < fixed)


def _unaccepted_time_factor(
    day: int, gap: int, fix_by: int, acc_until: int | None
) -> tuple[int, int]:
    """Return (multi_day_factor, today_mult) over [day, day + gap - 1] honoring acceptance."""
    end_day = day + gap - 1
    if acc_until is not None:
        if acc_until >= end_day:
            return 0, 0
        unacc_start = acc_until + 1
        unacc_days = end_day - acc_until
        ov_start = unacc_start if unacc_start > fix_by + 1 else (fix_by + 1)
        ov_days = (end_day - ov_start + 1) if end_day >= ov_start else 0
        return unacc_days + 4 * ov_days, 0
    ov = end_day - fix_by
    if ov <= 0:
        tf = gap
    elif ov >= gap:
        tf = 5 * gap
    else:
        tf = gap + 4 * ov
    td_m = 5 if day > fix_by else 1
    return tf, td_m


def _ratio_better(
    score1: int,
    today1: int,
    cost1: int,
    rem1: int,
    tie1: Any,
    score2: int,
    today2: int,
    cost2: int,
    rem2: int,
    tie2: Any,
) -> bool:
    """Exact-integer comparison: higher score/cost, then today/cost, smaller cost, fewer rem, tie."""
    if cost1 == cost2:
        if score1 != score2:
            return score1 > score2
        if today1 != today2:
            return today1 > today2
    else:
        lhs = score1 * cost2
        rhs = score2 * cost1
        if lhs != rhs:
            return lhs > rhs
        tlhs = today1 * cost2
        trhs = today2 * cost1
        if tlhs != trhs:
            return tlhs > trhs
    if cost1 != cost2:
        return cost1 < cost2
    if rem1 != rem2:
        return rem1 < rem2
    return tie1 < tie2


class _MoveKey:
    """Exact-integer min-heap entry (best move pops first)."""

    __slots__ = ("score", "today", "cost", "rem", "tie", "kind", "payload", "epoch")

    def __init__(
        self,
        score: int,
        today: int,
        cost: int,
        rem: int,
        tie: Any,
        kind: int,
        payload: Any,
        epoch: int,
    ) -> None:
        self.score = score
        self.today = today
        self.cost = cost
        self.rem = rem
        self.tie = tie
        self.kind = kind
        self.payload = payload
        self.epoch = epoch

    def __lt__(self, other: _MoveKey) -> bool:
        s1 = self.score
        s2 = other.score
        if (s1 > 0) != (s2 > 0):
            return s1 > s2
        c1 = self.cost
        c2 = other.cost
        if c1 == c2:
            if s1 != s2:
                return s1 > s2
            if self.today != other.today:
                return self.today > other.today
        else:
            lhs = s1 * c2
            rhs = s2 * c1
            if lhs != rhs:
                return lhs > rhs
            tlhs = self.today * c2
            trhs = other.today * c1
            if tlhs != trhs:
                return tlhs > trhs
        if c1 != c2:
            return c1 < c2
        if self.rem != other.rem:
            return self.rem < other.rem
        return self.tie < other.tie


class _GlobalTables:
    """Shared read-only global release, advisory, requirement, and unscaled-score tables."""

    __slots__ = (
        "day",
        "rel_parsed_by_ep",
        "rel_strs_by_ep",
        "rel_reqs_by_ep",
        "rel_masks_by_ep",
        "all_rel_reqs_by_epc",
        "advs_by_ep",
        "adv_bit_by_ep",
        "mask_groups_by_ep",
        "zero_adv_mask_by_ep",
        "nodeps_dom_mask_by_ep",
        "rels_requiring_by_ep",
        "out_reqs_by_ep_target",
        "global_in_compat",
        "stay_ok_cache",
        "opened_pen_cache",
        "unscaled_score_cache",
    )

    def __init__(
        self,
        day: int,
        rel_parsed_by_ep: dict[tuple[str, str], list[ParsedVersion]],
        rel_strs_by_ep: dict[tuple[str, str], list[str]],
        rel_reqs_by_ep: dict[tuple[str, str], list[list[tuple[str, int]]]],
        rel_masks_by_ep: dict[tuple[str, str], list[int]],
        all_rel_reqs_by_epc: dict[tuple[str, str, str], list[tuple[str, int]]],
        advs_by_ep: dict[tuple[str, str], list[_AdvInfo]],
        adv_bit_by_ep: dict[tuple[str, str], dict[str, int]],
        mask_groups_by_ep: dict[tuple[str, str], list[tuple[int, int]]],
        zero_adv_mask_by_ep: dict[tuple[str, str], int],
        nodeps_dom_mask_by_ep: dict[tuple[str, str], int],
        rels_requiring_by_ep: dict[tuple[str, str], dict[str, int]],
        out_reqs_by_ep_target: dict[
            tuple[str, str],
            dict[str, list[tuple[int, ParsedVersion | None, ParsedVersion | None]]],
        ],
        global_in_compat: dict[tuple[str, str], list[list[tuple[str, int]]]],
    ) -> None:
        self.day = day
        self.rel_parsed_by_ep = rel_parsed_by_ep
        self.rel_strs_by_ep = rel_strs_by_ep
        self.rel_reqs_by_ep = rel_reqs_by_ep
        self.rel_masks_by_ep = rel_masks_by_ep
        self.all_rel_reqs_by_epc = all_rel_reqs_by_epc
        self.advs_by_ep = advs_by_ep
        self.adv_bit_by_ep = adv_bit_by_ep
        self.mask_groups_by_ep = mask_groups_by_ep
        self.zero_adv_mask_by_ep = zero_adv_mask_by_ep
        self.nodeps_dom_mask_by_ep = nodeps_dom_mask_by_ep
        self.rels_requiring_by_ep = rels_requiring_by_ep
        self.out_reqs_by_ep_target = out_reqs_by_ep_target
        self.global_in_compat = global_in_compat
        self.stay_ok_cache: dict[tuple[str, str, str, str], int] = {}
        self.opened_pen_cache: dict[
            tuple[str, str, int, int, tuple[tuple[int, int], ...]], tuple[int, int]
        ] = {}
        self.unscaled_score_cache: dict[
            tuple[
                str,
                str,
                int,
                tuple[tuple[int, int, int, bool], ...],
                tuple[tuple[int, int], ...],
            ],
            tuple[int, int, int, dict[int, tuple[int, int, bool, bool, int]]],
        ] = {}

    def stay_ok_mask(
        self,
        eco: str,
        pkg_p: str,
        pkg_q: str,
        cur_pv_q: ParsedVersion,
        cur_canon_q: str,
    ) -> int:
        """Bitmask of global releases of (eco, pkg_p) whose req on pkg_q accepts cur_pv_q."""
        key = (eco, pkg_p, pkg_q, cur_canon_q)
        cached = self.stay_ok_cache.get(key)
        if cached is not None:
            return cached
        ep = (eco, pkg_p)
        n = len(self.rel_parsed_by_ep[ep])
        ok_mask = (1 << n) - 1
        entries = self.out_reqs_by_ep_target.get(ep, {}).get(pkg_q)
        if entries:
            for gidx_p, intro, fixed in entries:
                if not _pv_in_bounds(cur_pv_q, intro, fixed):
                    ok_mask &= ~(1 << gidx_p)
        self.stay_ok_cache[key] = ok_mask
        return ok_mask

    def opened_penalty(
        self,
        eco: str,
        pkg: str,
        gap: int,
        opened_m: int,
        opened_acc_sig: tuple[tuple[int, int], ...] = (),
    ) -> tuple[int, int]:
        """Return unscaled (score_pen, today_pen) for newly-opened advisories in opened_m."""
        key = (eco, pkg, gap, opened_m, opened_acc_sig)
        hit = self.opened_pen_cache.get(key)
        if hit is not None:
            return hit
        adv_list = self.advs_by_ep[(eco, pkg)]
        acc_lookup = dict(opened_acc_sig) if opened_acc_sig else None
        day = self.day
        sc_p = 0
        td_p = 0
        m = opened_m
        while m:
            lsb = m & -m
            bidx = lsb.bit_length() - 1
            adv = adv_list[bidx]
            acc_u = acc_lookup.get(bidx) if acc_lookup is not None else None
            tf, td_m = _unaccepted_time_factor(day, gap, adv.new_fix_by, acc_u)
            sc_p += adv.sev_exp_scale * tf
            td_p += adv.sev_today_mult * td_m
            m ^= lsb
        hit = (sc_p, td_p)
        self.opened_pen_cache[key] = hit
        return hit

    def get_unscaled_scores(
        self,
        eco: str,
        pkg: str,
        gap: int,
        exp_list: list[tuple[str, int, int | None]] | None,
        dep_acc_map: dict[str, int] | None = None,
    ) -> tuple[int, int, int, dict[int, tuple[int, int, bool, bool, int]]]:
        """Cached unscaled (crit=1) score table honoring Stage-4 acceptances and Rule 4."""
        ep = (eco, pkg)
        adv_bit_map = self.adv_bit_by_ep.get(ep, {})
        day = self.day

        if exp_list:
            sig_items: list[tuple[int, int, int, bool]] = []
            open_bidx: set[int] = set()
            for adv_id, fix_by, acc_until in exp_list:
                bidx = adv_bit_map[adv_id]
                open_bidx.add(bidx)
                tf, td_m = _unaccepted_time_factor(day, gap, fix_by, acc_until)
                sig_items.append((bidx, tf, td_m, acc_until is None))
            if len(sig_items) > 1:
                sig_items.sort()
            open_sig = tuple(sig_items)
        else:
            open_bidx = set()
            open_sig = ()

        if dep_acc_map and adv_bit_map:
            end_day = day + gap - 1
            acc_items: list[tuple[int, int]] = []
            # Iterate adv_bit_map (few advisories per pkg) instead of dep_acc_map (whole dep),
            # and keep only non-open advisories (opened_acc_sig is only used for opened_m).
            for aid, bidx in adv_bit_map.items():
                if bidx in open_bidx:
                    continue
                until_d = dep_acc_map.get(aid)
                if until_d is not None:
                    acc_items.append((bidx, end_day if until_d >= end_day else until_d))
            if len(acc_items) > 1:
                acc_items.sort()
            opened_acc_sig = tuple(acc_items)
        else:
            opened_acc_sig = ()

        ckey = (eco, pkg, gap, open_sig, opened_acc_sig)
        hit = self.unscaled_score_cache.get(ckey)
        if hit is not None:
            return hit

        adv_list = self.advs_by_ep.get(ep, ())
        groups = self.mask_groups_by_ep.get(ep, ())

        o_mask = 0
        profit_o_mask = 0
        r4_o_mask = 0
        tot_open_multi = 0
        tot_open_today = 0
        open_multi: dict[int, int] = {}
        open_today: dict[int, int] = {}
        for bidx, tf, td_m, in_r4 in open_sig:
            bit = 1 << bidx
            o_mask |= bit
            adv = adv_list[bidx]
            om = adv.sev_exp_scale * tf
            ot = adv.sev_today_mult * td_m
            open_multi[bidx] = om
            open_today[bidx] = ot
            tot_open_multi += om
            tot_open_today += ot
            if in_r4:
                r4_o_mask |= bit
                profit_o_mask |= bit
            elif om > 0:
                profit_o_mask |= bit

        sc_map: dict[int, tuple[int, int, bool, bool, int]] = {}
        c_mask = 0
        r4_c_mask = 0
        for t_mask, gmask in groups:
            if t_mask == 0:
                closes_profit = profit_o_mask != 0
                closes_r4 = r4_o_mask != 0
                if closes_profit:
                    c_mask |= gmask
                if closes_r4:
                    r4_c_mask |= gmask
                sc_map[0] = (
                    tot_open_multi if o_mask != 0 else 0,
                    tot_open_today if o_mask != 0 else 0,
                    closes_profit,
                    False,
                    0,
                )
                continue
            closed_m = o_mask & ~t_mask
            opened_m = t_mask & ~o_mask
            if closed_m == o_mask:
                sc = tot_open_multi
                td = tot_open_today
            else:
                sc = 0
                td = 0
                m = closed_m
                while m:
                    lsb = m & -m
                    bidx = lsb.bit_length() - 1
                    sc += open_multi[bidx]
                    td += open_today[bidx]
                    m ^= lsb
            if opened_m:
                sc_p, td_p = self.opened_penalty(
                    eco, pkg, gap, opened_m, opened_acc_sig
                )
                sc -= sc_p
                td -= td_p
            closes_profit = (profit_o_mask & ~t_mask) != 0
            if closes_profit:
                c_mask |= gmask
            if (r4_o_mask & ~t_mask) != 0:
                r4_c_mask |= gmask
            sc_map[t_mask] = (sc, td, closes_profit, opened_m != 0, t_mask.bit_count())

        res = (o_mask, c_mask, r4_c_mask, sc_map)
        self.unscaled_score_cache[ckey] = res
        return res


class _CompState:
    """Exact binary CSP + scoring state for one connected component of (deployment, ecosystem)."""

    __slots__ = (
        "state_id",
        "dep_id",
        "eco",
        "crit",
        "gap",
        "day",
        "gt",
        "pkgs",
        "pkg_to_id",
        "n_pkgs",
        "has_deps",
        "base_dom",
        "sv_mask",
        "stay_allows_in",
        "stay_ok_out",
        "stay_ok_map",
        "adj",
        "open_mask",
        "open_exposures_local",
        "dep_acc_map",
        "closes_any_mask",
        "r4_closes_mask",
        "base_score_by_mask",
        "committed",
        "remaining_open_pkgs",
        "r4_open_pkgs",
        "cached_bundles",
        "had_failed_bundle",
        "epoch",
        "r4_dead_budget",
    )

    def __init__(
        self,
        state_id: int,
        dep_id: str,
        eco: str,
        crit: int,
        gap: int,
        day: int,
        gt: _GlobalTables,
        pkgs: list[str],
        cur_pvs: list[ParsedVersion],
        cur_canons: list[str],
        base_dom: list[int],
        open_exposures: dict[str, list[tuple[str, int, int | None]]],
        dep_acc_map: dict[str, int] | None = None,
        stay_allows_in: Any = None,
        stay_ok_out: Any = None,
        stay_ok_map: Any = None,
        adj: Any = None,
    ) -> None:
        self.state_id = state_id
        self.dep_id = dep_id
        self.eco = eco
        self.crit = crit
        self.gap = gap
        self.day = day
        self.gt = gt

        n_pkgs = len(pkgs)
        self.n_pkgs = n_pkgs
        self.pkgs = pkgs
        self.pkg_to_id = {p: i for i, p in enumerate(pkgs)}
        has_deps = n_pkgs > 1
        self.has_deps = has_deps
        self.base_dom = base_dom
        self.dep_acc_map = dep_acc_map

        if has_deps:
            assert stay_allows_in is not None
            self.stay_allows_in = stay_allows_in
            self.stay_ok_out = stay_ok_out
            self.stay_ok_map = stay_ok_map
            self.adj = adj
        else:
            self.stay_allows_in = ((),)
            self.stay_ok_out = ((),)
            self.stay_ok_map = ((),)
            self.adj = ((),)

        self.open_mask = [0] * n_pkgs
        self.open_exposures_local: list[list[tuple[str, int, int | None]] | None] = [
            None
        ] * n_pkgs
        self.closes_any_mask = [0] * n_pkgs
        self.r4_closes_mask = [0] * n_pkgs
        self.base_score_by_mask: list[
            dict[int, tuple[int, int, bool, bool, int]] | None
        ] = [None] * n_pkgs
        self.committed: dict[int, int] = {}
        self.remaining_open_pkgs: set[int] = set()
        self.r4_open_pkgs: set[int] = set()

        for i, pkg in enumerate(pkgs):
            exp_list = open_exposures.get(pkg)
            if not exp_list or not base_dom[i]:
                continue
            self.open_exposures_local[i] = exp_list
            o_m, c_m, r4_m, sc_map = gt.get_unscaled_scores(
                eco, pkg, gap, exp_list, dep_acc_map
            )
            self.open_mask[i] = o_m
            self.closes_any_mask[i] = c_m
            self.r4_closes_mask[i] = r4_m
            self.base_score_by_mask[i] = sc_map
            if c_m & base_dom[i]:
                self.remaining_open_pkgs.add(i)
            if r4_m & base_dom[i]:
                self.r4_open_pkgs.add(i)

        self.sv_mask = [self.compute_sv_mask(i) for i in range(n_pkgs)]
        self.cached_bundles: list[_BundleSol] = []
        self.had_failed_bundle = False
        self.epoch = 0
        self.r4_dead_budget = -1

    def _ensure_base_scores(self, i: int) -> dict[int, tuple[int, int, bool, bool, int]]:
        sc_map = self.base_score_by_mask[i]
        if sc_map is None:
            o_m, c_m, r4_m, sc_map = self.gt.get_unscaled_scores(
                self.eco,
                self.pkgs[i],
                self.gap,
                self.open_exposures_local[i],
                self.dep_acc_map,
            )
            self.open_mask[i] = o_m
            self.closes_any_mask[i] = c_m
            self.r4_closes_mask[i] = r4_m
            self.base_score_by_mask[i] = sc_map
        return sc_map

    def pkg_cand_score(self, i: int, gidx: int) -> tuple[int, int, bool, bool, int]:
        """Return crit-scaled (net_score, net_today, closes_any, opened_any, rem_count)."""
        sc_map = self.base_score_by_mask[i]
        if sc_map is None:
            sc_map = self._ensure_base_scores(i)
        t_mask = self.gt.rel_masks_by_ep[(self.eco, self.pkgs[i])][gidx]
        bsc, btd, cl, op, rc = sc_map[t_mask]
        c = self.crit
        return c * bsc, c * btd, cl, op, rc

    def compute_sv_mask(self, i: int) -> int:
        """Exact bitmask of standalone-valid global release indices for pkg i."""
        if i in self.committed:
            return 0
        m = self.base_dom[i]
        if not m or not self.has_deps:
            return m
        committed = self.committed
        for u, gmask_i in self.stay_allows_in[i]:
            if u not in committed:
                m &= gmask_i
                if not m:
                    return 0
        for j, ok_gmask_i in self.stay_ok_out[i]:
            if j not in committed:
                m &= ok_gmask_i
                if not m:
                    return 0
        return m

    def commit(
        self, upgrades_local: tuple[tuple[int, int], ...] | list[tuple[int, int]]
    ) -> tuple[list[tuple[int, int, int]], bool]:
        """Commit upgrades; return (changed_sv_for_exposed_neighbors, any_neighbor_changed)."""
        eco = self.eco
        for i, gi in upgrades_local:
            assert i not in self.committed
            self.committed[i] = gi
            self.remaining_open_pkgs.discard(i)
            self.r4_open_pkgs.discard(i)
            self.base_dom[i] = 1 << gi
            self.sv_mask[i] = 0

        changed_sv: list[tuple[int, int, int]] = []
        any_nb_changed = False
        if self.has_deps:
            rel_reqs_by_ep = self.gt.rel_reqs_by_ep
            global_in_compat = self.gt.global_in_compat
            pkg_to_id = self.pkg_to_id
            committed = self.committed
            affected: set[int] = set()

            for i, gi in upgrades_local:
                ep = (eco, self.pkgs[i])
                for rpkg, gmask_r in rel_reqs_by_ep[ep][gi]:
                    r = pkg_to_id.get(rpkg)
                    if r is not None and r not in committed:
                        old_bd = self.base_dom[r]
                        new_bd = old_bd & gmask_r
                        if new_bd != old_bd:
                            self.base_dom[r] = new_bd
                            any_nb_changed = True
                for upkg, compat_u in global_in_compat[ep][gi]:
                    u = pkg_to_id.get(upkg)
                    if u is not None and u not in committed:
                        old_bd = self.base_dom[u]
                        new_bd = old_bd & compat_u
                        if new_bd != old_bd:
                            self.base_dom[u] = new_bd
                            any_nb_changed = True
                for nb in self.adj[i]:
                    if nb not in committed:
                        affected.add(nb)

            for v in affected:
                old_sv = self.sv_mask[v]
                new_sv = self.compute_sv_mask(v)
                if new_sv != old_sv:
                    self.sv_mask[v] = new_sv
                    any_nb_changed = True
                if v in self.remaining_open_pkgs:
                    if not (self.base_dom[v] & self.closes_any_mask[v]):
                        self.remaining_open_pkgs.discard(v)
                    if new_sv != old_sv:
                        changed_sv.append((v, old_sv, new_sv))
                if v in self.r4_open_pkgs:
                    if not (self.base_dom[v] & self.r4_closes_mask[v]):
                        self.r4_open_pkgs.discard(v)

        self.epoch += 1
        self.r4_dead_budget = -1
        return changed_sv, any_nb_changed

    def make_solution(
        self,
        assigned_items: list[tuple[int, int]],
        active_shared_slots: set[tuple[str, str, int]],
    ) -> _BundleSol:
        assigned_items.sort()
        bsc_sum = 0
        btd_sum = 0
        rc = 0
        opened = False
        extra = 0
        plain_cnt = 0
        skeys: list[tuple[str, str, int]] = []
        eco = self.eco
        rel_masks_by_ep = self.gt.rel_masks_by_ep
        for i, gi in assigned_items:
            sc_map = self.base_score_by_mask[i]
            if sc_map is None:
                sc_map = self._ensure_base_scores(i)
            pkg = self.pkgs[i]
            p_bsc, p_btd, _p_cl, p_op, p_rc = sc_map[rel_masks_by_ep[(eco, pkg)][gi]]
            bsc_sum += p_bsc
            btd_sum += p_btd
            rc += p_rc
            if p_op:
                opened = True
            if eco == "plain":
                extra += 1
                plain_cnt += 1
            else:
                sk = (eco, pkg, gi)
                skeys.append(sk)
                if sk not in active_shared_slots:
                    extra += 1
        c = self.crit
        return _BundleSol(
            upgrades=tuple(assigned_items),
            net_score=c * bsc_sum,
            net_today=c * btd_sum,
            rem_count=rc,
            opened_any=opened,
            extra_slots=extra,
            slot_keys=frozenset(skeys),
            plain_count=plain_cnt,
        )

    def _active_masks(
        self, active_shared_slots: set[tuple[str, str, int]]
    ) -> list[int]:
        if self.eco == "plain" or not active_shared_slots:
            return [0] * self.n_pkgs
        masks = [0] * self.n_pkgs
        eco = self.eco
        for i, bd in enumerate(self.base_dom):
            if i in self.committed or not bd:
                continue
            pkg = self.pkgs[i]
            m = 0
            b = bd
            while b:
                lsb = b & -b
                gi = lsb.bit_length() - 1
                if (eco, pkg, gi) in active_shared_slots:
                    m |= lsb
                b ^= lsb
            masks[i] = m
        return masks

    def solve_seed(
        self,
        seed_i: int,
        seed_g: int,
        max_extra_slots: int,
        active_shared_slots: set[tuple[str, str, int]],
        *,
        min_extra_slots: int = 0,
        optimize_for_phase1: bool = True,
        node_limit: int | None = None,
        active_masks_pre: list[int] | None = None,
        max_solutions: int | None = None,
    ) -> _BundleSol | None:
        """Exact conflict-driven MRV backtracking solver seeded with `(seed_i -> seed_g)`.

        Guaranteed sound and complete (when `node_limit is None`) for Rule 3 & Rule 4.
        """
        if seed_i in self.committed or not ((self.base_dom[seed_i] >> seed_g) & 1):
            return None

        active_masks = (
            active_masks_pre
            if active_masks_pre is not None
            else self._active_masks(active_shared_slots)
        )

        seed_cost = 0 if ((active_masks[seed_i] >> seed_g) & 1) else 1
        if seed_cost > max_extra_slots:
            return None

        eco = self.eco
        pkgs = self.pkgs
        pkg_to_id = self.pkg_to_id
        committed = self.committed
        stay_allows_in = self.stay_allows_in
        stay_ok_map = self.stay_ok_map
        rel_reqs_by_ep = self.gt.rel_reqs_by_ep
        global_in_compat = self.gt.global_in_compat
        rel_masks_by_ep = self.gt.rel_masks_by_ep
        zero_adv_mask_by_ep = self.gt.zero_adv_mask_by_ep

        best_sol: _BundleSol | None = None
        nodes = 0
        limit = node_limit
        sols_found = 0
        stop = False
        failed_states: set[tuple[tuple[int, int], ...]] = set()

        def _propagate_and_search(
            assigned: dict[int, int],
            dom: list[int],
            must_upgrade: set[int],
            extra_used: int,
            pending_assign: list[tuple[int, int]],
        ) -> bool:
            nonlocal best_sol, nodes, sols_found, stop

            while True:
                while pending_assign:
                    q, gq = pending_assign.pop()
                    if q in assigned:
                        if assigned[q] != gq:
                            return False
                        continue
                    if not ((dom[q] >> gq) & 1):
                        return False
                    step_cost = 0 if ((active_masks[q] >> gq) & 1) else 1
                    extra_used += step_cost
                    if extra_used > max_extra_slots:
                        return False
                    assigned[q] = gq
                    must_upgrade.discard(q)
                    dom[q] = 1 << gq

                    ep_q = (eco, pkgs[q])
                    sok_q = stay_ok_map[q]

                    for rpkg, gmask_r in rel_reqs_by_ep[ep_q][gq]:
                        r = pkg_to_id[rpkg]
                        if r in committed:
                            continue
                        if r in assigned:
                            if not ((gmask_r >> assigned[r]) & 1):
                                return False
                        else:
                            new_dom = dom[r] & gmask_r
                            dom[r] = new_dom
                            ok_m = sok_q.get(r)
                            if ok_m is not None and not ((ok_m >> gq) & 1):
                                if new_dom == 0:
                                    return False
                                must_upgrade.add(r)

                    for u, gmask_q in stay_allows_in[q]:
                        if u in committed or u in assigned:
                            continue
                        if not ((gmask_q >> gq) & 1):
                            if dom[u] == 0:
                                return False
                            must_upgrade.add(u)

                    for upkg, compat_u in global_in_compat[ep_q][gq]:
                        u = pkg_to_id.get(upkg)
                        if u is None or u in committed:
                            continue
                        if u in assigned:
                            if not ((compat_u >> assigned[u]) & 1):
                                return False
                        else:
                            new_dom = dom[u] & compat_u
                            dom[u] = new_dom
                            if u in must_upgrade and new_dom == 0:
                                return False

                if not must_upgrade:
                    if extra_used < min_extra_slots:
                        return False
                    sol = self.make_solution(list(assigned.items()), active_shared_slots)
                    sols_found += 1
                    if max_solutions is not None and sols_found >= max_solutions:
                        stop = True
                    if best_sol is None:
                        best_sol = sol
                    elif optimize_for_phase1:
                        if sol.extra_slots == 0 and best_sol.extra_slots > 0:
                            if sol.net_score > 0 or (
                                sol.net_score == 0 and not sol.opened_any
                            ):
                                best_sol = sol
                        elif best_sol.extra_slots == 0 and sol.extra_slots > 0:
                            if not (
                                best_sol.net_score > 0
                                or (best_sol.net_score == 0 and not best_sol.opened_any)
                            ):
                                if sol.net_score > best_sol.net_score:
                                    best_sol = sol
                        elif sol.extra_slots == 0 and best_sol.extra_slots == 0:
                            if (sol.net_score, sol.net_today, -sol.rem_count) > (
                                best_sol.net_score,
                                best_sol.net_today,
                                -best_sol.rem_count,
                            ):
                                best_sol = sol
                        else:
                            if sol.net_score > 0 and best_sol.net_score <= 0:
                                best_sol = sol
                            elif sol.net_score > 0 and best_sol.net_score > 0:
                                if _ratio_better(
                                    sol.net_score,
                                    sol.net_today,
                                    sol.extra_slots,
                                    sol.rem_count,
                                    sol.upgrades,
                                    best_sol.net_score,
                                    best_sol.net_today,
                                    best_sol.extra_slots,
                                    best_sol.rem_count,
                                    best_sol.upgrades,
                                ):
                                    best_sol = sol
                            elif sol.net_score <= 0 and best_sol.net_score <= 0:
                                if (
                                    sol.net_score,
                                    sol.net_today,
                                    -sol.extra_slots,
                                    -sol.rem_count,
                                ) > (
                                    best_sol.net_score,
                                    best_sol.net_today,
                                    -best_sol.extra_slots,
                                    -best_sol.rem_count,
                                ):
                                    best_sol = sol
                    else:
                        if (
                            sol.net_score,
                            sol.net_today,
                            -sol.extra_slots,
                            -sol.rem_count,
                        ) > (
                            best_sol.net_score,
                            best_sol.net_today,
                            -best_sol.extra_slots,
                            -best_sol.rem_count,
                        ):
                            best_sol = sol
                    return True

                min_add = 0
                unit_var = -1
                best_var = -1
                best_cnt = 1 << 30
                for v in must_upgrade:
                    dv = dom[v]
                    if dv == 0:
                        return False
                    if (dv & active_masks[v]) == 0:
                        min_add += 1
                    cnt = dv.bit_count()
                    if cnt == 1:
                        unit_var = v
                        break
                    if cnt < best_cnt or (cnt == best_cnt and v < best_var):
                        best_cnt = cnt
                        best_var = v

                if extra_used + min_add > max_extra_slots:
                    return False

                if unit_var != -1:
                    gv = (dom[unit_var] & -dom[unit_var]).bit_length() - 1
                    pending_assign.append((unit_var, gv))
                    continue

                state_key = tuple(sorted(assigned.items()))
                if state_key in failed_states:
                    return False

                if limit is not None and nodes >= limit:
                    return False
                nodes += 1

                dbv = dom[best_var]
                am = active_masks[best_var]
                if max_extra_slots == 0:
                    dbv &= am
                    if dbv == 0:
                        return False

                cands: list[int] = []
                m_c = dbv
                while m_c:
                    lsb = m_c & -m_c
                    cands.append(lsb.bit_length() - 1)
                    m_c ^= lsb

                if len(cands) > 1:
                    ep_v = (eco, pkgs[best_var])
                    # Fast path: unexposed helper whose candidates are all zero-advisory & inactive
                    if (
                        (dbv & am) == 0
                        and self.open_exposures_local[best_var] is None
                        and (dbv & zero_adv_mask_by_ep[ep_v]) == dbv
                    ):
                        pass  # already ordered ascending by g
                    else:
                        sc_map = self.base_score_by_mask[best_var]
                        if sc_map is None:
                            sc_map = self._ensure_base_scores(best_var)
                        rm_v = rel_masks_by_ep[ep_v]
                        cands.sort(
                            key=lambda g: (
                                0 if ((am >> g) & 1) else 1,
                                -sc_map[rm_v[g]][0],
                                -sc_map[rm_v[g]][1],
                                g,
                            )
                        )

                found_any = False
                for g in cands:
                    if stop or (limit is not None and nodes >= limit):
                        break
                    if _propagate_and_search(
                        dict(assigned),
                        list(dom),
                        set(must_upgrade),
                        extra_used,
                        [(best_var, g)],
                    ):
                        found_any = True
                    if (
                        not optimize_for_phase1
                        and best_sol is not None
                        and limit is not None
                        and nodes >= limit // 4
                    ):
                        return True
                if not found_any and (limit is None or nodes < limit):
                    failed_states.add(state_key)
                return found_any

        _propagate_and_search(
            {},
            list(self.base_dom),
            set(),
            0,
            [(seed_i, seed_g)],
        )
        return best_sol

    def solve_phase1_bundles(
        self,
        rem_slots: int,
        active_shared_slots: set[tuple[str, str, int]],
    ) -> list[_BundleSol]:
        """Find beneficial coordinated bundles on this coupled component for Phase 1."""
        self.cached_bundles = []
        self.had_failed_bundle = False
        if not self.has_deps or not self.remaining_open_pkgs or rem_slots <= 0:
            return []

        active_masks: list[int] | None = None
        seen_upgrades: set[tuple[tuple[int, int], ...]] = set()
        state_seeds = 0
        eco = self.eco
        has_active = eco != "plain" and bool(active_shared_slots)
        mask_groups_by_ep = self.gt.mask_groups_by_ep
        rel_masks_by_ep = self.gt.rel_masks_by_ep

        for i in sorted(self.remaining_open_pkgs):
            if state_seeds >= PHASE1_MAX_SEEDS_PER_STATE:
                break
            close_dom = self.base_dom[i] & self.closes_any_mask[i]
            if not close_dom:
                continue
            sv_close = self.sv_mask[i] & self.closes_any_mask[i]
            ns_close = close_dom & ~sv_close
            if not ns_close:
                continue

            ep_i = (eco, self.pkgs[i])
            sc_map = self.base_score_by_mask[i]
            assert sc_map is not None
            groups = mask_groups_by_ep[ep_i]

            best_sv_bsc: int | None = None
            if sv_close:
                for t_mask, gmask in groups:
                    if sv_close & gmask:
                        bsc = sc_map[t_mask][0]
                        if best_sv_bsc is None or bsc > best_sv_bsc:
                            best_sv_bsc = bsc

            strictly_better_mask = 0
            if best_sv_bsc is None:
                strictly_better_mask = ns_close
            else:
                # A non-standalone bundle costs >= 2 slots vs 1 slot standalone, so unless
                # it has > 2x standalone score it cannot beat standalone score-per-slot.
                thresh = best_sv_bsc * 2
                for t_mask, gmask in groups:
                    sub = ns_close & gmask
                    if sub and sc_map[t_mask][0] > thresh:
                        strictly_better_mask |= sub

            if not strictly_better_mask and not has_active:
                continue

            if active_masks is None:
                active_masks = self._active_masks(active_shared_slots)
            am_i = active_masks[i]

            active_tie_mask = (ns_close & ~strictly_better_mask) & am_i if has_active else 0
            cand_mask = strictly_better_mask | active_tie_mask
            if not cand_mask:
                continue

            rm_i = rel_masks_by_ep[ep_i]
            seeds: list[tuple[int, int, int, int, int, int]] = []
            m_cm = cand_mask
            while m_cm:
                lsb = m_cm & -m_cm
                gi = lsb.bit_length() - 1
                m_cm ^= lsb
                bsc, btd, _cl, _op, rc = sc_map[rm_i[gi]]
                is_act = 1 if (am_i & lsb) else 0
                is_strict = 1 if (strictly_better_mask & lsb) else 0
                seeds.append((is_act, bsc, btd, -rc, gi, is_strict))

            if len(seeds) > 1:
                seeds.sort(reverse=True)
            tried = 0
            found_for_i = False
            for _act, _bsc, _btd, _nrc, gi, is_strict in seeds:
                if tried >= PHASE1_MAX_SEEDS_FAIL or state_seeds >= PHASE1_MAX_SEEDS_PER_STATE:
                    break
                budget = rem_slots if is_strict else 0
                state_seeds += 1
                tried += 1
                sol = self.solve_seed(
                    i,
                    gi,
                    budget,
                    active_shared_slots,
                    min_extra_slots=0,
                    optimize_for_phase1=True,
                    node_limit=PHASE1_NODE_LIMIT,
                    active_masks_pre=active_masks,
                    max_solutions=PHASE1_MAX_SOLUTIONS,
                )
                if sol is None:
                    continue
                if sol.net_score > 0 or (sol.net_score == 0 and not sol.opened_any):
                    if sol.upgrades not in seen_upgrades:
                        seen_upgrades.add(sol.upgrades)
                        self.cached_bundles.append(sol)
                    found_for_i = True
                    break
            if not found_for_i:
                self.had_failed_bundle = True

        return self.cached_bundles

    def find_rule4_witness(
        self,
        min_extra: int,
        max_extra: int,
        active_shared_slots: set[tuple[str, str, int]],
    ) -> _BundleSol | None:
        """Exact Rule-4 witness search on this component (ignoring exposures accepted on plan.day).

        Returns a Rule-3-valid upgrade set S closing >=1 unaccepted-today open exposure with
        `min_extra <= extra_slots(S) <= max_extra`, or None ONLY when provably none exists.
        """
        if not self.r4_open_pkgs or max_extra < min_extra:
            return None

        active_masks = self._active_masks(active_shared_slots)
        best: _BundleSol | None = None

        def _better(cand: _BundleSol, cur: _BundleSol | None) -> bool:
            if cur is None:
                return True
            return (
                cand.net_score,
                cand.net_today,
                -cand.extra_slots,
                -cand.rem_count,
                cand.upgrades,
            ) > (
                cur.net_score,
                cur.net_today,
                -cur.extra_slots,
                -cur.rem_count,
                cur.upgrades,
            )

        non_standalone: list[tuple[int, int, int, int, int]] = []
        for i in sorted(self.r4_open_pkgs):
            close_dom = self.base_dom[i] & self.r4_closes_mask[i]
            if not close_dom:
                continue
            sv_close = self.sv_mask[i] & self.r4_closes_mask[i]
            am_i = active_masks[i]

            m_sv = sv_close
            while m_sv:
                lsb = m_sv & -m_sv
                gi = lsb.bit_length() - 1
                m_sv ^= lsb
                cost = 0 if (am_i & lsb) else 1
                if min_extra <= cost <= max_extra:
                    sol = self.make_solution([(i, gi)], active_shared_slots)
                    if _better(sol, best):
                        best = sol

            ns_close = close_dom & ~sv_close
            m_ns = ns_close
            while m_ns:
                lsb = m_ns & -m_ns
                gi = lsb.bit_length() - 1
                m_ns ^= lsb
                cost = 0 if (am_i & lsb) else 1
                if cost <= max_extra:
                    sc, td, _cl, _op, rc = self.pkg_cand_score(i, gi)
                    non_standalone.append((sc, td, -rc, i, gi))

        if not non_standalone:
            return best

        non_standalone.sort(reverse=True)
        for sc, _td, _nrc, i, gi in non_standalone:
            if best is not None and sc <= best.net_score:
                break
            sol = self.solve_seed(
                i,
                gi,
                max_extra,
                active_shared_slots,
                min_extra_slots=min_extra,
                optimize_for_phase1=False,
                node_limit=(200 if best is not None else None),
                active_masks_pre=active_masks,
                max_solutions=1,
            )
            if sol is not None:
                if _better(sol, best):
                    best = sol
                break
        return best


def compute_plan(
    conn: sqlite3.Connection, day: int, slots: int
) -> list[dict[str, str]]:
    """Compute a deterministic Stage 3 dependency-aware patch plan (exact integer).

    Guarantees Stage 3 Rules 3 & 4:
      - Only in-window deployments (day % 7 in windows) that are NOT frozen on `day`
      - Only currently installed (ecosystem, package) pairs
      - Only unyanked released versions strictly newer than installed version
      - Emits original released version text
      - At most one upgrade per (deployment_id, ecosystem, package)
      - Simultaneous execution per deployment: every requirement of an upgraded package
        holds, and every requirement on an upgraded package holds (including yanked
        releases on non-upgraded packages; same-ecosystem only)
      - Shared slots: each `plain` upgrade = 1 slot; all upgrades of the same
        (wren|heron|crane, package, target_canon) share 1 slot together
      - Total slots <= slots; fewer than slots ONLY when no valid set of upgrades on any
        single eligible deployment would close an open exposure
    """
    if slots <= 0:
        return []

    dow = day % 7

    orig_rf = conn.row_factory
    conn.row_factory = None
    try:
        freeze_rows = conn.execute(
            "SELECT deployment_id, from_day, until_day FROM freezes WHERE until_day >= ?",
            (day,),
        ).fetchall()
        raw_freezes: dict[str, list[tuple[int, int]]] = {}
        for dep_id, f_day, u_day in freeze_rows:
            raw_freezes.setdefault(dep_id, []).append((int(f_day), int(u_day)))
        freezes_by_dep: dict[str, list[tuple[int, int]]] = {
            dep_id: _merge_intervals(iv) for dep_id, iv in raw_freezes.items()
        }

        dep_rows = conn.execute(
            "SELECT deployment_id, criticality, windows_json FROM deployments"
        ).fetchall()
        eligible_deps: dict[str, tuple[int, int]] = {}
        for dep_id, crit_val, win_json in dep_rows:
            windows: list[int] = json.loads(win_json)
            if dow not in windows:
                continue
            dep_freezes = freezes_by_dep.get(dep_id, [])
            if _is_frozen_on(dep_freezes, day):
                continue
            eligible_deps[dep_id] = (
                int(crit_val),
                _freeze_aware_gap(windows, dep_freezes, day),
            )
        if not eligible_deps:
            return []

        acc_by_dep: dict[str, dict[str, int]] = {}
        for dep_id, adv_id, max_until in conn.execute(
            "SELECT deployment_id, advisory_id, MAX(until_day) FROM acceptances "
            "WHERE from_day <= ? AND until_day >= ? GROUP BY deployment_id, advisory_id",
            (day, day),
        ).fetchall():
            if dep_id in eligible_deps:
                acc_by_dep.setdefault(dep_id, {})[adv_id] = int(max_until)

        exp_rows = conn.execute(
            "SELECT e.deployment_id, e.advisory_id, e.ecosystem, e.package, e.opened_day, a.severity "
            "FROM exposures e JOIN advisories a ON a.advisory_id = e.advisory_id"
        ).fetchall()
        open_by_de: dict[
            tuple[str, str], dict[str, list[tuple[str, int, int | None]]]
        ] = {}
        active_de: set[tuple[str, str]] = set()
        for dep_id, adv_id, eco, pkg, opened_day, adv_sev in exp_rows:
            if dep_id not in eligible_deps:
                continue
            fix_by = int(opened_day) + sla_days_for_severity(int(adv_sev))
            dep_acc = acc_by_dep.get(dep_id)
            acc_until = dep_acc.get(adv_id) if dep_acc is not None else None
            de = (dep_id, eco)
            _crit, gap = eligible_deps[dep_id]
            if acc_until is None or acc_until < day + gap - 1:
                active_de.add(de)
            pkg_map = open_by_de.get(de)
            if pkg_map is None:
                open_by_de[de] = {pkg: [(adv_id, fix_by, acc_until)]}
            else:
                el = pkg_map.get(pkg)
                if el is None:
                    pkg_map[pkg] = [(adv_id, fix_by, acc_until)]
                else:
                    el.append((adv_id, fix_by, acc_until))
        if not active_de:
            return []
        if len(active_de) < len(open_by_de):
            open_by_de = {de: open_by_de[de] for de in active_de}

        raw_running_by_de: dict[tuple[str, str], list[tuple[str, str, str]]] = {
            de: [] for de in open_by_de
        }
        needed_eps: set[tuple[str, str]] = set()
        for dep_id, eco, pkg, ver, ck in conn.execute(
            "SELECT deployment_id, ecosystem, package, version, canon_key "
            "FROM deployment_packages"
        ).fetchall():
            de = (dep_id, eco)
            lst = raw_running_by_de.get(de)
            if lst is not None:
                lst.append((pkg, ver, ck))
                needed_eps.add((eco, pkg))

        rel_rows = conn.execute(
            "SELECT ecosystem, package, canon_key, version, yanked_day, requires_json "
            "FROM releases"
        ).fetchall()

        adv_rows = conn.execute(
            "SELECT advisory_id, ecosystem, package, ranges_json, severity, likelihood, exploited_day "
            "FROM advisories WHERE withdrawn_day IS NULL"
        ).fetchall()
    finally:
        conn.row_factory = orig_rf

    pv_parse_cache: dict[tuple[str, str], ParsedVersion] = {}

    def _parse_cached(eco: str, text: str) -> ParsedVersion:
        k = (eco, text)
        pv = pv_parse_cache.get(k)
        if pv is None:
            pv = parse_version(eco, text)
            pv_parse_cache[k] = pv
        return pv

    rel_parsed_by_ep: dict[tuple[str, str], list[ParsedVersion]] = {
        ep: [] for ep in needed_eps
    }
    parsed_unyanked_reqs_by_ep: dict[
        tuple[str, str],
        list[list[tuple[str, ParsedVersion | None, ParsedVersion | None]]],
    ] = {ep: [] for ep in needed_eps}
    all_rel_pv_by_epc: dict[tuple[str, str, str], ParsedVersion] = {}
    parsed_all_reqs_by_epc: dict[
        tuple[str, str, str],
        list[tuple[str, ParsedVersion | None, ParsedVersion | None]],
    ] = {}
    unyanked_grouped: dict[
        tuple[str, str],
        list[tuple[ParsedVersion, list[tuple[str, ParsedVersion | None, ParsedVersion | None]]]],
    ] = {}

    for eco, pkg, ck, ver, yanked_day, req_str in rel_rows:
        ep = (eco, pkg)
        if ep not in needed_eps:
            continue
        pv = _parse_cached(eco, ver)
        all_rel_pv_by_epc[(eco, pkg, ck)] = pv
        if req_str == "[]":
            reqs_parsed: list[tuple[str, ParsedVersion | None, ParsedVersion | None]] = []
        else:
            reqs_parsed = [
                (
                    it["package"],
                    None if it["range"]["introduced"] is None else _parse_cached(eco, it["range"]["introduced"]),
                    None if it["range"]["fixed"] is None else _parse_cached(eco, it["range"]["fixed"]),
                )
                for it in json.loads(req_str)
            ]
            parsed_all_reqs_by_epc[(eco, pkg, ck)] = reqs_parsed
        if yanked_day is None:
            unyanked_grouped.setdefault(ep, []).append((pv, reqs_parsed))

    for ep, items in unyanked_grouped.items():
        items.sort(key=lambda t: t[0])
        rel_parsed_by_ep[ep] = [t[0] for t in items]
        parsed_unyanked_reqs_by_ep[ep] = [t[1] for t in items]

    advs_by_ep: dict[tuple[str, str], list[_AdvInfo]] = {ep: [] for ep in needed_eps}
    adv_bit_by_ep: dict[tuple[str, str], dict[str, int]] = {ep: {} for ep in needed_eps}
    rel_masks_by_ep: dict[tuple[str, str], list[int]] = {
        ep: [0] * len(rel_parsed_by_ep[ep]) for ep in needed_eps
    }

    for adv_id, eco, pkg, ranges_json, sev_v, lik_v, exp_day in adv_rows:
        ep = (eco, pkg)
        if ep not in needed_eps:
            continue
        pvs = rel_parsed_by_ep[ep]
        adv_list = advs_by_ep[ep]
        bit_idx = len(adv_list)
        is_exploited = exp_day is not None and int(exp_day) <= day
        sev = int(sev_v)
        likelihood = int(lik_v)
        exp_scale = EXPLOITED_SCALE if is_exploited else (BASE_UNEXPLOITED_SCALE + likelihood)
        today_exp_mult = 10 if is_exploited else 1
        adv_info = _AdvInfo(
            advisory_id=adv_id,
            severity=sev,
            likelihood=likelihood,
            is_exploited=is_exploited,
            exp_scale=exp_scale,
            today_exp_mult=today_exp_mult,
            sev_exp_scale=sev * exp_scale,
            sev_today_mult=sev * today_exp_mult,
            new_fix_by=day + sla_days_for_severity(sev),
        )
        adv_list.append(adv_info)
        adv_bit_by_ep[ep][adv_id] = bit_idx

        if not pvs:
            continue
        bit_flag = 1 << bit_idx
        masks = rel_masks_by_ep[ep]
        ranges = parse_stored_ranges(eco, ranges_json)
        n_rels = len(pvs)
        for intro, fixed in ranges:
            lo = 0 if intro is None else bisect.bisect_left(pvs, intro)
            hi = n_rels if fixed is None else bisect.bisect_left(pvs, fixed)
            for idx in range(lo, hi):
                masks[idx] |= bit_flag

    # 7. Exact global dominance pruning over unyanked releases.
    in_masks_set_by_ep: dict[tuple[str, str], set[int]] = {ep: set() for ep in needed_eps}
    raw_gmask_cache: dict[tuple[str, str, str | None, str | None], int] = {}

    for (eco, _pkg, _ck), reqs_parsed in parsed_all_reqs_by_epc.items():
        for rpkg, iv, fv in reqs_parsed:
            target_ep = (eco, rpkg)
            if target_ep not in in_masks_set_by_ep:
                continue
            ck = (
                eco,
                rpkg,
                None if iv is None else iv.canon_key,
                None if fv is None else fv.canon_key,
            )
            gm = raw_gmask_cache.get(ck)
            if gm is None:
                tpvs = rel_parsed_by_ep[target_ep]
                if tpvs:
                    lo = 0 if iv is None else bisect.bisect_left(tpvs, iv)
                    hi = len(tpvs) if fv is None else bisect.bisect_left(tpvs, fv)
                    gm = ((1 << hi) - (1 << lo)) if hi > lo else 0
                else:
                    gm = 0
                raw_gmask_cache[ck] = gm
            n_t = len(rel_parsed_by_ep[target_ep])
            full_t = (1 << n_t) - 1
            if 0 < gm < full_t:
                in_masks_set_by_ep[target_ep].add(gm)

    compacted_eps: set[tuple[str, str]] = set()
    for ep in needed_eps:
        pvs = rel_parsed_by_ep[ep]
        n = len(pvs)
        if n <= 1:
            continue
        masks = rel_masks_by_ep[ep]
        reqs_parsed_list = parsed_unyanked_reqs_by_ep[ep]
        in_masks = in_masks_set_by_ep[ep]
        in_sigs = [0] * n
        if in_masks:
            bit = 1
            for gm in in_masks:
                m_gm = gm
                while m_gm:
                    lsb = m_gm & -m_gm
                    in_sigs[lsb.bit_length() - 1] |= bit
                    m_gm ^= lsb
                bit <<= 1
        seen_sig: set[tuple[int, int, tuple[tuple[str, str | None, str | None], ...]]] = set()
        kept_indices: list[int] = []
        for idx in range(n - 1, -1, -1):
            rr = reqs_parsed_list[idx]
            if not rr:
                out_sig: tuple[tuple[str, str | None, str | None], ...] = ()
            elif len(rr) == 1:
                rpkg, iv, fv = rr[0]
                out_sig = (
                    (
                        rpkg,
                        None if iv is None else iv.canon_key,
                        None if fv is None else fv.canon_key,
                    ),
                )
            else:
                out_sig = tuple(
                    sorted(
                        (
                            rpkg,
                            None if iv is None else iv.canon_key,
                            None if fv is None else fv.canon_key,
                        )
                        for rpkg, iv, fv in rr
                    )
                )
            sig = (masks[idx], in_sigs[idx], out_sig)
            if sig not in seen_sig:
                seen_sig.add(sig)
                kept_indices.append(idx)
        if len(kept_indices) < n:
            kept_indices.reverse()
            rel_parsed_by_ep[ep] = [pvs[i] for i in kept_indices]
            rel_masks_by_ep[ep] = [masks[i] for i in kept_indices]
            parsed_unyanked_reqs_by_ep[ep] = [reqs_parsed_list[i] for i in kept_indices]
            compacted_eps.add(ep)

    rel_strs_by_ep: dict[tuple[str, str], list[str]] = {
        ep: [pv.text for pv in pvs] for ep, pvs in rel_parsed_by_ep.items()
    }

    # 8. Compile requirements & global constraint tables over compacted unyanked indices.
    final_gmask_cache: dict[tuple[str, str, str | None, str | None], int] = {}

    def _gmask_for(
        eco: str, rpkg: str, iv: ParsedVersion | None, fv: ParsedVersion | None
    ) -> int:
        ck = (
            eco,
            rpkg,
            None if iv is None else iv.canon_key,
            None if fv is None else fv.canon_key,
        )
        gm = final_gmask_cache.get(ck)
        if gm is not None:
            return gm
        target_ep = (eco, rpkg)
        if target_ep not in compacted_eps:
            raw_hit = raw_gmask_cache.get(ck)
            if raw_hit is not None:
                final_gmask_cache[ck] = raw_hit
                return raw_hit
        tpvs = rel_parsed_by_ep.get(target_ep)
        if tpvs:
            lo = 0 if iv is None else bisect.bisect_left(tpvs, iv)
            hi = len(tpvs) if fv is None else bisect.bisect_left(tpvs, fv)
            gm = ((1 << hi) - (1 << lo)) if hi > lo else 0
        else:
            gm = 0
        final_gmask_cache[ck] = gm
        return gm

    all_rel_reqs_by_epc: dict[tuple[str, str, str], list[tuple[str, int]]] = {
        epc: [(rpkg, _gmask_for(epc[0], rpkg, iv, fv)) for rpkg, iv, fv in rr]
        for epc, rr in parsed_all_reqs_by_epc.items()
    }

    rel_reqs_by_ep: dict[tuple[str, str], list[list[tuple[str, int]]]] = {}
    mask_groups_by_ep: dict[tuple[str, str], list[tuple[int, int]]] = {}
    zero_adv_mask_by_ep: dict[tuple[str, str], int] = {}
    nodeps_dom_mask_by_ep: dict[tuple[str, str], int] = {}
    rels_requiring_by_ep: dict[tuple[str, str], dict[str, int]] = {}
    out_reqs_by_ep_target: dict[
        tuple[str, str],
        dict[str, list[tuple[int, ParsedVersion | None, ParsedVersion | None]]],
    ] = {}
    in_pairs_global: dict[tuple[str, str, str], list[tuple[int, int]]] = {}
    full_mask_by_ep = {ep: (1 << len(rel_parsed_by_ep[ep])) - 1 for ep in needed_eps}

    for ep in needed_eps:
        eco, pkg = ep
        masks = rel_masks_by_ep[ep]
        parsed_rlist = parsed_unyanked_reqs_by_ep[ep]
        n = len(masks)

        compiled_ep: list[list[tuple[str, int]]] = []
        req_masks: dict[str, int] = {}
        out_t: dict[str, list[tuple[int, ParsedVersion | None, ParsedVersion | None]]] = {}
        for gidx, rr in enumerate(parsed_rlist):
            if not rr:
                compiled_ep.append([])
                continue
            row_c: list[tuple[str, int]] = []
            bit = 1 << gidx
            for rpkg, iv, fv in rr:
                gm_q = _gmask_for(eco, rpkg, iv, fv)
                row_c.append((rpkg, gm_q))
                req_masks[rpkg] = req_masks.get(rpkg, 0) | bit
                out_t.setdefault(rpkg, []).append((gidx, iv, fv))
                target_ep = (eco, rpkg)
                if target_ep in needed_eps and gm_q != full_mask_by_ep[target_ep]:
                    in_pairs_global.setdefault((eco, rpkg, pkg), []).append((gidx, gm_q))
            compiled_ep.append(row_c)

        rel_reqs_by_ep[ep] = compiled_ep
        rels_requiring_by_ep[ep] = req_masks
        out_reqs_by_ep_target[ep] = out_t

        gm_map: dict[int, int] = {}
        seen_nd: set[int] = set()
        nd_mask = 0
        for idx in range(n - 1, -1, -1):
            m = masks[idx]
            bit = 1 << idx
            gm_map[m] = gm_map.get(m, 0) | bit
            if not compiled_ep[idx] and m not in seen_nd:
                seen_nd.add(m)
                nd_mask |= bit
        mask_groups_by_ep[ep] = list(gm_map.items())
        zero_adv_mask_by_ep[ep] = gm_map.get(0, 0)
        nodeps_dom_mask_by_ep[ep] = nd_mask

    global_in_compat: dict[tuple[str, str], list[list[tuple[str, int]]]] = {
        ep: [[] for _ in range(len(rel_parsed_by_ep[ep]))] for ep in needed_eps
    }
    for (eco, pkg_q, pkg_p), pair_list in in_pairs_global.items():
        ep_q = (eco, pkg_q)
        ep_p = (eco, pkg_p)
        n_q = len(rel_parsed_by_ep[ep_q])
        full_q = full_mask_by_ep[ep_q]
        full_p = full_mask_by_ep[ep_p]
        forbid_p_at_q = [0] * n_q
        for gp, gmask_q in pair_list:
            bit_p = 1 << gp
            fq = full_q & ~gmask_q
            while fq:
                lsb = fq & -fq
                forbid_p_at_q[lsb.bit_length() - 1] |= bit_p
                fq ^= lsb
        compat_rows = global_in_compat[ep_q]
        for gq, fp in enumerate(forbid_p_at_q):
            if fp:
                compat_rows[gq].append((pkg_p, full_p & ~fp))

    gt = _GlobalTables(
        day=day,
        rel_parsed_by_ep=rel_parsed_by_ep,
        rel_strs_by_ep=rel_strs_by_ep,
        rel_reqs_by_ep=rel_reqs_by_ep,
        rel_masks_by_ep=rel_masks_by_ep,
        all_rel_reqs_by_epc=all_rel_reqs_by_epc,
        advs_by_ep=advs_by_ep,
        adv_bit_by_ep=adv_bit_by_ep,
        mask_groups_by_ep=mask_groups_by_ep,
        zero_adv_mask_by_ep=zero_adv_mask_by_ep,
        nodeps_dom_mask_by_ep=nodeps_dom_mask_by_ep,
        rels_requiring_by_ep=rels_requiring_by_ep,
        out_reqs_by_ep_target=out_reqs_by_ep_target,
        global_in_compat=global_in_compat,
    )

    # 9. Decompose each (deployment, ecosystem) into connected components of running packages.
    states: list[_CompState] = []
    ep_to_exposed_states: dict[tuple[str, str], list[tuple[int, int]]] = {}
    ep_to_coupled_states: dict[tuple[str, str], list[int]] = {}
    newer_mask_cache: dict[tuple[str, str, str], int] = {}

    for dep_id, eco in sorted(open_by_de.keys()):
        crit, gap = eligible_deps[dep_id]
        exp_map = open_by_de[(dep_id, eco)]
        raw_run = sorted(raw_running_by_de[(dep_id, eco)])
        m = len(raw_run)
        run_pkgs = [t[0] for t in raw_run]
        run_pkg_to_idx = {p: idx for idx, p in enumerate(run_pkgs)}
        run_pvs: list[ParsedVersion] = []
        run_canons: list[str] = []
        run_base_dom: list[int] = [0] * m

        for idx, (pkg, ver_text, ck) in enumerate(raw_run):
            epc = (eco, pkg, ck)
            pv = all_rel_pv_by_epc.get(epc)
            if pv is None:
                pv = _parse_cached(eco, ver_text)
            run_pvs.append(pv)
            run_canons.append(ck)
            dom = newer_mask_cache.get(epc)
            if dom is None:
                pvs = rel_parsed_by_ep[(eco, pkg)]
                n_r = len(pvs)
                if n_r:
                    si = bisect.bisect_right(pvs, pv)
                    dom = (((1 << n_r) - 1) ^ ((1 << si) - 1)) if si < n_r else 0
                else:
                    dom = 0
                newer_mask_cache[epc] = dom
            if dom:
                for req_pkg, rgmask in rels_requiring_by_ep[(eco, pkg)].items():
                    if req_pkg not in run_pkg_to_idx:
                        dom &= ~rgmask
                run_base_dom[idx] = dom

        comp_adj: list[list[int]] = [[] for _ in range(m)]
        # Record stay/out constraint edges during the single graph-building pass!
        stay_in_edges: list[list[tuple[int, int]]] = [[] for _ in range(m)]
        out_req_edges: list[list[tuple[int, str]]] = [[] for _ in range(m)]
        for idx, pkg in enumerate(run_pkgs):
            cur_reqs = all_rel_reqs_by_epc.get((eco, pkg, run_canons[idx]))
            if cur_reqs:
                for rpkg, gm_j in cur_reqs:
                    j = run_pkg_to_idx.get(rpkg)
                    if j is not None:
                        comp_adj[idx].append(j)
                        comp_adj[j].append(idx)
                        bd_j = run_base_dom[j]
                        if bd_j and (gm_j & bd_j) != bd_j:
                            stay_in_edges[j].append((idx, gm_j))
            bd = run_base_dom[idx]
            if bd:
                req_map = rels_requiring_by_ep[(eco, pkg)]
                if req_map:
                    for rpkg, rgmask in req_map.items():
                        if rgmask & bd:
                            j = run_pkg_to_idx.get(rpkg)
                            if j is not None:
                                comp_adj[idx].append(j)
                                comp_adj[j].append(idx)
                                out_req_edges[idx].append((j, rpkg))

        visited = [False] * m
        for start in range(m):
            if visited[start]:
                continue
            if not comp_adj[start]:
                visited[start] = True
                pkg = run_pkgs[start]
                if pkg not in exp_map or not run_base_dom[start]:
                    continue
                if eco == "plain":
                    bd = run_base_dom[start] & nodeps_dom_mask_by_ep[(eco, pkg)]
                else:
                    # Keep all valid no-requires releases (already compacted by
                    # (adv_mask, in_sig, out_sig)) so uncoupled deployments can
                    # share or 0-slot piggyback on older same-mask versions
                    # activated by coupled deployments.
                    bd = run_base_dom[start]
                if not bd:
                    continue
                sid = len(states)
                st = _CompState(
                    state_id=sid,
                    dep_id=dep_id,
                    eco=eco,
                    crit=crit,
                    gap=gap,
                    day=day,
                    gt=gt,
                    pkgs=[pkg],
                    cur_pvs=[run_pvs[start]],
                    cur_canons=[run_canons[start]],
                    base_dom=[bd],
                    open_exposures=exp_map,
                    dep_acc_map=acc_by_dep.get(dep_id),
                )
                if st.remaining_open_pkgs:
                    states.append(st)
                    if eco != "plain":
                        ep_to_exposed_states.setdefault((eco, pkg), []).append((sid, 0))
            else:
                comp_nodes: list[int] = []
                stack = [start]
                visited[start] = True
                has_exposed = False
                while stack:
                    u = stack.pop()
                    comp_nodes.append(u)
                    if run_pkgs[u] in exp_map and run_base_dom[u]:
                        has_exposed = True
                    for v in comp_adj[u]:
                        if not visited[v]:
                            visited[v] = True
                            stack.append(v)
                if not has_exposed:
                    continue
                comp_nodes.sort()
                k = len(comp_nodes)
                g2l = {u: li for li, u in enumerate(comp_nodes)}
                c_pkgs = [run_pkgs[u] for u in comp_nodes]
                c_pvs = [run_pvs[u] for u in comp_nodes]
                c_canons = [run_canons[u] for u in comp_nodes]
                c_doms = [run_base_dom[u] for u in comp_nodes]
                c_stay_in: list[list[tuple[int, int]]] = [[] for _ in range(k)]
                c_stay_out: list[list[tuple[int, int]]] = [[] for _ in range(k)]
                c_stay_map: list[dict[int, int]] = [{} for _ in range(k)]
                c_adj: list[set[int]] = [set() for _ in range(k)]
                for li, u in enumerate(comp_nodes):
                    for nb_u in comp_adj[u]:
                        c_adj[li].add(g2l[nb_u])
                    if stay_in_edges[u]:
                        c_stay_in[li] = [(g2l[src], gm) for src, gm in stay_in_edges[u]]
                    if out_req_edges[u]:
                        pkg_u = run_pkgs[u]
                        bd_u = c_doms[li]
                        for dst, rpkg in out_req_edges[u]:
                            ok_m = gt.stay_ok_mask(
                                eco, pkg_u, rpkg, run_pvs[dst], run_canons[dst]
                            )
                            if (ok_m & bd_u) != bd_u:
                                lj = g2l[dst]
                                c_stay_out[li].append((lj, ok_m))
                                c_stay_map[li][lj] = ok_m
                sid = len(states)
                st = _CompState(
                    state_id=sid,
                    dep_id=dep_id,
                    eco=eco,
                    crit=crit,
                    gap=gap,
                    day=day,
                    gt=gt,
                    pkgs=c_pkgs,
                    cur_pvs=c_pvs,
                    cur_canons=c_canons,
                    base_dom=c_doms,
                    open_exposures=exp_map,
                    dep_acc_map=acc_by_dep.get(dep_id),
                    stay_allows_in=c_stay_in,
                    stay_ok_out=c_stay_out,
                    stay_ok_map=c_stay_map,
                    adj=c_adj,
                )
                if st.remaining_open_pkgs:
                    states.append(st)
                    if eco != "plain":
                        for li, p in enumerate(c_pkgs):
                            ep_k = (eco, p)
                            if li in st.remaining_open_pkgs:
                                ep_to_exposed_states.setdefault(ep_k, []).append((sid, li))
                            if c_doms[li]:
                                ep_to_coupled_states.setdefault(ep_k, []).append(sid)

    if not states:
        return []

    # 10. Phase 1: Lazy-epoch shared-slot cohorts + incremental bundles + O(1) free queue.
    active_shared_slots: set[tuple[str, str, int]] = set()
    used_slots = 0
    chosen_upgrades: list[tuple[str, str, str, str]] = []

    heap: list[_MoveKey] = []

    # Array-indexed shared-slot cohorts per (eco, pkg): list of (st, li, sc_v, td_v, rc) indexed by gi!
    sc_members_by_ep: dict[
        tuple[str, str], list[list[tuple[_CompState, int, int, int, int]]]
    ] = {
        ep: [[] for _ in range(len(rel_parsed_by_ep[ep]))]
        for ep in needed_eps
        if ep[0] != "plain"
    }
    ep_epoch: dict[tuple[str, str], int] = {}
    sk_epoch: dict[tuple[str, str, int], int] = {}

    bc_members: dict[frozenset[tuple[str, str, int]], dict[int, _BundleSol]] = {}
    bc_totals: dict[frozenset[tuple[str, str, int]], list[int]] = {}
    state_bc_keys: list[list[frozenset[tuple[str, str, int]]]] = [[] for _ in states]
    bundle_slot_to_sids: dict[tuple[str, str, int], set[int]] = {}
    state_bundle_slots: list[set[tuple[str, str, int]]] = [set() for _ in states]

    dirty_bundle_queue: deque[int] = deque()
    in_dirty_bundle: set[int] = set()
    needs_bundle_resolve: list[bool] = [False] * len(states)
    bundles_solved: list[bool] = [False] * len(states)
    lazy_ep_sids: dict[tuple[str, str], set[int]] = {}
    lazy_ep_totals: dict[tuple[str, str], list[int]] = {}  # [tot_sc, tot_td, epoch]
    free_queue: deque[int] = deque()
    in_free: set[int] = set()
    touched_bc: set[frozenset[tuple[str, str, int]]] = set()

    def _bundle_potential(
        st: _CompState,
    ) -> tuple[list[tuple[tuple[str, str], int, int]], int, int]:
        """Return ([(ep_i, max_i_sc, max_i_td), ...], comp_max_sc, comp_max_td)."""
        if not st.has_deps or not st.remaining_open_pkgs:
            return [], 0, 0
        eco = st.eco
        c = st.crit
        needed: list[tuple[tuple[str, str], int, int]] = []
        tot_bsc = 0
        tot_btd = 0
        for i in st.remaining_open_pkgs:
            close_dom = st.base_dom[i] & st.closes_any_mask[i]
            if not close_dom:
                continue
            ep_i = (eco, st.pkgs[i])
            sc_map = st.base_score_by_mask[i]
            assert sc_map is not None
            groups = mask_groups_by_ep[ep_i]
            max_i_bsc = 0
            max_i_btd = 0
            best_sv_bsc: int | None = None
            sv_close = st.sv_mask[i] & st.closes_any_mask[i]
            for t_mask, gmask in groups:
                if close_dom & gmask:
                    bsc, btd, _cl, _op, _rc = sc_map[t_mask]
                    if bsc > max_i_bsc:
                        max_i_bsc = bsc
                        max_i_btd = btd
                    if sv_close and (sv_close & gmask):
                        if best_sv_bsc is None or bsc > best_sv_bsc:
                            best_sv_bsc = bsc
            if max_i_bsc > 0:
                tot_bsc += max_i_bsc
                tot_btd += max_i_btd
            ns_close = close_dom & ~sv_close
            if ns_close:
                if best_sv_bsc is None:
                    if max_i_bsc > 0:
                        needed.append((ep_i, c * max_i_bsc, c * max_i_btd))
                else:
                    thresh = best_sv_bsc * 2
                    for t_mask, gmask in groups:
                        if (ns_close & gmask) and sc_map[t_mask][0] > thresh:
                            if max_i_bsc > 0:
                                needed.append((ep_i, c * max_i_bsc, c * max_i_btd))
                            break
        return needed, c * tot_bsc, c * tot_btd

    def _register_lazy_bundle(st: _CompState) -> None:
        needed, max_sc, max_td = _bundle_potential(st)
        if not needed or max_sc <= 0:
            return
        sid = st.state_id
        if st.eco == "plain":
            heapq.heappush(
                heap,
                _MoveKey(
                    max_sc,
                    max_td,
                    2,
                    0,
                    (4, "plain", st.dep_id, sid),
                    4,
                    sid,
                    st.epoch,
                ),
            )
        else:
            for ep_i, i_sc, i_td in needed:
                s = lazy_ep_sids.get(ep_i)
                if s is None:
                    lazy_ep_sids[ep_i] = {sid}
                    tot = [i_sc, i_td, 1]
                    lazy_ep_totals[ep_i] = tot
                else:
                    if sid in s:
                        continue
                    s.add(sid)
                    tot = lazy_ep_totals[ep_i]
                    tot[0] += i_sc
                    tot[1] += i_td
                    tot[2] += 1
                heapq.heappush(
                    heap,
                    _MoveKey(
                        tot[0],
                        tot[1],
                        2,
                        0,
                        (5, ep_i[0], ep_i[1]),
                        5,
                        ep_i,
                        tot[2],
                    ),
                )

    def _mark_free(sid: int) -> None:
        if sid not in in_free:
            in_free.add(sid)
            free_queue.append(sid)

    def _mark_bundle_dirty(sid: int, resolve: bool = True) -> None:
        if resolve:
            needs_bundle_resolve[sid] = True
        if sid not in in_dirty_bundle:
            in_dirty_bundle.add(sid)
            dirty_bundle_queue.append(sid)

    def _push_plain_standalone(st: _CompState, i: int) -> None:
        sv_close = st.sv_mask[i] & st.closes_any_mask[i]
        if not sv_close:
            return
        sc_map = st.base_score_by_mask[i]
        assert sc_map is not None
        ep = ("plain", st.pkgs[i])
        best_t: tuple[int, int, int, int] | None = None
        for t_mask, gmask in mask_groups_by_ep[ep]:
            sub = sv_close & gmask
            if not sub:
                continue
            bsc, btd, _cl, op, rc = sc_map[t_mask]
            if bsc > 0 or (bsc == 0 and not op):
                gi = sub.bit_length() - 1
                t = (bsc, btd, -rc, gi)
                if best_t is None or t > best_t:
                    best_t = t
        if best_t is not None:
            bsc, btd, nrc, gi = best_t
            c = st.crit
            heapq.heappush(
                heap,
                _MoveKey(
                    c * bsc,
                    c * btd,
                    1,
                    -nrc,
                    (1, "plain", st.dep_id, st.pkgs[i], -gi),
                    1,
                    (st.state_id, i, gi),
                    st.epoch,
                ),
            )

    def _add_shared_gained_bits(st: _CompState, i: int, mask: int) -> None:
        close_bits = mask & st.closes_any_mask[i]
        if not close_bits:
            return
        eco = st.eco
        pkg = st.pkgs[i]
        ep = (eco, pkg)
        sc_map = st.base_score_by_mask[i]
        assert sc_map is not None
        sid = st.state_id
        c = st.crit
        ep_m = sc_members_by_ep[ep]
        for t_mask, gmask in mask_groups_by_ep[ep]:
            sub = close_bits & gmask
            if not sub:
                continue
            bsc, btd, _cl, op, rc = sc_map[t_mask]
            if not (bsc > 0 or (bsc == 0 and not op)):
                continue
            entry = (st, i, c * bsc, c * btd, rc)
            m_g = sub
            while m_g:
                lsb = m_g & -m_g
                gi = lsb.bit_length() - 1
                m_g ^= lsb
                if (eco, pkg, gi) in active_shared_slots:
                    _mark_free(sid)
                    continue
                lst = ep_m[gi]
                if entry not in lst:
                    lst.append(entry)

    def _recompute_and_push_sc(sk: tuple[str, str, int], cur_epoch: int) -> None:
        if sk in active_shared_slots:
            return
        eco, pkg, gi = sk
        ep = (eco, pkg)
        ep_m = sc_members_by_ep[ep]
        members = ep_m[gi]
        if not members:
            return
        tot_sc = 0
        tot_td = 0
        tot_rm = 0
        live: list[tuple[_CompState, int, int, int, int]] = []
        bit_gi = 1 << gi
        for entry in members:
            st, li, sc_v, td_v, rc = entry
            if li in st.committed or not (st.sv_mask[li] & bit_gi):
                continue
            live.append(entry)
            tot_sc += sc_v
            tot_td += td_v
            tot_rm += rc
        if live:
            if len(live) != len(members):
                ep_m[gi] = live
            if tot_sc >= 0:
                heapq.heappush(
                    heap,
                    _MoveKey(
                        tot_sc,
                        tot_td,
                        1,
                        tot_rm,
                        (0, eco, pkg, -gi),
                        0,
                        sk,
                        cur_epoch,
                    ),
                )
        else:
            ep_m[gi] = []

    def _clear_state_bundles(sid: int) -> None:
        for skeys in state_bc_keys[sid]:
            m = bc_members.get(skeys)
            if m is not None and sid in m:
                old_b = m.pop(sid)
                tot = bc_totals[skeys]
                tot[0] -= old_b.net_score
                tot[1] -= old_b.net_today
                tot[2] -= old_b.rem_count
                tot[3] += 1
                if m:
                    touched_bc.add(skeys)
        state_bc_keys[sid] = []
        old_slots = state_bundle_slots[sid]
        if old_slots:
            for sk in old_slots:
                s = bundle_slot_to_sids.get(sk)
                if s is not None:
                    s.discard(sid)
            old_slots.clear()

    def _sync_state_bundles(sid: int, rem_slots: int) -> None:
        st = states[sid]
        _clear_state_bundles(sid)
        if not st.has_deps or not st.remaining_open_pkgs:
            st.cached_bundles = []
            needs_bundle_resolve[sid] = False
            return
        if needs_bundle_resolve[sid]:
            st.solve_phase1_bundles(rem_slots, active_shared_slots)
            needs_bundle_resolve[sid] = False
        bundles = st.cached_bundles
        if not bundles:
            return
        eco = st.eco
        if eco == "plain":
            for b in bundles:
                if b.extra_slots > 0:
                    heapq.heappush(
                        heap,
                        _MoveKey(
                            b.net_score,
                            b.net_today,
                            b.extra_slots,
                            b.rem_count,
                            (2, eco, st.dep_id, b.upgrades),
                            2,
                            (sid, b.upgrades),
                            st.epoch,
                        ),
                    )
        else:
            has_free = False
            best_by_skeys: dict[frozenset[tuple[str, str, int]], _BundleSol] = {}
            ref_slots = state_bundle_slots[sid]
            for b in bundles:
                new_skeys = b.slot_keys - active_shared_slots
                if not new_skeys:
                    has_free = True
                    continue
                prev = best_by_skeys.get(new_skeys)
                if prev is None or (b.net_score, b.net_today, -b.rem_count) > (
                    prev.net_score,
                    prev.net_today,
                    -prev.rem_count,
                ):
                    best_by_skeys[new_skeys] = b
            for skeys, b in best_by_skeys.items():
                m = bc_members.setdefault(skeys, {})
                m[sid] = b
                tot = bc_totals.get(skeys)
                if tot is None:
                    tot = [b.net_score, b.net_today, b.rem_count, 1]
                    bc_totals[skeys] = tot
                else:
                    tot[0] += b.net_score
                    tot[1] += b.net_today
                    tot[2] += b.rem_count
                    tot[3] += 1
                state_bc_keys[sid].append(skeys)
                touched_bc.add(skeys)
                for sk in skeys:
                    ref_slots.add(sk)
                    bundle_slot_to_sids.setdefault(sk, set()).add(sid)
            if has_free:
                _mark_free(sid)

    def _flush_touched_bc() -> None:
        if not touched_bc:
            return
        for skeys in touched_bc:
            tot = bc_totals.get(skeys)
            if (
                tot is not None
                and bc_members.get(skeys)
                and tot[0] >= 0
                and not (skeys & active_shared_slots)
            ):
                heapq.heappush(
                    heap,
                    _MoveKey(
                        tot[0],
                        tot[1],
                        len(skeys),
                        tot[2],
                        (3, sorted(skeys)),
                        3,
                        skeys,
                        tot[3],
                    ),
                )
        touched_bc.clear()

    # Single-pass array-indexed initial population of standalone moves & shared totals!
    init_sc_sc: dict[tuple[str, str], list[int]] = {
        ep: [0] * len(rel_parsed_by_ep[ep]) for ep in sc_members_by_ep
    }
    init_sc_td: dict[tuple[str, str], list[int]] = {
        ep: [0] * len(rel_parsed_by_ep[ep]) for ep in sc_members_by_ep
    }
    init_sc_rm: dict[tuple[str, str], list[int]] = {
        ep: [0] * len(rel_parsed_by_ep[ep]) for ep in sc_members_by_ep
    }

    for sid, st in enumerate(states):
        eco = st.eco
        if eco == "plain":
            for i in sorted(st.remaining_open_pkgs):
                _push_plain_standalone(st, i)
        else:
            c = st.crit
            for i in sorted(st.remaining_open_pkgs):
                sv_close = st.sv_mask[i] & st.closes_any_mask[i]
                if not sv_close:
                    continue
                pkg = st.pkgs[i]
                ep = (eco, pkg)
                sc_map = st.base_score_by_mask[i]
                assert sc_map is not None
                ep_m = sc_members_by_ep[ep]
                ep_sc = init_sc_sc[ep]
                ep_td = init_sc_td[ep]
                ep_rm = init_sc_rm[ep]
                for t_mask, gmask in mask_groups_by_ep[ep]:
                    sub = sv_close & gmask
                    if not sub:
                        continue
                    bsc, btd, _cl, op, rc = sc_map[t_mask]
                    if not (bsc > 0 or (bsc == 0 and not op)):
                        continue
                    sc_v = c * bsc
                    td_v = c * btd
                    entry = (st, i, sc_v, td_v, rc)
                    m_sub = sub
                    while m_sub:
                        lsb = m_sub & -m_sub
                        gi = lsb.bit_length() - 1
                        m_sub ^= lsb
                        ep_m[gi].append(entry)
                        ep_sc[gi] += sc_v
                        ep_td[gi] += td_v
                        ep_rm[gi] += rc
        if st.has_deps:
            needed, max_sc, max_td = _bundle_potential(st)
            if needed and max_sc > 0:
                if eco == "plain":
                    heapq.heappush(
                        heap,
                        _MoveKey(
                            max_sc,
                            max_td,
                            2,
                            0,
                            (4, "plain", st.dep_id, sid),
                            4,
                            sid,
                            0,
                        ),
                    )
                else:
                    for ep_i, i_sc, i_td in needed:
                        s = lazy_ep_sids.get(ep_i)
                        if s is None:
                            lazy_ep_sids[ep_i] = {sid}
                            lazy_ep_totals[ep_i] = [i_sc, i_td, 0]
                        else:
                            s.add(sid)
                            tot_l = lazy_ep_totals[ep_i]
                            tot_l[0] += i_sc
                            tot_l[1] += i_td

    for ep_i, tot_l in lazy_ep_totals.items():
        if tot_l[0] > 0:
            heapq.heappush(
                heap,
                _MoveKey(
                    tot_l[0],
                    tot_l[1],
                    2,
                    0,
                    (5, ep_i[0], ep_i[1]),
                    5,
                    ep_i,
                    tot_l[2],
                ),
            )

    for ep, ep_m in sc_members_by_ep.items():
        eco, pkg = ep
        ep_sc = init_sc_sc[ep]
        ep_td = init_sc_td[ep]
        ep_rm = init_sc_rm[ep]
        for gi, mem in enumerate(ep_m):
            if mem and ep_sc[gi] >= 0:
                heapq.heappush(
                    heap,
                    _MoveKey(
                        ep_sc[gi],
                        ep_td[gi],
                        1,
                        ep_rm[gi],
                        (0, eco, pkg, -gi),
                        0,
                        (eco, pkg, gi),
                        0,
                    ),
                )
    init_sc_sc.clear()
    init_sc_td.clear()
    init_sc_rm.clear()

    def _apply_upgrades(
        commits: list[tuple[_CompState, tuple[tuple[int, int], ...]]]
    ) -> None:
        nonlocal used_slots
        newly_active: list[tuple[str, str, int]] = []
        bumped_eps: set[tuple[str, str]] = set()
        gained_sks: set[tuple[str, str, int]] = set()

        for st, upgs in commits:
            sid = st.state_id
            eco = st.eco
            changed_sv, any_nb_changed = st.commit(upgs)
            if st.has_deps:
                if not st.remaining_open_pkgs:
                    if st.cached_bundles:
                        _mark_bundle_dirty(sid, resolve=False)
                elif bundles_solved[sid]:
                    # Only re-solve when a cached bundle was invalidated, a neighbor lost
                    # ALL standalone closing fixes (or lost a mask group's last standalone fix),
                    # or a previously-failed bundle might now fit!
                    need_resolve = st.had_failed_bundle and any_nb_changed
                    if not need_resolve:
                        for nb, old_sv, new_sv in changed_sv:
                            lost_c = (old_sv & ~new_sv) & st.closes_any_mask[nb]
                            if lost_c:
                                new_c = new_sv & st.closes_any_mask[nb]
                                if not new_c:
                                    need_resolve = True
                                    break
                                for _tm, gm in mask_groups_by_ep[(eco, st.pkgs[nb])]:
                                    if (lost_c & gm) and not (new_c & gm):
                                        need_resolve = True
                                        break
                                if need_resolve:
                                    break
                    if not need_resolve and st.cached_bundles:
                        for b in st.cached_bundles:
                            for bi, bgi in b.upgrades:
                                if bi in st.committed or not ((st.base_dom[bi] >> bgi) & 1):
                                    need_resolve = True
                                    break
                            if need_resolve:
                                break
                    if need_resolve:
                        _mark_bundle_dirty(sid, resolve=True)
                else:
                    # Not yet expanded: only re-register lazy upper bound if a neighbor lost standalone fixes
                    for nb, old_sv, new_sv in changed_sv:
                        if (old_sv & ~new_sv) & st.closes_any_mask[nb]:
                            _register_lazy_bundle(st)
                            break

            for i, gi in upgs:
                pkg = st.pkgs[i]
                chosen_upgrades.append(
                    (st.dep_id, eco, pkg, rel_strs_by_ep[(eco, pkg)][gi])
                )
                if eco == "plain":
                    used_slots += 1
                else:
                    bumped_eps.add((eco, pkg))
                    sk = (eco, pkg, gi)
                    if sk not in active_shared_slots:
                        active_shared_slots.add(sk)
                        newly_active.append(sk)
                        used_slots += 1

            for nb, old_sv, new_sv in changed_sv:
                if eco == "plain":
                    _push_plain_standalone(st, nb)
                else:
                    pkg_nb = st.pkgs[nb]
                    lost = (old_sv & ~new_sv) & st.closes_any_mask[nb]
                    while lost:
                        lsb = lost & -lost
                        sk_l = (eco, pkg_nb, lsb.bit_length() - 1)
                        sk_epoch[sk_l] = sk_epoch.get(sk_l, 0) + 1
                        lost ^= lsb
                    gained = (new_sv & ~old_sv) & st.closes_any_mask[nb]
                    if gained:
                        _add_shared_gained_bits(st, nb, gained)
                        ep_nb_m = sc_members_by_ep[(eco, pkg_nb)]
                        m_g = gained
                        while m_g:
                            lsb = m_g & -m_g
                            g_n = lsb.bit_length() - 1
                            sk_n = (eco, pkg_nb, g_n)
                            if sk_n not in active_shared_slots and ep_nb_m[g_n]:
                                sk_epoch[sk_n] = sk_epoch.get(sk_n, 0) + 1
                                gained_sks.add(sk_n)
                            m_g ^= lsb

        for ep in bumped_eps:
            ep_epoch[ep] = ep_epoch.get(ep, 0) + 1

        for sk_n in gained_sks:
            ep_n = (sk_n[0], sk_n[1])
            _recompute_and_push_sc(sk_n, ep_epoch.get(ep_n, 0) + sk_epoch.get(sk_n, 0))

        for sk in newly_active:
            eco, pkg, gi = sk
            ep = (eco, pkg)
            t_mask = rel_masks_by_ep[ep][gi]
            for ost_sid, li in ep_to_exposed_states.get(ep, ()):
                ost = states[ost_sid]
                if li in ost.committed:
                    continue
                if (ost.sv_mask[li] >> gi) & 1:
                    sc_map = ost.base_score_by_mask[li]
                    assert sc_map is not None
                    bsc_v, _btd_v, cl_v, op_v, _rc_v = sc_map[t_mask]
                    if cl_v and (bsc_v > 0 or (bsc_v == 0 and not op_v)):
                        _mark_free(ost_sid)
            bsids = bundle_slot_to_sids.get(sk)
            if bsids:
                for bsid in list(bsids):
                    _mark_bundle_dirty(bsid, resolve=False)
            for csid in ep_to_coupled_states.get(ep, ()):
                states[csid].r4_dead_budget = -1

    while True:
        # 10a. Drain FREE (0-extra-slot) beneficial moves BEFORE re-solving dirty bundles
        #      (and even when used_slots == slots, so uncoupled/coupled deployments
        #      piggyback on slots just activated by the final slot!).
        if free_queue:
            free_commits: list[tuple[_CompState, tuple[tuple[int, int], ...]]] = []
            while free_queue:
                sid = free_queue.popleft()
                in_free.discard(sid)
                st = states[sid]
                if st.eco == "plain" or not st.remaining_open_pkgs:
                    continue
                if not st.has_deps:
                    sv_close = st.sv_mask[0] & st.closes_any_mask[0]
                    best_k: tuple[int, int, int, int] | None = None
                    eco = st.eco
                    pkg = st.pkgs[0]
                    rm_0 = rel_masks_by_ep[(eco, pkg)]
                    sc_map = st.base_score_by_mask[0]
                    assert sc_map is not None
                    m_sv = sv_close
                    while m_sv:
                        lsb = m_sv & -m_sv
                        gi = lsb.bit_length() - 1
                        m_sv ^= lsb
                        if (eco, pkg, gi) in active_shared_slots:
                            bsc, btd, _cl, op, rc = sc_map[rm_0[gi]]
                            if bsc > 0 or (bsc == 0 and not op):
                                k = (bsc, btd, -rc, gi)
                                if best_k is None or k > best_k:
                                    best_k = k
                    if best_k is not None:
                        free_commits.append((st, ((0, best_k[3]),)))
                    continue

                best_free_key: tuple[int, int, int] | None = None
                best_free_upgs: tuple[tuple[int, int], ...] | None = None
                eco = st.eco
                c = st.crit
                for i in sorted(st.remaining_open_pkgs):
                    sv_close = st.sv_mask[i] & st.closes_any_mask[i]
                    if not sv_close:
                        continue
                    pkg = st.pkgs[i]
                    rm_i = rel_masks_by_ep[(eco, pkg)]
                    sc_map = st.base_score_by_mask[i]
                    assert sc_map is not None
                    m_sv = sv_close
                    while m_sv:
                        lsb = m_sv & -m_sv
                        gi = lsb.bit_length() - 1
                        m_sv ^= lsb
                        if (eco, pkg, gi) in active_shared_slots:
                            bsc, btd, _cl, op, rc = sc_map[rm_i[gi]]
                            if bsc > 0 or (bsc == 0 and not op):
                                fk = (c * bsc, c * btd, -rc)
                                if best_free_key is None or fk > best_free_key:
                                    best_free_key = fk
                                    best_free_upgs = ((i, gi),)
                for b in st.cached_bundles:
                    if not (b.slot_keys - active_shared_slots):
                        if all(
                            i not in st.committed and ((st.base_dom[i] >> gi) & 1)
                            for i, gi in b.upgrades
                        ):
                            fk = (b.net_score, b.net_today, -b.rem_count)
                            if best_free_key is None or fk > best_free_key:
                                best_free_key = fk
                                best_free_upgs = b.upgrades
                if best_free_upgs is not None:
                    free_commits.append((st, best_free_upgs))
            if free_commits:
                _apply_upgrades(free_commits)
                continue

        if used_slots >= slots:
            if dirty_bundle_queue:
                while dirty_bundle_queue:
                    sid = dirty_bundle_queue.popleft()
                    in_dirty_bundle.discard(sid)
                    if not needs_bundle_resolve[sid]:
                        _sync_state_bundles(sid, 0)
                if free_queue:
                    continue
            break

        rem_slots = slots - used_slots

        while dirty_bundle_queue:
            sid = dirty_bundle_queue.popleft()
            in_dirty_bundle.discard(sid)
            _sync_state_bundles(sid, rem_slots)
        _flush_touched_bc()

        if free_queue:
            continue

        # 10b. Pop the best live move from the exact-integer max-heap!
        applied = False
        resynced = False
        while heap:
            mk = heapq.heappop(heap)
            kind = mk.kind
            if mk.cost > rem_slots:
                if kind == 2:
                    sid, _upgs = mk.payload
                    st = states[sid]
                    if mk.epoch == st.epoch and st.remaining_open_pkgs:
                        _mark_bundle_dirty(sid, resolve=True)
                        resynced = True
                    continue
                elif kind == 3:
                    skeys = mk.payload
                    tot = bc_totals.get(skeys)
                    if tot is not None and mk.epoch == tot[3]:
                        members_b = bc_members.get(skeys)
                        if members_b:
                            for sid in list(members_b.keys()):
                                if states[sid].remaining_open_pkgs:
                                    _mark_bundle_dirty(sid, resolve=True)
                                    resynced = True
                    continue
                elif kind == 5 and rem_slots >= 1 and active_shared_slots:
                    # A shared-slot coordinated bundle can cost 1 extra slot if one package is active!
                    pass
                else:
                    continue

            if kind == 4:
                sid = mk.payload
                st = states[sid]
                if bundles_solved[sid] or not st.remaining_open_pkgs:
                    continue
                if mk.epoch != st.epoch:
                    _register_lazy_bundle(st)
                    continue
                bundles_solved[sid] = True
                needs_bundle_resolve[sid] = True
                _sync_state_bundles(sid, rem_slots)
                continue

            if kind == 5:
                ep_l = mk.payload
                tot_l = lazy_ep_totals.get(ep_l)
                if tot_l is None or mk.epoch != tot_l[2]:
                    continue
                sids_l = lazy_ep_sids.pop(ep_l, None)
                lazy_ep_totals.pop(ep_l, None)
                if not sids_l:
                    continue
                for sid_l in sorted(sids_l):
                    if not bundles_solved[sid_l] and states[sid_l].remaining_open_pkgs:
                        bundles_solved[sid_l] = True
                        needs_bundle_resolve[sid_l] = True
                        _sync_state_bundles(sid_l, rem_slots)
                _flush_touched_bc()
                if free_queue:
                    resynced = True
                    break
                continue

            if kind == 0:
                sk = mk.payload
                if sk in active_shared_slots:
                    continue
                ep = (sk[0], sk[1])
                cur_ep = ep_epoch.get(ep, 0) + sk_epoch.get(sk, 0)
                if mk.epoch != cur_ep:
                    _recompute_and_push_sc(sk, cur_ep)
                    continue
                members = sc_members_by_ep[ep][sk[2]]
                if not members:
                    continue
                gi = sk[2]
                bit_gi = 1 << gi
                commits_c: list[tuple[_CompState, tuple[tuple[int, int], ...]]] = []
                for st, li, _sc_v, _td_v, _rc in members:
                    if li not in st.committed and (st.sv_mask[li] & bit_gi):
                        commits_c.append((st, ((li, gi),)))
                if not commits_c:
                    continue
                _apply_upgrades(commits_c)
                applied = True
                break

            elif kind == 1:
                sid, i, gi = mk.payload
                st = states[sid]
                if (
                    i in st.committed
                    or (st.has_deps and mk.epoch != st.epoch)
                    or not ((st.sv_mask[i] >> gi) & 1)
                ):
                    continue
                _apply_upgrades([(st, ((i, gi),))])
                applied = True
                break

            elif kind == 2:
                sid, upgs = mk.payload
                st = states[sid]
                if mk.epoch != st.epoch:
                    continue
                _apply_upgrades([(st, upgs)])
                applied = True
                break

            else:
                skeys = mk.payload
                tot = bc_totals.get(skeys)
                if tot is None or mk.epoch != tot[3]:
                    continue
                if skeys & active_shared_slots:
                    continue
                members_b = bc_members.get(skeys)
                if not members_b:
                    continue
                commits_b = [
                    (states[sid], b.upgrades)
                    for sid, b in sorted(members_b.items())
                ]
                _apply_upgrades(commits_b)
                applied = True
                break

        if not applied:
            if resynced and (dirty_bundle_queue or free_queue):
                continue
            break

    # 11. Phase 2: Exact Rule-4 closure pass (guarantees 0 Rule-4 violations;
    #     Rule 4 does not count exposures accepted on plan.day).
    # 11a. Fast standalone witness pass (O(1) bitwise check per state, zero backtracking)
    #      handles negative-net-risk or leftover standalone witnesses in <5 ms!
    if used_slots < slots:
        # Build heap of standalone witnesses: (-net_score, -net_today, extra_cost, rem_count, tie, sid, i, gi)
        r4_sv_heap: list[tuple[int, int, int, int, tuple[str, str, str, int], int, int, int]] = []
        for sid, st in enumerate(states):
            if not st.r4_open_pkgs:
                continue
            eco = st.eco
            c = st.crit
            for i in st.r4_open_pkgs:
                sv_close = st.sv_mask[i] & st.r4_closes_mask[i]
                if not sv_close:
                    continue
                pkg = st.pkgs[i]
                rm_i = rel_masks_by_ep[(eco, pkg)]
                sc_map = st.base_score_by_mask[i]
                assert sc_map is not None
                m_sv = sv_close
                while m_sv:
                    lsb = m_sv & -m_sv
                    gi = lsb.bit_length() - 1
                    m_sv ^= lsb
                    cost = 0 if (eco != "plain" and (eco, pkg, gi) in active_shared_slots) else 1
                    bsc, btd, _cl, _op, rc = sc_map[rm_i[gi]]
                    heapq.heappush(
                        r4_sv_heap,
                        (-c * bsc, -c * btd, cost, rc, (st.dep_id, eco, pkg, gi), sid, i, gi),
                    )

        # Apply >=1-slot standalone witnesses greedily (0-slot witnesses deferred to 11b
        # only if no >=1-slot witness exists anywhere).
        while used_slots < slots and r4_sv_heap:
            neg_sc, neg_td, old_cost, rc, tie, sid, i, gi = heapq.heappop(r4_sv_heap)
            st = states[sid]
            if i in st.committed or not ((st.sv_mask[i] >> gi) & 1):
                continue
            eco = st.eco
            pkg = st.pkgs[i]
            cur_cost = 0 if (eco != "plain" and (eco, pkg, gi) in active_shared_slots) else 1
            if cur_cost == 0:
                continue
            _apply_upgrades([(st, ((i, gi),))])
            if st.has_deps and st.r4_open_pkgs:
                c = st.crit
                for nb in st.r4_open_pkgs:
                    sv_close = st.sv_mask[nb] & st.r4_closes_mask[nb]
                    if not sv_close:
                        continue
                    nb_pkg = st.pkgs[nb]
                    rm_nb = rel_masks_by_ep[(eco, nb_pkg)]
                    sc_map = st.base_score_by_mask[nb]
                    assert sc_map is not None
                    m_sv = sv_close
                    while m_sv:
                        lsb = m_sv & -m_sv
                        g_nb = lsb.bit_length() - 1
                        m_sv ^= lsb
                        ncost = 0 if (eco != "plain" and (eco, nb_pkg, g_nb) in active_shared_slots) else 1
                        if ncost == 0:
                            continue
                        bsc, btd, _cl, _op, nrc = sc_map[rm_nb[g_nb]]
                        heapq.heappush(
                            r4_sv_heap,
                            (-c * bsc, -c * btd, ncost, nrc, (st.dep_id, eco, nb_pkg, g_nb), sid, nb, g_nb),
                        )

    # 11b. Exact coordinated Rule-4 witness pass (only when used_slots < slots after 11a).
    # Cache per-state witness across iterations so we never re-search unchanged states!
    if used_slots < slots:
        r4_cached: list[tuple[int, int, _BundleSol] | None] = [None] * len(states)
        while used_slots < slots:
            rem_slots = slots - used_slots

            best_nz: tuple[_CompState, _BundleSol] | None = None
            for sid, st in enumerate(states):
                if not st.r4_open_pkgs:
                    continue
                if st.r4_dead_budget >= rem_slots:
                    continue
                cached = r4_cached[sid]
                if (
                    cached is not None
                    and cached[0] == st.epoch
                    and cached[1] >= rem_slots
                    and cached[2].extra_slots <= rem_slots
                ):
                    sol: _BundleSol | None = cached[2]
                    # Recheck extra_slots against current active_shared_slots
                    if st.eco != "plain":
                        live_extra = len(sol.slot_keys - active_shared_slots)
                        if live_extra == 0 or live_extra > rem_slots:
                            sol = st.find_rule4_witness(1, rem_slots, active_shared_slots)
                            if sol is None:
                                st.r4_dead_budget = rem_slots
                                r4_cached[sid] = None
                                continue
                            r4_cached[sid] = (st.epoch, rem_slots, sol)
                else:
                    sol = st.find_rule4_witness(1, rem_slots, active_shared_slots)
                    if sol is None:
                        st.r4_dead_budget = rem_slots
                        r4_cached[sid] = None
                        continue
                    r4_cached[sid] = (st.epoch, rem_slots, sol)

                if best_nz is None or (
                    sol.net_score,
                    sol.net_today,
                    -sol.extra_slots,
                    -sol.rem_count,
                    (st.dep_id, st.eco, sol.upgrades),
                ) > (
                    best_nz[1].net_score,
                    best_nz[1].net_today,
                    -best_nz[1].extra_slots,
                    -best_nz[1].rem_count,
                    (best_nz[0].dep_id, best_nz[0].eco, best_nz[1].upgrades),
                ):
                    best_nz = (st, sol)

            if best_nz is not None:
                _apply_upgrades([(best_nz[0], best_nz[1].upgrades)])
                r4_cached[best_nz[0].state_id] = None
                continue

            best_z: tuple[_CompState, _BundleSol] | None = None
            for st in states:
                if st.eco == "plain" or not st.r4_open_pkgs:
                    continue
                sol = st.find_rule4_witness(0, 0, active_shared_slots)
                if sol is None:
                    continue
                if best_z is None or (
                    sol.net_score,
                    sol.net_today,
                    -sol.rem_count,
                    (st.dep_id, st.eco, sol.upgrades),
                ) > (
                    best_z[1].net_score,
                    best_z[1].net_today,
                    -best_z[1].rem_count,
                    (best_z[0].dep_id, best_z[0].eco, best_z[1].upgrades),
                ):
                    best_z = (st, sol)

            if best_z is not None:
                _apply_upgrades([(best_z[0], best_z[1].upgrades)])
                r4_cached[best_z[0].state_id] = None
                continue

            break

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

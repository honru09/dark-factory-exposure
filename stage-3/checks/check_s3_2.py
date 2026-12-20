#!/usr/bin/env python3
"""Clean-state, offline verification suite for Stage 3, sub-stage S3.2.

Covers:
  A: Stage-3 spec example, Rule 3 dependency mechanics (chains, outgoing prereqs,
     mutual cycles, unrun required packages, yanked non-upgraded releases, pre-existing
     broken edges, cross-ecosystem isolation, canonical equivalence, freezes/windows/slots=0,
     idempotency/already_planned/stale_time/SIGKILL/as_of).
  B: Shared-slot coordinated upgrades across deployments, 0-extra-slot piggybacking,
     negative-net-risk Rule 4 fallback, and an independent exact Rule 3 + Rule 4 oracle
     over 25 randomized trials (0 Rule 3 violations, 0 Rule 4 violations).
  C: Exact reference Stage-3 starting policy comparison over multi-day quarter simulations
     (service loss <= baseline, strictly lower on representative scenarios) and max-scale
     POST /plans latency (< 1 s with Rules 3 & 4 verified).

Run from `stage-3/`:  python3 -S checks/check_s3_2.py
"""

from __future__ import annotations

import http.client
import json
import os
import random
import signal
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

STAGE_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(STAGE_DIR))

from exposure.versions import ParsedVersion, parse_version, version_in_ranges  # noqa: E402

ECOSYSTEMS = ("plain", "wren", "heron", "crane")
LATENCY_BUDGET_MS = 1000.0
REQ_PROB = float(os.environ.get("S32_REQ_P", "0.45"))


# --------------------------------------------------------------------------- harness


def find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def start_server(port: int, data_dir: str) -> subprocess.Popen[bytes]:
    env = os.environ.copy()
    env.update(
        PORT=str(port), HOST="127.0.0.1", DATA_DIR=data_dir, PYTHONPATH=str(STAGE_DIR)
    )
    proc = subprocess.Popen(
        [sys.executable, "-S", "-m", "exposure"],
        cwd=str(STAGE_DIR),
        env=env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
    )
    deadline = time.monotonic() + 15.0
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            err = proc.stderr.read().decode("utf-8", "replace") if proc.stderr else ""
            raise RuntimeError(f"server exited early ({proc.returncode}): {err}")
        try:
            c = http.client.HTTPConnection("127.0.0.1", port, timeout=2.0)
            c.request("GET", "/health")
            r = c.getresponse()
            r.read()
            c.close()
            if r.status == 200:
                return proc
        except OSError:
            pass
        time.sleep(0.03)
    proc.kill()
    raise RuntimeError("server not healthy within 15s")


def stop_server(proc: subprocess.Popen[bytes], sig: int = signal.SIGTERM) -> str:
    err = ""
    if proc.poll() is None:
        proc.send_signal(sig)
        try:
            proc.wait(timeout=5.0)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5.0)
    if proc.stderr:
        err = proc.stderr.read().decode("utf-8", "replace")
    return err


class Client:
    def __init__(self, port: int, timeout: float = 30.0) -> None:
        self.port = port
        self.timeout = timeout
        self._conn = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
        self.last_ms = 0.0

    def close(self) -> None:
        self._conn.close()

    def request(
        self,
        method: str,
        path: str,
        payload: Any = None,
        *,
        token: str | None = None,
        idem_key: str | None = None,
    ) -> tuple[int, Any]:
        headers: dict[str, str] = {}
        if token is not None:
            headers["Authorization"] = f"Bearer {token}"
        if idem_key is not None:
            headers["Idempotency-Key"] = idem_key
        body = None
        if payload is not None:
            headers["Content-Type"] = "application/json"
            body = json.dumps(payload).encode("utf-8")
        t0 = time.perf_counter()
        try:
            self._conn.request(method, path, body=body, headers=headers)
            resp = self._conn.getresponse()
            data = resp.read()
        except (http.client.HTTPException, OSError):
            self._conn.close()
            self._conn = http.client.HTTPConnection(
                "127.0.0.1", self.port, timeout=self.timeout
            )
            self._conn.request(method, path, body=body, headers=headers)
            resp = self._conn.getresponse()
            data = resp.read()
        self.last_ms = (time.perf_counter() - t0) * 1000.0
        return resp.status, (json.loads(data.decode("utf-8")) if data else None)


def rng(i: str | None, f: str | None) -> dict[str, Any]:
    return {"introduced": i, "fixed": f}


def req(pkg: str, i: str | None = None, f: str | None = None) -> dict[str, Any]:
    return {"package": pkg, "range": rng(i, f)}


def ok(st: int, body: Any, want: int | None = None) -> Any:
    assert (st == want) if want is not None else (st in (200, 201)), (
        f"expected {want or '2xx'}, got {st}: {body}"
    )
    return body


def assert_error(st: int, body: Any, status: int, code: str, ctx: str) -> None:
    assert st == status, f"{ctx}: expected {status}, got {st} ({body})"
    assert body["error"]["code"] == code, f"{ctx}: expected {code}, got {body}"


class Env:
    def __init__(
        self,
        port: int,
        data_dir: str,
        deployments: list[tuple[str, str, int, list[int]]],
    ) -> None:
        self.port = port
        self.data_dir = data_dir
        self.proc = start_server(port, data_dir)
        self.c = Client(port)
        self.n = 0
        self.reset(deployments)

    def reset(self, deployments: list[tuple[str, str, int, list[int]]]) -> None:
        teams = sorted({d[1] for d in deployments})
        st, _ = self.c.request(
            "POST",
            "/_test/reset",
            {
                "teams": [{"team_id": t, "token": f"tok-{t}"} for t in teams],
                "deployments": [
                    {"deployment_id": d, "team_id": t, "criticality": cr, "windows": w}
                    for d, t, cr, w in deployments
                ],
                "feed_token": "feed",
                "scanner_token": "scan",
                "ops_token": "ops",
            },
        )
        assert st == 204

    def key(self) -> str:
        self.n += 1
        return f"k{self.n}"

    def post(
        self, path: str, body: Any, token: str, key: str | None = None
    ) -> tuple[int, Any]:
        return self.c.request("POST", path, body, token=token, idem_key=key or self.key())

    def release(
        self,
        pkg: str,
        ver: str,
        day: int,
        eco: str = "plain",
        requires: list[dict[str, Any]] | None = None,
    ) -> tuple[int, Any]:
        b: dict[str, Any] = {"ecosystem": eco, "package": pkg, "version": ver, "day": day}
        if requires is not None:
            b["requires"] = requires
        return self.post("/releases", b, "feed")

    def yank(self, pkg: str, ver: str, day: int, eco: str = "plain") -> tuple[int, Any]:
        return self.post(
            "/yanks", {"ecosystem": eco, "package": pkg, "version": ver, "day": day}, "feed"
        )

    def freeze(
        self, dep: str, from_day: int, until_day: int, day: int, token: str = "ops"
    ) -> tuple[int, Any]:
        return self.post(
            "/freezes",
            {"deployment_id": dep, "from": from_day, "until": until_day, "day": day},
            token,
        )

    def advisory(
        self,
        aid: str,
        pkg: str,
        ranges: list[dict[str, Any]],
        day: int,
        sev: int = 50,
        lik: int = 100,
        eco: str = "plain",
    ) -> tuple[int, Any]:
        return self.post(
            "/advisories",
            {
                "advisory_id": aid,
                "ecosystem": eco,
                "package": pkg,
                "ranges": ranges,
                "severity": sev,
                "likelihood": lik,
                "day": day,
            },
            "feed",
        )

    def exploited(self, aid: str, day: int) -> tuple[int, Any]:
        return self.post(f"/advisories/{aid}/exploited", {"day": day}, "feed")

    def scan(
        self, dep: str, day: int, pkgs: list[tuple[str, str, str]]
    ) -> tuple[int, Any]:
        return self.post(
            f"/deployments/{dep}/scans",
            {
                "day": day,
                "packages": [
                    {"ecosystem": eco, "package": p, "version": v} for eco, p, v in pkgs
                ],
            },
            "scan",
        )

    def plan(
        self, day: int, slots: int, key: str | None = None
    ) -> tuple[int, Any, float]:
        st, b = self.post("/plans", {"day": day, "slots": slots}, "ops", key=key)
        return st, b, self.c.last_ms

    def get(self, path: str, token: str = "ops") -> tuple[int, Any]:
        return self.c.request("GET", path, token=token)

    def kill_and_restart(self) -> None:
        self.c.close()
        stop_server(self.proc, signal.SIGKILL)
        self.proc = start_server(self.port, self.data_dir)
        self.c = Client(self.port)

    def close(self) -> None:
        self.c.close()
        stop_server(self.proc)


# --------------------------------------------------------------------------- Independent World & Rule 3/4 Oracle


def sla_days(sev: int) -> int:
    return 7 if sev >= 90 else 30 if sev >= 70 else 90 if sev >= 40 else 180


class World:
    """Completely independent state model + exact Rule 3/4 verifier + Stage-3 starting policy."""

    def __init__(self, deployments: list[tuple[str, str, int, list[int]]]) -> None:
        self.deps: dict[str, dict[str, Any]] = {
            d: {"team_id": t, "crit": cr, "windows": sorted(w), "running": {}, "freezes": []}
            for d, t, cr, w in deployments
        }
        # (eco, pkg, canon) -> {text, pv, yanked, reqs: [(rpkg, intro_pv, fixed_pv)]}
        self.releases: dict[tuple[str, str, str], dict[str, Any]] = {}
        # (eco, pkg) -> list[release_dict] sorted by pv
        self.rels_by_ep: dict[tuple[str, str], list[dict[str, Any]]] = {}
        # aid -> {eco, pkg, parsed_ranges, sev, lik, exploited_day}
        self.advs: dict[str, dict[str, Any]] = {}
        # (dep, aid) -> (opened_day, fix_by)
        self.open_exp: dict[tuple[str, str], tuple[int, int]] = {}

    def add_release(
        self, eco: str, pkg: str, ver: str, requires: list[dict[str, Any]] | None = None
    ) -> None:
        pv = parse_version(eco, ver)
        parsed_reqs = []
        for r in requires or []:
            iv = None if r["range"]["introduced"] is None else parse_version(eco, r["range"]["introduced"])
            fv = None if r["range"]["fixed"] is None else parse_version(eco, r["range"]["fixed"])
            parsed_reqs.append((r["package"], iv, fv))
        rec = {"eco": eco, "pkg": pkg, "text": ver, "pv": pv, "yanked": False, "reqs": parsed_reqs}
        self.releases[(eco, pkg, pv.canon_key)] = rec
        lst = self.rels_by_ep.setdefault((eco, pkg), [])
        lst.append(rec)
        lst.sort(key=lambda x: x["pv"])

    def yank(self, eco: str, pkg: str, ver: str) -> None:
        pv = parse_version(eco, ver)
        self.releases[(eco, pkg, pv.canon_key)]["yanked"] = True

    def freeze(self, dep: str, lo: int, hi: int) -> None:
        self.deps[dep]["freezes"].append((lo, hi))

    def add_advisory(
        self, aid: str, eco: str, pkg: str, ranges: list[dict[str, Any]], day: int, sev: int, lik: int = 100
    ) -> None:
        parsed = [
            (
                None if r["introduced"] is None else parse_version(eco, r["introduced"]),
                None if r["fixed"] is None else parse_version(eco, r["fixed"]),
            )
            for r in ranges
        ]
        self.advs[aid] = {
            "eco": eco, "pkg": pkg, "parsed": parsed, "sev": sev, "lik": lik, "exploited": None
        }
        for dep, dinfo in self.deps.items():
            pv = dinfo["running"].get((eco, pkg))
            if pv is not None and version_in_ranges(eco, pv, parsed):
                self.open_exp[(dep, aid)] = (day, day + sla_days(sev))

    def exploit(self, aid: str, day: int) -> None:
        self.advs[aid]["exploited"] = day

    def scan(self, dep: str, day: int, pkgs: list[tuple[str, str, str]]) -> None:
        run: dict[tuple[str, str], ParsedVersion] = {}
        for eco, pkg, ver in pkgs:
            run[(eco, pkg)] = parse_version(eco, ver)
        self.deps[dep]["running"] = run
        holding: set[str] = set()
        for aid, a in self.advs.items():
            pv = run.get((a["eco"], a["pkg"]))
            if pv is not None and version_in_ranges(a["eco"], pv, a["parsed"]):
                holding.add(aid)
        for (d, aid) in list(self.open_exp):
            if d == dep and aid not in holding:
                del self.open_exp[(d, aid)]
        for aid in holding:
            if (dep, aid) not in self.open_exp:
                self.open_exp[(dep, aid)] = (day, day + sla_days(self.advs[aid]["sev"]))

    def is_eligible(self, dep: str, day: int) -> bool:
        dinfo = self.deps[dep]
        if (day % 7) not in dinfo["windows"]:
            return False
        for lo, hi in dinfo["freezes"]:
            if lo <= day <= hi:
                return False
        return True

    def count_slots(self, upgrades: list[dict[str, str]]) -> int:
        shared: set[tuple[str, str, str]] = set()
        plain_n = 0
        for u in upgrades:
            eco = u["ecosystem"]
            if eco == "plain":
                plain_n += 1
            else:
                pv = parse_version(eco, u["version"])
                shared.add((eco, u["package"], pv.canon_key))
        return plain_n + len(shared)

    def check_rule3(
        self, upgrades: list[dict[str, str]], day: int, slots: int
    ) -> tuple[bool, str]:
        if self.count_slots(upgrades) > slots:
            return False, f"slot budget exceeded ({self.count_slots(upgrades)} > {slots})"
        seen_dep_ep: set[tuple[str, str, str]] = set()
        by_dep: dict[str, dict[tuple[str, str], ParsedVersion]] = {}
        for u in upgrades:
            dep = u["deployment_id"]
            eco = u["ecosystem"]
            pkg = u["package"]
            ver = u["version"]
            if dep not in self.deps:
                return False, f"unknown deployment {dep}"
            if not self.is_eligible(dep, day):
                return False, f"deployment {dep} ineligible (window/freeze) on day {day}"
            if (dep, eco, pkg) in seen_dep_ep:
                return False, f"duplicate upgrade for {(dep, eco, pkg)}"
            seen_dep_ep.add((dep, eco, pkg))
            run = self.deps[dep]["running"]
            if (eco, pkg) not in run:
                return False, f"{dep} does not run {(eco, pkg)}"
            pv = parse_version(eco, ver)
            rel = self.releases.get((eco, pkg, pv.canon_key))
            if rel is None or rel["yanked"]:
                return False, f"target {(eco, pkg, ver)} unreleased or yanked"
            if rel["text"] != ver:
                return False, f"emitted text {ver!r} != released text {rel['text']!r}"
            if not (pv > run[(eco, pkg)]):
                return False, f"target {ver} not strictly newer than {run[(eco, pkg)].text}"
            by_dep.setdefault(dep, {})[(eco, pkg)] = pv

        # Dependency rule (simultaneous execution per deployment)
        for dep, upg_map in by_dep.items():
            post: dict[tuple[str, str], ParsedVersion] = dict(self.deps[dep]["running"])
            post.update(upg_map)
            for (eco, pkg), pv in post.items():
                rel = self.releases.get((eco, pkg, pv.canon_key))
                reqs = rel["reqs"] if rel is not None else []
                p_upgraded = (eco, pkg) in upg_map
                for rpkg, iv, fv in reqs:
                    q_upgraded = (eco, rpkg) in upg_map
                    if p_upgraded or q_upgraded:
                        q_pv = post.get((eco, rpkg))
                        if q_pv is None:
                            return False, f"{dep}: {eco}/{pkg} requires unrun {rpkg}"
                        if not ((iv is None or q_pv >= iv) and (fv is None or q_pv < fv)):
                            return (
                                False,
                                f"{dep}: {eco}/{pkg} {pv.text} req on {rpkg} violated by {q_pv.text}",
                            )
        return True, "ok"

    def find_any_closing_set_for_dep(
        self,
        dep: str,
        day: int,
        existing_plan: list[dict[str, str]],
        slots: int,
        *,
        target_aid: str | None = None,
        fewest_upgrades: bool = False,
    ) -> list[dict[str, str]] | None:
        """Exact independent backtracking oracle: finds a Rule-3-valid set S on `dep`
        (disjoint from existing_plan) closing an open exposure (or `target_aid` if given)."""
        if not self.is_eligible(dep, day):
            return None
        used_now = self.count_slots(existing_plan)
        rem_slots = slots - used_now
        if rem_slots < 0:
            return None
        active_shared: set[tuple[str, str, str]] = set()
        existing_on_dep: dict[tuple[str, str], ParsedVersion] = {}
        for u in existing_plan:
            pv = parse_version(u["ecosystem"], u["version"])
            if u["ecosystem"] != "plain":
                active_shared.add((u["ecosystem"], u["package"], pv.canon_key))
            if u["deployment_id"] == dep:
                existing_on_dep[(u["ecosystem"], u["package"])] = pv

        run = self.deps[dep]["running"]
        # Collect open exposures on `dep` whose package isn't already upgraded in existing_plan
        target_aids_by_ep: dict[tuple[str, str], list[str]] = {}
        for (d, aid) in self.open_exp:
            if d != dep:
                continue
            if target_aid is not None and aid != target_aid:
                continue
            a = self.advs[aid]
            ep = (a["eco"], a["pkg"])
            if ep in existing_on_dep:
                continue
            target_aids_by_ep.setdefault(ep, []).append(aid)

        if not target_aids_by_ep:
            return None

        best_set: list[dict[str, str]] | None = None

        # Group by ecosystem (Rule 3 is separable by ecosystem!)
        ecos_to_check = sorted({eco for eco, _ in target_aids_by_ep})
        for eco in ecos_to_check:
            pkgs = sorted([p for e, p in run if e == eco])
            cands: dict[str, list[dict[str, Any]]] = {}
            for p in pkgs:
                if (eco, p) in existing_on_dep:
                    cands[p] = []
                    continue
                cur_pv = run[(eco, p)]
                cands[p] = [
                    r
                    for r in self.rels_by_ep.get((eco, p), [])
                    if not r["yanked"]
                    and r["pv"] > cur_pv
                    and all(rp in pkgs for rp, _, _ in r["reqs"])
                ]

            def _reqs_of(p: str, pv: ParsedVersion) -> list[tuple[str, Any, Any]]:
                rel = self.releases.get((eco, p, pv.canon_key))
                return rel["reqs"] if rel is not None else []

            def _holds(pv: ParsedVersion, iv: Any, fv: Any) -> bool:
                return (iv is None or pv >= iv) and (fv is None or pv < fv)

            def _extra_cost(added: dict[str, dict[str, Any]]) -> int:
                if eco == "plain":
                    return len(added)
                new_s = {
                    (eco, p, r["pv"].canon_key)
                    for p, r in added.items()
                    if (eco, p, r["pv"].canon_key) not in active_shared
                }
                return len(new_s)

            def _post_ok_with_existing(added: dict[str, dict[str, Any]]) -> tuple[bool, set[str]]:
                """Return (consistent_among_upgraded, forced_stay_packages)."""
                post: dict[str, ParsedVersion] = {p: run[(eco, p)] for p in pkgs}
                upgraded: set[str] = set()
                for p in pkgs:
                    if (eco, p) in existing_on_dep:
                        post[p] = existing_on_dep[(eco, p)]
                        upgraded.add(p)
                for p, r in added.items():
                    post[p] = r["pv"]
                    upgraded.add(p)
                forced: set[str] = set()
                for p in pkgs:
                    p_up = p in upgraded
                    for rpkg, iv, fv in _reqs_of(p, post[p]):
                        if rpkg not in post:
                            if p_up:
                                return False, set()
                            continue
                        q_up = rpkg in upgraded
                        if p_up or q_up:
                            if not _holds(post[rpkg], iv, fv):
                                if p_up and q_up:
                                    return False, set()
                                if p_up and not q_up:
                                    forced.add(rpkg)
                                else:
                                    # not p_up and q_up -> p (STAY) violates upgraded q
                                    forced.add(p)
                return True, forced

            def _dfs(added: dict[str, dict[str, Any]]) -> None:
                nonlocal best_set
                if best_set is not None and not fewest_upgrades:
                    return
                if best_set is not None and len(added) >= len(best_set):
                    return
                if _extra_cost(added) > rem_slots:
                    return
                ok_flag, forced = _post_ok_with_existing(added)
                if not ok_flag:
                    return
                if not forced:
                    cand_list = [
                        {
                            "deployment_id": dep,
                            "ecosystem": eco,
                            "package": p,
                            "version": r["text"],
                        }
                        for p, r in sorted(added.items())
                    ]
                    if best_set is None or len(cand_list) < len(best_set):
                        best_set = cand_list
                    return
                # Pick forced package with fewest candidates
                # First check if any forced package is already in existing_on_dep (impossible)
                for fp in forced:
                    if (eco, fp) in existing_on_dep or not cands[fp]:
                        return
                pick = min(forced, key=lambda fp: (len(cands[fp]), fp))
                for r in cands[pick]:
                    added[pick] = r
                    _dfs(added)
                    del added[pick]
                    if best_set is not None and not fewest_upgrades:
                        return

            for (e, p), aids in sorted(target_aids_by_ep.items()):
                if e != eco:
                    continue
                for r in cands[p]:
                    closes = any(
                        not version_in_ranges(eco, r["pv"], self.advs[aid]["parsed"])
                        for aid in aids
                    )
                    if not closes:
                        continue
                    _dfs({p: r})
                    if best_set is not None and not fewest_upgrades:
                        return best_set

        return best_set

    def check_rule4(
        self, upgrades: list[dict[str, str]], day: int, slots: int
    ) -> tuple[bool, str]:
        used = self.count_slots(upgrades)
        if used >= slots:
            return True, "ok (full slots)"
        for dep in sorted(self.deps):
            witness = self.find_any_closing_set_for_dep(dep, day, upgrades, slots)
            if witness is not None:
                return (
                    False,
                    f"Rule 4 violated (used {used} < {slots}): witness on {dep}: {witness}",
                )
        return True, "ok (no witness)"

    def starting_policy_plan(self, day: int, slots: int) -> list[dict[str, str]]:
        """Exact reference implementation of Stage 3 'A starting policy' (stage-3.md)."""
        if slots <= 0:
            return []
        plan: list[dict[str, str]] = []

        def _weight(dep: str, aid: str) -> int:
            opened, fix_by = self.open_exp[(dep, aid)]
            a = self.advs[aid]
            crit = self.deps[dep]["crit"]
            exp_m = 10 if (a["exploited"] is not None and a["exploited"] <= day) else 1
            ov_m = 5 if day > fix_by else 1
            return crit * a["sev"] * exp_m * ov_m

        # Rank open exposures on eligible deployments by weight desc, dep asc, aid asc
        ranked: list[tuple[int, str, str]] = []
        for (dep, aid) in self.open_exp:
            if not self.is_eligible(dep, day):
                continue
            ranked.append((-_weight(dep, aid), dep, aid))
        ranked.sort()

        while self.count_slots(plan) < slots:
            # Walk 1: single-upgrade walk (repeat while a walk adds >= 1 upgrade)
            added_any = False
            while self.count_slots(plan) < slots:
                walk_added = False
                for _nw, dep, aid in ranked:
                    if self.count_slots(plan) >= slots:
                        break
                    a = self.advs[aid]
                    eco, pkg = a["eco"], a["pkg"]
                    if any(
                        u["deployment_id"] == dep and u["ecosystem"] == eco and u["package"] == pkg
                        for u in plan
                    ):
                        continue
                    cur_pv = self.deps[dep]["running"][(eco, pkg)]
                    # Oldest unyanked release newer than cur_pv closing `aid` and allowed by Rule 3
                    for r in self.rels_by_ep.get((eco, pkg), []):
                        if r["yanked"] or not (r["pv"] > cur_pv):
                            continue
                        if version_in_ranges(eco, r["pv"], a["parsed"]):
                            continue
                        cand = {
                            "deployment_id": dep,
                            "ecosystem": eco,
                            "package": pkg,
                            "version": r["text"],
                        }
                        ok3, _ = self.check_rule3(plan + [cand], day, slots)
                        if ok3:
                            plan.append(cand)
                            walk_added = True
                            added_any = True
                            break
                if not walk_added:
                    break

            if self.count_slots(plan) >= slots:
                break

            # Walk 2: first exposure closable by a coordinated set on its deployment (fewest upgrades)
            coord_added = False
            for _nw, dep, aid in ranked:
                a = self.advs[aid]
                eco, pkg = a["eco"], a["pkg"]
                if any(
                    u["deployment_id"] == dep and u["ecosystem"] == eco and u["package"] == pkg
                    for u in plan
                ):
                    continue
                s = self.find_any_closing_set_for_dep(
                    dep, day, plan, slots, target_aid=aid, fewest_upgrades=True
                )
                if s is not None:
                    plan.extend(s)
                    coord_added = True
                    break
            if not coord_added:
                break

        plan.sort(key=lambda u: (u["deployment_id"], u["ecosystem"], u["package"]))
        return plan

    def daily_loss_after_plan(self, day: int, upgrades: list[dict[str, str]]) -> int:
        """Apply plan upgrades in-place (as scans) and compute day's loss (§11)."""
        by_dep: dict[str, dict[tuple[str, str], str]] = {}
        for u in upgrades:
            by_dep.setdefault(u["deployment_id"], {})[(u["ecosystem"], u["package"])] = u["version"]
        for dep, changes in by_dep.items():
            new_pkgs: list[tuple[str, str, str]] = []
            for (eco, pkg), pv in self.deps[dep]["running"].items():
                new_pkgs.append((eco, pkg, changes.get((eco, pkg), pv.text)))
            self.scan(dep, day, new_pkgs)
        loss = 0
        for (dep, aid), (_op, fix_by) in self.open_exp.items():
            a = self.advs[aid]
            crit = self.deps[dep]["crit"]
            exp_m = 10 if (a["exploited"] is not None and a["exploited"] <= day) else 1
            ov_m = 5 if day > fix_by else 1
            loss += crit * a["sev"] * exp_m * ov_m
        return loss


# --------------------------------------------------------------------------- A: Spec example & Rule 3


def test_spec_and_rule3_mechanics(tmp: str) -> None:
    # 1. Exact spec example (stage-3.md "Plans")
    env = Env(find_free_port(), tmp, [("d1", "t1", 3, [0, 1, 2, 3, 4, 5, 6])])
    try:
        ok(*env.release("libz", "1.0.0", 0))
        ok(*env.release("api", "1.0.0", 0, requires=[req("libz", None, "1.1.0")]))
        ok(*env.release("worker", "1.0.0", 0, requires=[req("libz", None, "1.1.0")]))
        ok(*env.release("libz", "1.1.0", 0))
        ok(*env.release("libz", "2.0.0", 0))
        ok(*env.release("api", "2.0.0", 0, requires=[req("libz", "1.1.0", None)]))
        ok(*env.release("worker", "2.0.0", 0, requires=[req("libz", "1.1.0", "2.0.0")]))
        ok(*env.advisory("A1", "libz", [rng(None, "1.1.0")], 0, sev=80))
        ok(*env.scan("d1", 0, [("plain", "libz", "1.0.0"), ("plain", "api", "1.0.0"), ("plain", "worker", "1.0.0")]))

        # With 2 slots: no set fits -> empty plan
        st, b, _ = env.plan(0, 2)
        assert ok(st, b, 201)["plan"]["upgrades"] == [], b
        # With 3 slots on day 1: must pick {api->2.0.0, libz->1.1.0, worker->2.0.0} (NOT libz 2.0.0!)
        st, b, _ = env.plan(1, 3, key="spec-plan-day1")
        upgs = ok(st, b, 201)["plan"]["upgrades"]
        assert upgs == [
            {"deployment_id": "d1", "ecosystem": "plain", "package": "api", "version": "2.0.0"},
            {"deployment_id": "d1", "ecosystem": "plain", "package": "libz", "version": "1.1.0"},
            {"deployment_id": "d1", "ecosystem": "plain", "package": "worker", "version": "2.0.0"},
        ], upgs
        # Idempotency, already_planned, stale_time, SIGKILL, and as_of unaffected
        st2, b2, _ = env.plan(1, 3, key="spec-plan-day1")
        assert (st2, b2) == (st, b)
        st3, b3, _ = env.plan(1, 3)
        assert_error(st3, b3, 409, "already_planned", "already planned day 1")
        st4, b4, _ = env.plan(0, 3)
        assert_error(st4, b4, 409, "stale_time", "stale time day 0")
        assert env.get("/summary?as_of=0")[1]["open_exposures"] == 1
        assert env.get("/summary?as_of=1")[1]["open_exposures"] == 1  # plan changes nothing running!
        env.kill_and_restart()
        st5, b5, _ = env.plan(1, 3, key="spec-plan-day1")
        assert (st5, b5) == (st, b)
        st6, b6, _ = env.plan(2, 0)
        assert ok(st6, b6, 201)["plan"]["upgrades"] == []

        # 2. Transitive chain (app -> mid -> leaf), outgoing prerequisite, mutual cycle (a <-> b),
        #    unrun required package, yanked non-upgraded release, pre-existing broken edge,
        #    cross-ecosystem isolation, canonical equivalence (heron/wren/crane), freeze/window.
        env.reset([
            ("d-chain", "t1", 3, [0, 1, 2, 3, 4, 5, 6]),
            ("d-prereq", "t1", 3, [0, 1, 2, 3, 4, 5, 6]),
            ("d-cycle", "t1", 3, [0, 1, 2, 3, 4, 5, 6]),
            ("d-unrun", "t1", 3, [0, 1, 2, 3, 4, 5, 6]),
            ("d-yank", "t1", 3, [0, 1, 2, 3, 4, 5, 6]),
            ("d-broken", "t1", 3, [0, 1, 2, 3, 4, 5, 6]),
            ("d-eco", "t1", 3, [0, 1, 2, 3, 4, 5, 6]),
            ("d-frozen", "t1", 5, [0, 1, 2, 3, 4, 5, 6]),
            ("d-window", "t1", 5, [6]),  # not in window on days 0..5
        ])
        # Chain
        ok(*env.release("leaf", "1.0.0", 0))
        ok(*env.release("leaf", "2.0.0", 0))
        ok(*env.release("mid", "1.0.0", 0, requires=[req("leaf", None, "2.0.0")]))
        ok(*env.release("mid", "2.0.0", 0, requires=[req("leaf", "2.0.0", None)]))
        ok(*env.release("app", "1.0.0", 0, requires=[req("mid", None, "2.0.0")]))
        ok(*env.release("app", "2.0.0", 0, requires=[req("mid", "2.0.0", None)]))
        ok(*env.advisory("A-LEAF", "leaf", [rng(None, "2.0.0")], 0, sev=80))
        ok(*env.scan("d-chain", 0, [("plain", "leaf", "1.0.0"), ("plain", "mid", "1.0.0"), ("plain", "app", "1.0.0")]))

        # Outgoing prerequisite
        ok(*env.release("top", "1.0.0", 0))
        ok(*env.release("top", "2.0.0", 0, requires=[req("helper", "2.0.0", None)]))
        ok(*env.release("helper", "1.0.0", 0))
        ok(*env.release("helper", "2.0.0", 0))
        ok(*env.advisory("A-TOP", "top", [rng(None, "2.0.0")], 0, sev=80))
        ok(*env.scan("d-prereq", 0, [("plain", "top", "1.0.0"), ("plain", "helper", "1.0.0")]))

        # Mutual cycle
        ok(*env.release("ca", "1.0.0", 0, requires=[req("cb", None, "2.0.0")]))
        ok(*env.release("cb", "1.0.0", 0, requires=[req("ca", None, "2.0.0")]))
        ok(*env.release("ca", "2.0.0", 0, requires=[req("cb", "2.0.0", None)]))
        ok(*env.release("cb", "2.0.0", 0, requires=[req("ca", "2.0.0", None)]))
        ok(*env.advisory("A-CA", "ca", [rng(None, "2.0.0")], 0, sev=80))
        ok(*env.scan("d-cycle", 0, [("plain", "ca", "1.0.0"), ("plain", "cb", "1.0.0")]))

        # Unrun required package
        ok(*env.release("lonely", "1.0.0", 0))
        ok(*env.release("lonely", "2.0.0", 0, requires=[req("ghost", "1.0.0", None)]))
        ok(*env.advisory("A-LONELY", "lonely", [rng(None, "2.0.0")], 0, sev=95))
        ok(*env.scan("d-unrun", 0, [("plain", "lonely", "1.0.0")]))

        # Yanked non-upgraded release still enforces requires
        ok(*env.release("ylib", "1.0.0", 0))
        ok(*env.release("ylib", "2.0.0", 0))
        ok(*env.release("yclient", "1.0.0", 0, requires=[req("ylib", None, "2.0.0")]))
        ok(*env.advisory("A-YLIB", "ylib", [rng(None, "2.0.0")], 0, sev=95))
        ok(*env.scan("d-yank", 0, [("plain", "ylib", "1.0.0"), ("plain", "yclient", "1.0.0")]))
        ok(*env.yank("yclient", "1.0.0", 0))  # yanked AFTER scan; no yclient 2.0.0 exists -> ylib blocked!

        # Pre-existing broken edge (ba 1.0.0 requires bb >= 2.0.0 while bb is 1.0.0)
        ok(*env.release("ba", "1.0.0", 0, requires=[req("bb", "2.0.0", None)]))
        ok(*env.release("bb", "1.0.0", 0))
        ok(*env.release("bb", "1.5.0", 0))  # still < 2.0.0 (forbidden by ba!)
        ok(*env.release("bc", "1.0.0", 0))
        ok(*env.release("bc", "2.0.0", 0))
        ok(*env.advisory("A-BB", "bb", [rng(None, "1.5.0")], 0, sev=95))
        ok(*env.advisory("A-BC", "bc", [rng(None, "2.0.0")], 0, sev=50))
        ok(*env.scan("d-broken", 0, [("plain", "ba", "1.0.0"), ("plain", "bb", "1.0.0"), ("plain", "bc", "1.0.0")]))

        # Cross-ecosystem isolation + canonical equivalence in heron/crane/wren
        ok(*env.release("iso", "1.0.0", 0, eco="plain"))
        ok(*env.release("iso", "2.0.0", 0, eco="plain"))
        ok(*env.release("iso", "1.0.0", 0, eco="wren"))
        ok(*env.release("wclient", "1.0.0", 0, eco="wren", requires=[req("iso", None, "2.0.0")]))
        ok(*env.advisory("A-ISO-P", "iso", [rng(None, "2.0.0")], 0, sev=80, eco="plain"))
        # Heron canonical equivalence: scan runs 1.0.0 matching release 1.0 (requires hlib < 2.0)
        ok(*env.release("hlib", "1.0", 0, eco="heron"))
        ok(*env.release("hlib", "2.0", 0, eco="heron"))
        ok(*env.release("hclient", "1.0", 0, eco="heron", requires=[req("hlib", None, "2.0.0")]))
        ok(*env.release("hclient", "2.0", 0, eco="heron", requires=[req("hlib", "2.0.0", None)]))
        ok(*env.advisory("A-HLIB", "hlib", [rng(None, "2.0.0")], 0, sev=85, eco="heron"))
        # Crane canonical equivalence: scan runs 0:1.0-0 matching release 1.0
        ok(*env.release("clib", "1.0", 0, eco="crane"))
        ok(*env.release("clib", "2.0", 0, eco="crane"))
        ok(*env.release("cclient", "1.0", 0, eco="crane", requires=[req("clib", None, "0:2.0-0")]))
        ok(*env.release("cclient", "2.0", 0, eco="crane", requires=[req("clib", "0:2.0-0", None)]))
        ok(*env.advisory("A-CLIB", "clib", [rng(None, "2.0-0")], 0, sev=85, eco="crane"))
        ok(*env.scan("d-eco", 0, [
            ("plain", "iso", "1.0.0"),
            ("wren", "iso", "1.0.0"),
            ("wren", "wclient", "1.0.0"),
            ("heron", "hlib", "1.0.0"),
            ("heron", "hclient", "1.0.0"),
            ("crane", "clib", "0:1.0-0"),
            ("crane", "cclient", "0:1.0-0"),
        ]))

        # Frozen & out-of-window
        ok(*env.scan("d-frozen", 0, [("plain", "bc", "1.0.0")]))
        ok(*env.freeze("d-frozen", 0, 2, 0))
        ok(*env.scan("d-window", 0, [("plain", "bc", "1.0.0")]))

        st, b, _ = env.plan(0, 50)
        upgs = ok(st, b, 201)["plan"]["upgrades"]
        by_dep: dict[str, dict[tuple[str, str], str]] = {}
        for u in upgs:
            by_dep.setdefault(u["deployment_id"], {})[(u["ecosystem"], u["package"])] = u["version"]

        assert by_dep.get("d-chain") == {
            ("plain", "app"): "2.0.0", ("plain", "leaf"): "2.0.0", ("plain", "mid"): "2.0.0"
        }, by_dep
        assert by_dep.get("d-prereq") == {
            ("plain", "helper"): "2.0.0", ("plain", "top"): "2.0.0"
        }, by_dep
        assert by_dep.get("d-cycle") == {
            ("plain", "ca"): "2.0.0", ("plain", "cb"): "2.0.0"
        }, by_dep
        assert "d-unrun" not in by_dep, "unrun required package must be rejected"
        assert "d-yank" not in by_dep, "yanked non-upgraded release must enforce requires"
        assert by_dep.get("d-broken") == {("plain", "bc"): "2.0.0"}, (
            f"pre-existing broken ba->bb must allow bc but block bb->1.5.0: {by_dep.get('d-broken')}"
        )
        assert by_dep.get("d-eco") == {
            ("plain", "iso"): "2.0.0",
            ("heron", "hclient"): "2.0",
            ("heron", "hlib"): "2.0",
            ("crane", "cclient"): "2.0",
            ("crane", "clib"): "2.0",
        }, f"cross-eco + canonical equivalence mismatch: {by_dep.get('d-eco')}"
        assert "d-frozen" not in by_dep
        assert "d-window" not in by_dep

        # Now add bb 2.0.0 (satisfies ba's pre-existing broken requirement!) -> bb can now upgrade!
        ok(*env.release("bb", "2.0.0", 1))
        st, b, _ = env.plan(1, 50)
        upgs1 = ok(st, b, 201)["plan"]["upgrades"]
        assert any(
            u == {"deployment_id": "d-broken", "ecosystem": "plain", "package": "bb", "version": "2.0.0"}
            for u in upgs1
        ), upgs1
    finally:
        env.close()


# --------------------------------------------------------------------------- B: Shared slots + Rule 4 + Oracle


def test_shared_slots_and_rule4(tmp: str) -> None:
    env = Env(
        find_free_port(),
        tmp,
        [("d1", "t1", 4, [0, 1, 2, 3, 4, 5, 6]), ("d2", "t1", 4, [0, 1, 2, 3, 4, 5, 6])],
    )
    try:
        # 1. Multi-deployment coordinated upgrades sharing wren slots (6 upgrades in 3 slots!)
        ok(*env.release("libz", "1.0.0", 0, eco="wren"))
        ok(*env.release("libz", "1.1.0+b1", 0, eco="wren"))
        ok(*env.release("api", "1.0.0", 0, eco="wren", requires=[req("libz", None, "1.1.0")]))
        ok(*env.release("api", "2.0.0", 0, eco="wren", requires=[req("libz", "1.1.0", None)]))
        ok(*env.release("worker", "1.0.0", 0, eco="wren", requires=[req("libz", None, "1.1.0")]))
        ok(*env.release("worker", "2.0.0", 0, eco="wren", requires=[req("libz", "1.1.0", "2.0.0")]))
        ok(*env.advisory("A1", "libz", [rng(None, "1.1.0")], 0, sev=80, eco="wren"))
        for dep in ("d1", "d2"):
            ok(*env.scan(dep, 0, [("wren", "libz", "1.0.0"), ("wren", "api", "1.0.0"), ("wren", "worker", "1.0.0")]))

        st, b, _ = env.plan(0, 3)
        upgs = ok(st, b, 201)["plan"]["upgrades"]
        assert len(upgs) == 6, f"expected 6 upgrades across 2 deps in 3 shared slots, got {upgs}"
        assert {u["deployment_id"] for u in upgs} == {"d1", "d2"}
        assert all(u["version"] == "1.1.0+b1" for u in upgs if u["package"] == "libz")

        # 2. 0-extra-slot Rule 4 witness (negative net risk on d2 piggybacking on d1's active shared slots!)
        env.reset([
            ("d1", "t1", 5, [0, 1, 2, 3, 4, 5, 6]),
            ("d2", "t1", 1, [0, 1, 2, 3, 4, 5, 6]),
        ])
        ok(*env.release("lib", "1.0.0", 0, eco="wren"))
        ok(*env.release("lib", "2.0.0", 0, eco="wren"))
        ok(*env.release("cli", "1.0.0", 0, eco="wren", requires=[req("lib", None, "2.0.0")]))
        ok(*env.release("cli", "2.0.0", 0, eco="wren", requires=[req("lib", "2.0.0", None)]))
        # A-OLD closes on lib 2.0.0 (sev 10); A-NEW opens on cli 2.0.0 (sev 95 -> negative net risk!)
        # Give d1 a huge sev-95 advisory on lib 1.0.0 that d2 also runs, or give d1 another pkg:
        # Simpler: d1 runs ONLY lib 1.0.0 (so d1 upgrades lib->2.0.0 cleanly for +80),
        # and d2 runs lib 1.0.0 + cli 1.0.0 where cli 2.0.0 has a sev-95 advisory,
        # AND d1 also upgrades cli->2.0.0 via a separate high-risk advisory on cli 1.0.0?
        # Even cleaner:
        # d1 runs lib 1.0.0 (exposed to A-LIB sev 95 -> +95) and cli 1.0.0 (exposed to A-CLI1 sev 95 -> +95).
        # d2 runs lib 1.0.0 (exposed to A-LIB-SMALL sev 10 on lib < 2.0.0? Wait, advisories apply to all).
        # Better: d1 runs lib 1.0.0 (A-LIB sev 20 on <2.0.0, A-LIB-NEW sev 90 on >=2.0.0 -> net NEGATIVE!).
        # Actually: d1 has high-value upgrade (wren, p, 2.0.0) closing A-P (sev 95) -> slot 1 active!
        # d2 ALSO runs (wren, p, 1.5.0) which is NOT affected by A-P, only affected by A-SMALL (sev 5 on [1.5.0, 2.0.0))
        # while p 2.0.0 is affected by A-BIG (sev 80 on >=2.0.0) — so for d1 (+95 - 80 > 0) it's beneficial,
        # while for d2 (+5 - 80 < 0) it's NEGATIVE net risk AND takes 0 extra slots!
        ok(*env.release("p", "1.0.0", 0, eco="wren"))
        ok(*env.release("p", "1.5.0", 0, eco="wren"))
        ok(*env.release("p", "2.0.0", 0, eco="wren"))
        ok(*env.advisory("A-P-CRIT", "p", [rng("1.0.0", "1.5.0")], 0, sev=95, eco="wren"))
        ok(*env.advisory("A-P-SMALL", "p", [rng("1.5.0", "2.0.0")], 0, sev=5, eco="wren"))
        ok(*env.advisory("A-P-REG", "p", [rng("2.0.0", None)], 0, sev=80, eco="wren"))
        ok(*env.scan("d1", 0, [("wren", "p", "1.0.0")]))
        ok(*env.scan("d2", 0, [("wren", "p", "1.5.0")]))
        ok(*env.yank("p", "1.5.0", 0, eco="wren"))  # so d1 can only upgrade to 2.0.0 (1 slot), leaving d2 a 0-slot negative-risk Rule-4 witness!
        # With slots=2: d1 takes 1 slot (p->2.0.0); used_slots=1 < 2 -> Rule 4 MUST upgrade d2 too (0 extra slots)!
        st, b, _ = env.plan(0, 2)
        upgs = ok(st, b, 201)["plan"]["upgrades"]
        assert upgs == [
            {"deployment_id": "d1", "ecosystem": "wren", "package": "p", "version": "2.0.0"},
            {"deployment_id": "d2", "ecosystem": "wren", "package": "p", "version": "2.0.0"},
        ], f"0-extra-slot Rule 4 witness missed: {upgs}"

        # 3. Coordinated negative-net-risk Rule 4 fallback (plain, 2 slots needed)
        env.reset([("d1", "t1", 3, [0, 1, 2, 3, 4, 5, 6])])
        ok(*env.release("x", "1.0.0", 0))
        ok(*env.release("x", "2.0.0", 0))
        ok(*env.release("y", "1.0.0", 0, requires=[req("x", None, "2.0.0")]))
        ok(*env.release("y", "2.0.0", 0, requires=[req("x", "2.0.0", None)]))
        ok(*env.advisory("A-X-LOW", "x", [rng(None, "2.0.0")], 0, sev=10))
        ok(*env.advisory("A-Y-HIGH", "y", [rng("2.0.0", None)], 0, sev=95))
        ok(*env.scan("d1", 0, [("plain", "x", "1.0.0"), ("plain", "y", "1.0.0")]))
        st, b, _ = env.plan(0, 5)
        upgs = ok(st, b, 201)["plan"]["upgrades"]
        assert upgs == [
            {"deployment_id": "d1", "ecosystem": "plain", "package": "x", "version": "2.0.0"},
            {"deployment_id": "d1", "ecosystem": "plain", "package": "y", "version": "2.0.0"},
        ], f"coordinated negative-net-risk Rule 4 fallback missed: {upgs}"
    finally:
        env.close()


def test_randomized_exact_oracle(tmp: str, n_trials: int = 25) -> None:
    """Run >= 25 randomized trials against the independent exact Rule 3 + Rule 4 oracle."""
    port = find_free_port()
    env = Env(port, tmp, [("d0", "t0", 1, [0])])
    try:
        eco_vers = {
            "plain": ["1.0.0", "1.1.0", "2.0.0", "2.1.0"],
            "wren": ["1.0.0", "1.1.0-rc.1", "1.1.0+a", "2.0.0"],
            "heron": ["1.0", "1.1", "2.0", "2.1.post1"],
            "crane": ["1.0", "1.1-1", "2.0~rc1", "2.0-1"],
        }
        for seed in range(1, n_trials + 1):
            rnd = random.Random(1000 + seed)
            n_deps = rnd.randint(2, 4)
            deps = [
                (f"d{i}", f"t{i % 2}", rnd.randint(1, 5), sorted(rnd.sample(range(7), rnd.randint(3, 7))))
                for i in range(n_deps)
            ]
            # Ensure at least 2 deps are in window on day 3
            for idx in range(min(2, n_deps)):
                if 3 not in deps[idx][3]:
                    deps[idx] = (deps[idx][0], deps[idx][1], deps[idx][2], sorted(deps[idx][3] + [3]))
            env.reset(deps)
            world = World(deps)

            ecos = rnd.sample(ECOSYSTEMS, rnd.randint(1, 3))
            pkgs = [f"p{i}" for i in range(rnd.randint(4, 6))]
            released: dict[tuple[str, str], list[str]] = {}

            for eco in ecos:
                vs = eco_vers[eco]
                for p in pkgs:
                    for v_idx, v in enumerate(vs):
                        # Generate requires (including cycles, tight ranges, open ranges, unrun pkgs)
                        reqs: list[dict[str, Any]] = []
                        if rnd.random() < 0.55:
                            others = [q for q in pkgs if q != p]
                            if rnd.random() < 0.08:
                                others.append("ghost")
                            chosen_qs = rnd.sample(others, rnd.randint(1, min(2, len(others))))
                            for q in chosen_qs:
                                mode = rnd.choice(["upper", "lower", "band", "any"])
                                if mode == "upper":
                                    r_obj = req(q, None, rnd.choice(vs[1:]))
                                elif mode == "lower":
                                    r_obj = req(q, rnd.choice(vs[:-1]), None)
                                elif mode == "band":
                                    lo_i, hi_i = sorted(rnd.sample(range(len(vs)), 2))
                                    r_obj = req(q, vs[lo_i], vs[hi_i])
                                else:
                                    r_obj = req(q, None, None)
                                reqs.append(r_obj)
                        ok(*env.release(p, v, 0, eco=eco, requires=reqs))
                        world.add_release(eco, p, v, reqs)
                        released.setdefault((eco, p), []).append(v)

            # Advisories (including severity 0 and regressions on newer versions)
            adv_n = 0
            for eco in ecos:
                vs = eco_vers[eco]
                for p in pkgs:
                    if rnd.random() < 0.7:
                        adv_n += 1
                        aid = f"A{seed}-{adv_n}"
                        lo_i, hi_i = sorted(rnd.sample(range(len(vs)), 2))
                        r_list = [rnd.choice([rng(None, vs[hi_i]), rng(vs[lo_i], None), rng(vs[lo_i], vs[hi_i])])]
                        sev = rnd.choice([0, 20, 50, 80, 95])
                        ok(*env.advisory(aid, p, r_list, 1, sev=sev, lik=rnd.randint(0, 1000), eco=eco))
                        world.add_advisory(aid, eco, p, r_list, 1, sev=sev)
                        if rnd.random() < 0.25:
                            ok(*env.exploited(aid, 1))
                            world.exploit(aid, 1)

            # Scans on day 2
            for dep, *_ in deps:
                scan_pkgs: list[tuple[str, str, str]] = []
                for eco in ecos:
                    vs = eco_vers[eco]
                    chosen_ps = rnd.sample(pkgs, rnd.randint(3, len(pkgs)))
                    for p in chosen_ps:
                        v = rnd.choice(vs[:3])
                        scan_pkgs.append((eco, p, v))
                ok(*env.scan(dep, 2, scan_pkgs))
                world.scan(dep, 2, scan_pkgs)

            # Random yanks (some on currently-running versions, some on target versions!)
            for (eco, p), vs in sorted(released.items()):
                if rnd.random() < 0.2:
                    yv = rnd.choice(vs)
                    ok(*env.yank(p, yv, 2, eco=eco))
                    world.yank(eco, p, yv)

            # Random freeze on one deployment
            if rnd.random() < 0.35:
                fdep = rnd.choice(deps)[0]
                ok(*env.freeze(fdep, 3, 4, 2))
                world.freeze(fdep, 3, 4)

            # Test multiple slot budgets across consecutive days (tight, medium, generous)
            for offset, sl in enumerate((1, 2, 3, 5, 12)):
                plan_day = 3 + offset
                st, b, _ = env.plan(plan_day, sl)
                upgs = ok(st, b, 201)["plan"]["upgrades"]
                ok3, msg3 = world.check_rule3(upgs, plan_day, sl)
                assert ok3, f"seed {seed} day {plan_day} slots {sl}: Rule 3 failed: {msg3}\nupgs={upgs}"
                ok4, msg4 = world.check_rule4(upgs, plan_day, sl)
                assert ok4, f"seed {seed} day {plan_day} slots {sl}: Rule 4 failed: {msg4}\nupgs={upgs}"
                # Verify deterministic ordering of upgrades
                keys = [(u["deployment_id"], u["ecosystem"], u["package"]) for u in upgs]
                assert keys == sorted(keys), f"upgrades not sorted: {keys}"
    finally:
        env.close()


# --------------------------------------------------------------------------- C: Quarter loss vs Starting Policy


def run_quarter_comparison(
    tmp: str,
    name: str,
    deployments: list[tuple[str, str, int, list[int]]],
    releases_spec: list[tuple[int, str, str, str, list[dict[str, Any]]]],
    advisories_spec: list[tuple[int, str, str, str, list[dict[str, Any]], int, int]],
    exploits_spec: list[tuple[int, str]],
    initial_scans: list[tuple[str, list[tuple[str, str, str]]]],
    yanks_spec: list[tuple[int, str, str, str]],
    freezes_spec: list[tuple[int, str, int, int]],
    n_days: int,
    slots_per_day: int,
) -> tuple[int, int]:
    """Run identical multi-day quarter against our HTTP service and the reference starting policy."""
    # 1. Service run
    env = Env(find_free_port(), tmp, deployments)
    svc_world = World(deployments)
    base_world = World(deployments)
    try:
        rel_by_day: dict[int, list[Any]] = {}
        for item in releases_spec:
            rel_by_day.setdefault(item[0], []).append(item)
        adv_by_day: dict[int, list[Any]] = {}
        for item in advisories_spec:
            adv_by_day.setdefault(item[0], []).append(item)
        exp_by_day: dict[int, list[str]] = {}
        for d, aid in exploits_spec:
            exp_by_day.setdefault(d, []).append(aid)
        yank_by_day: dict[int, list[Any]] = {}
        for item in yanks_spec:
            yank_by_day.setdefault(item[0], []).append(item)
        frz_by_day: dict[int, list[Any]] = {}
        for item in freezes_spec:
            frz_by_day.setdefault(item[0], []).append(item)

        svc_loss = 0
        base_loss = 0

        for d in range(n_days):
            for _d, eco, p, v, r in rel_by_day.get(d, []):
                ok(*env.release(p, v, d, eco=eco, requires=r))
                svc_world.add_release(eco, p, v, r)
                base_world.add_release(eco, p, v, r)
            for _d, aid, eco, p, rngs, sev, lik in adv_by_day.get(d, []):
                ok(*env.advisory(aid, p, rngs, d, sev=sev, lik=lik, eco=eco))
                svc_world.add_advisory(aid, eco, p, rngs, d, sev=sev, lik=lik)
                base_world.add_advisory(aid, eco, p, rngs, d, sev=sev, lik=lik)
            for aid in exp_by_day.get(d, []):
                ok(*env.exploited(aid, d))
                svc_world.exploit(aid, d)
                base_world.exploit(aid, d)
            if d == 0:
                for dep, pkgs in initial_scans:
                    ok(*env.scan(dep, 0, pkgs))
                    svc_world.scan(dep, 0, pkgs)
                    base_world.scan(dep, 0, pkgs)
            for _d, eco, p, v in yank_by_day.get(d, []):
                ok(*env.yank(p, v, d, eco=eco))
                svc_world.yank(eco, p, v)
                base_world.yank(eco, p, v)
            for _d, dep, lo, hi in frz_by_day.get(d, []):
                ok(*env.freeze(dep, lo, hi, d))
                svc_world.freeze(dep, lo, hi)
                base_world.freeze(dep, lo, hi)

            # Service plan
            st, b, _ = env.plan(d, slots_per_day)
            svc_upgs = ok(st, b, 201)["plan"]["upgrades"]
            ok3, msg3 = svc_world.check_rule3(svc_upgs, d, slots_per_day)
            assert ok3, f"{name} day {d}: Rule 3 failed: {msg3}"
            ok4, msg4 = svc_world.check_rule4(svc_upgs, d, slots_per_day)
            assert ok4, f"{name} day {d}: Rule 4 failed: {msg4}"
            # Apply service plan as scans
            by_dep: dict[str, dict[tuple[str, str], str]] = {}
            for u in svc_upgs:
                by_dep.setdefault(u["deployment_id"], {})[(u["ecosystem"], u["package"])] = u["version"]
            for dep, changes in by_dep.items():
                new_pkgs = [
                    (eco, p, changes.get((eco, p), pv.text))
                    for (eco, p), pv in svc_world.deps[dep]["running"].items()
                ]
                ok(*env.scan(dep, d, new_pkgs))
            svc_loss += svc_world.daily_loss_after_plan(d, svc_upgs)

            # Baseline starting-policy plan
            base_upgs = base_world.starting_policy_plan(d, slots_per_day)
            ok3b, msg3b = base_world.check_rule3(base_upgs, d, slots_per_day)
            assert ok3b, f"{name} baseline day {d}: Rule 3 failed: {msg3b}"
            base_loss += base_world.daily_loss_after_plan(d, base_upgs)

        assert svc_loss <= base_loss, f"{name}: service loss {svc_loss} > starting policy {base_loss}"
        return svc_loss, base_loss
    finally:
        env.close()


def test_starting_policy_comparisons(tmp: str) -> list[str]:
    notes: list[str] = []

    # Scenario 1: Coordinated priority + shared-slot synergy (service MUST strictly beat baseline!)
    # 8 wren deployments run {api 1.0, worker 1.0, libz 1.0} with high-severity exploited libz,
    # PLUS 4 plain deployments run low-severity noise packages.
    # Starting policy wastes slots on low-sev standalone plain packages before ever trying a
    # coordinated set, and doesn't pool shared slots across the 8 wren deployments!
    deps1 = [
        (f"w{i}", "t1", 5, [0, 1, 2, 3, 4, 5, 6]) for i in range(6)
    ] + [
        (f"p{i}", "t2", 1, [0, 1, 2, 3, 4, 5, 6]) for i in range(6)
    ]
    rels1: list[tuple[int, str, str, str, list[dict[str, Any]]]] = [
        (0, "wren", "libz", "1.0.0", []),
        (0, "wren", "libz", "1.1.0", []),
        (0, "wren", "api", "1.0.0", [req("libz", None, "1.1.0")]),
        (0, "wren", "api", "2.0.0", [req("libz", "1.1.0", None)]),
        (0, "wren", "worker", "1.0.0", [req("libz", None, "1.1.0")]),
        (0, "wren", "worker", "2.0.0", [req("libz", "1.1.0", None)]),
        (0, "plain", "noise", "1.0.0", []),
        (0, "plain", "noise", "2.0.0", []),
    ]
    advs1 = [
        (0, "A-LIBZ", "wren", "libz", [rng(None, "1.1.0")], 95, 500),
        (0, "A-NOISE", "plain", "noise", [rng(None, "2.0.0")], 15, 50),
    ]
    scans1 = [
        (f"w{i}", [("wren", "libz", "1.0.0"), ("wren", "api", "1.0.0"), ("wren", "worker", "1.0.0")])
        for i in range(6)
    ] + [
        (f"p{i}", [("plain", "noise", "1.0.0")]) for i in range(6)
    ]
    sl1, bl1 = run_quarter_comparison(
        os.path.join(tmp, "q1"), "coord-shared", deps1, rels1, advs1, [(0, "A-LIBZ")],
        scans1, [], [], n_days=14, slots_per_day=3,
    )
    assert sl1 < bl1, f"expected strictly lower loss on coord-shared: {sl1} vs {bl1}"
    notes.append(f"coord-shared {sl1} vs {bl1}")

    # Scenario 2: Freeze-aware deferral + dependency multi-advisory + multi-ecosystem quarter (30 days)
    rnd = random.Random(302)
    deps2 = [
        (f"d{i:02d}", f"t{i % 3}", 1 + (i % 5), [i % 7, (i + 3) % 7] if i % 2 == 0 else [i % 7])
        for i in range(12)
    ]
    rels2: list[tuple[int, str, str, str, list[dict[str, Any]]]] = []
    advs2: list[tuple[int, str, str, str, list[dict[str, Any]], int, int]] = []
    exps2: list[tuple[int, str]] = []
    scans2: list[tuple[str, list[tuple[str, str, str]]]] = []
    frzs2: list[tuple[int, str, int, int]] = [(0, "d01", 3, 25), (0, "d03", 5, 24)]
    yanks2: list[tuple[int, str, str, str]] = []

    for eco in ("plain", "wren", "heron"):
        vs = ["1.0.0", "1.1.0", "1.2.0", "2.0.0"] if eco != "heron" else ["1.0", "1.1", "1.2", "2.0"]
        rels2.append((0, eco, "core", vs[0], []))
        rels2.append((0, eco, "core", vs[1], []))
        rels2.append((0, eco, "core", vs[2], []))
        rels2.append((0, eco, "core", vs[3], []))
        rels2.append((0, eco, "svc", vs[0], [req("core", None, vs[2])]))
        rels2.append((0, eco, "svc", vs[1], [req("core", vs[1], vs[3])]))
        rels2.append((0, eco, "svc", vs[3], [req("core", vs[2], None)]))
        rels2.append((0, eco, "util", vs[0], []))
        rels2.append((0, eco, "util", vs[1], []))
        rels2.append((0, eco, "util", vs[2], []))
        advs2.append((0, f"A-{eco}-CORE1", eco, "core", [rng(None, vs[1])], 75, 200))
        advs2.append((0, f"A-{eco}-CORE2", eco, "core", [rng(None, vs[2])], 92, 400))
        advs2.append((0, f"A-{eco}-UTIL", eco, "util", [rng(None, vs[2])], 55, 100))
        if eco == "wren":
            exps2.append((2, f"A-{eco}-CORE2"))
            yanks2.append((1, eco, "core", vs[1]))

    for dep, *_ in deps2:
        p_list: list[tuple[str, str, str]] = []
        for eco in ("plain", "wren", "heron"):
            v0 = "1.0.0" if eco != "heron" else "1.0"
            p_list.extend([(eco, "core", v0), (eco, "svc", v0), (eco, "util", v0)])
        scans2.append((dep, p_list))

    sl2, bl2 = run_quarter_comparison(
        os.path.join(tmp, "q2"), "multi-eco-30d", deps2, rels2, advs2, exps2,
        scans2, yanks2, frzs2, n_days=30, slots_per_day=3,
    )
    assert sl2 < bl2, f"expected strictly lower loss on multi-eco-30d: {sl2} vs {bl2}"
    notes.append(f"multi-eco-30d {sl2} vs {bl2}")
    return notes


# --------------------------------------------------------------------------- C2: Max-scale latency


def test_max_scale_latency(tmp: str) -> dict[str, float]:
    """Max scale: 20 teams, 300 deps, 100 pkgs, 3,000 releases with requires, 600 advisories, 30 pkgs/dep."""
    rnd = random.Random(42)
    n_dep, n_pkg, n_ver, n_adv = 300, 100, 30, 600
    teams = [f"t{i:02d}" for i in range(20)]
    # All 300 deployments eligible on day 10..12 so worst-case load hits POST /plans!
    deps = [(f"dep-{i:03d}", teams[i % 20], 1 + i % 5, [0, 1, 2, 3, 4, 5, 6]) for i in range(n_dep)]
    env = Env(find_free_port(), tmp, deps)
    world = World(deps)
    try:
        # 25 packages per ecosystem = 100 packages total, 30 versions each = 3,000 releases!
        eco_pkgs: dict[str, list[str]] = {
            eco: [f"pkg-{ei}-{pi:02d}" for pi in range(25)]
            for ei, eco in enumerate(ECOSYSTEMS)
        }
        ver_str = {
            "plain": lambda v: f"1.{v}.0",
            "wren": lambda v: f"1.{v}.0+b{v % 3}",
            "heron": lambda v: f"1.{v}",
            "crane": lambda v: f"1.{v}-1",
        }
        for eco, plist in eco_pkgs.items():
            # Build realistic layered dependencies: upper pkgs require lower pkgs in same eco
            for pi, p in enumerate(plist):
                for v in range(n_ver):
                    vs = ver_str[eco](v)
                    reqs: list[dict[str, Any]] = []
                    if pi >= 5 and rnd.random() < REQ_PROB:
                        # Require 1..3 lower packages with monotonic compatibility bands
                        n_r = rnd.randint(1, 3)
                        targets = rnd.sample(plist[:pi], n_r)
                        for q in targets:
                            lo_v = max(0, v - 8)
                            hi_v = min(n_ver - 1, v + 10)
                            if lo_v < hi_v:
                                reqs.append(req(q, ver_str[eco](lo_v), ver_str[eco](hi_v)))
                            else:
                                reqs.append(req(q, ver_str[eco](lo_v), None))
                    ok(*env.release(p, vs, 0, eco=eco, requires=reqs))
                    world.add_release(eco, p, vs, reqs)

        # 600 advisories spread across all 100 packages
        all_ep = [(eco, p) for eco, plist in eco_pkgs.items() for p in plist]
        for ai in range(n_adv):
            eco, p = all_ep[ai % len(all_ep)]
            lo = rnd.randrange(0, 12)
            hi = lo + rnd.randrange(2, 12)
            r_list = [rng(ver_str[eco](lo), ver_str[eco](hi))]
            sev = rnd.choice([30, 60, 80, 95])
            aid = f"ADV-{ai:04d}"
            ok(*env.advisory(aid, p, r_list, 1, sev=sev, lik=rnd.randint(0, 1000), eco=eco))
            world.add_advisory(aid, eco, p, r_list, 1, sev=sev)
            if ai % 10 == 0:
                ok(*env.exploited(aid, 1))
                world.exploit(aid, 1)

        # 300 deployments × 30 packages each (coherent starting versions around 1.2..1.8)
        for di, (dep, *_) in enumerate(deps):
            chosen_eps = rnd.sample(all_ep, 30)
            scan_pkgs = [(eco, p, ver_str[eco](rnd.randint(2, 8))) for eco, p in chosen_eps]
            ok(*env.scan(dep, 2, scan_pkgs))
            world.scan(dep, 2, scan_pkgs)

        # Some yanks and freezes
        for ei, eco in enumerate(ECOSYSTEMS):
            ok(*env.yank(eco_pkgs[eco][0], ver_str[eco](15), 2, eco=eco))
            world.yank(eco, eco_pkgs[eco][0], ver_str[eco](15))
        for di in range(0, 30, 3):
            ok(*env.freeze(deps[di][0], 10, 15, 2))
            world.freeze(deps[di][0], 10, 15)

        timings: dict[str, float] = {}
        for day_i, sl in ((10, 20), (11, 200), (12, 1000)):
            st, b, ms = env.plan(day_i, sl)
            upgs = ok(st, b, 201)["plan"]["upgrades"]
            assert ms < LATENCY_BUDGET_MS, (
                f"max-scale POST /plans (day={day_i}, slots={sl}) took {ms:.1f}ms >= {LATENCY_BUDGET_MS}ms"
            )
            ok3, msg3 = world.check_rule3(upgs, day_i, sl)
            assert ok3, f"max-scale Rule 3 failed (slots={sl}): {msg3}"
            # Verify slot count and Rule 4 when used < slots
            used = world.count_slots(upgs)
            assert used <= sl
            if sl == 1000 and used < sl:
                # Sample check Rule 4 on first 20 deployments (exact)
                for dep, *_ in deps[:20]:
                    w = world.find_any_closing_set_for_dep(dep, day_i, upgs, sl)
                    assert w is None, f"max-scale Rule 4 witness on {dep}: {w}"
            timings[f"slots={sl}"] = ms
        return timings
    finally:
        env.close()


# --------------------------------------------------------------------------- main


def main() -> None:
    t0 = time.time()
    with tempfile.TemporaryDirectory() as tmp:
        d = lambda name: os.path.join(tmp, name)  # noqa: E731
        test_spec_and_rule3_mechanics(d("a"))
        print("  A spec example & Rule 3 mechanics ok", flush=True)
        test_shared_slots_and_rule4(d("b1"))
        test_randomized_exact_oracle(d("b2"), n_trials=25)
        print("  B shared slots, Rule 4 & 25-trial exact oracle ok", flush=True)
        q_notes = test_starting_policy_comparisons(d("c1"))
        print(f"  C1 starting-policy comparisons ok ({', '.join(q_notes)})", flush=True)
        timings = test_max_scale_latency(d("c2"))
        t_str = ", ".join(f"{k}={v:.1f}ms" for k, v in sorted(timings.items()))
        print(f"  C2 max-scale latency ok ({t_str})", flush=True)
    print(
        f"S3.2 CHECK PASSED in {time.time() - t0:.1f}s: "
        f"spec example, Rule 3/4 traps, 25-trial exact oracle, starting-policy ({', '.join(q_notes)}), max-scale ({t_str})"
    )


if __name__ == "__main__":
    main()

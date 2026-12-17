#!/usr/bin/env python3
"""Clean-state verification & benchmark suite for Stage 2, sub-stage S2.2."""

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

STAGE2_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(STAGE2_DIR))

from exposure.versions import ParsedVersion, parse_version, version_in_ranges

ECOSYSTEMS = ("plain", "wren", "heron", "crane")


def find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def start_server(port: int, data_dir: str) -> subprocess.Popen[bytes]:
    env = os.environ.copy()
    env["PORT"] = str(port)
    env["HOST"] = "127.0.0.1"
    env["DATA_DIR"] = data_dir
    env["PYTHONPATH"] = str(STAGE2_DIR)
    proc = subprocess.Popen(
        [sys.executable, "-m", "exposure"],
        cwd=str(STAGE2_DIR),
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    deadline = time.monotonic() + 10.0
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            stderr = (
                proc.stderr.read().decode("utf-8", errors="replace")
                if proc.stderr
                else ""
            )
            raise RuntimeError(f"Server exited early ({proc.returncode}): {stderr}")
        try:
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=2.0)
            conn.request("GET", "/health")
            resp = conn.getresponse()
            resp.read()
            conn.close()
            if resp.status == 200:
                return proc
        except OSError:
            pass
        time.sleep(0.03)
    proc.kill()
    raise RuntimeError("Server did not become healthy within 10s")


def stop_server(proc: subprocess.Popen[bytes], sig: int = signal.SIGTERM) -> None:
    if proc.poll() is None:
        proc.send_signal(sig)
        try:
            proc.wait(timeout=5.0)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5.0)


class Client:
    def __init__(self, port: int, timeout: float = 20.0) -> None:
        self.port = port
        self.timeout = timeout
        self._conn = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)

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
        raw_body: bytes | None = None,
    ) -> tuple[int, Any]:
        headers: dict[str, str] = {}
        if token is not None:
            headers["Authorization"] = f"Bearer {token}"
        if idem_key is not None:
            headers["Idempotency-Key"] = idem_key
        body: bytes | None
        if raw_body is not None:
            body = raw_body
            headers["Content-Type"] = "application/json"
        elif payload is not None:
            headers["Content-Type"] = "application/json"
            body = json.dumps(payload).encode("utf-8")
        else:
            body = None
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
        if not data:
            return resp.status, None
        return resp.status, json.loads(data.decode("utf-8"))


def assert_error(
    status: int, body: Any, expected_status: int, expected_code: str, ctx: str
) -> None:
    assert status == expected_status, f"{ctx}: expected {expected_status}, got {status} ({body})"
    assert isinstance(body, dict) and "error" in body, f"{ctx}: malformed error {body}"
    assert body["error"]["code"] == expected_code, (
        f"{ctx}: expected code {expected_code!r}, got {body['error']['code']!r}"
    )


def sla_days(severity: int) -> int:
    if severity >= 90:
        return 7
    if severity >= 70:
        return 30
    if severity >= 40:
        return 90
    return 180


def count_plan_slots(upgrades: list[dict[str, str]]) -> int:
    """Exact Stage-2 slot count: plain=1 each; non-plain shares 1 slot per (eco, pkg, target_canon)."""
    slots = 0
    shared: set[tuple[str, str, str]] = set()
    for u in upgrades:
        eco = u["ecosystem"]
        if eco == "plain":
            slots += 1
        else:
            ck = parse_version(eco, u["version"]).canon_key
            shared.add((eco, u["package"], ck))
    return slots + len(shared)


def is_dep_frozen(freezes: list[tuple[int, int]], day: int) -> bool:
    return any(f <= day <= u for f, u in freezes)


def verify_stage2_plan_invariants(
    day: int,
    slots: int,
    upgrades: list[dict[str, str]],
    deps: dict[str, dict[str, Any]],
    releases: dict[tuple[str, str], dict[str, dict[str, Any]]],
    advisories: dict[str, dict[str, Any]],
    exposures: dict[tuple[str, str], dict[str, int]],
) -> None:
    """Exhaustively check Stage-2 Rules 3 & 4 on a plan."""
    dow = day % 7
    seen_dep_ep: set[tuple[str, str, str]] = set()
    for u in upgrades:
        assert set(u.keys()) == {"deployment_id", "ecosystem", "package", "version"}
        dep_id = u["deployment_id"]
        eco = u["ecosystem"]
        pkg = u["package"]
        ver = u["version"]

        assert dep_id in deps, f"Rule 3: unknown deployment {dep_id}"
        dep = deps[dep_id]
        assert dow in dep["windows"], f"Rule 3: {dep_id} not in window on day {day}"
        assert not is_dep_frozen(dep["freezes"], day), f"Rule 3: {dep_id} frozen on day {day}"
        assert (eco, pkg) in dep["packages"], f"Rule 3: {dep_id} does not run ({eco}, {pkg})"
        assert (dep_id, eco, pkg) not in seen_dep_ep, f"Rule 3: duplicate upgrade for {(dep_id, eco, pkg)}"
        seen_dep_ep.add((dep_id, eco, pkg))

        rel_map = releases.get((eco, pkg), {})
        target_pv = parse_version(eco, ver)
        assert target_pv.canon_key in rel_map, f"Rule 3: target {eco} {pkg} {ver} not released"
        rel_rec = rel_map[target_pv.canon_key]
        assert rel_rec["yanked_day"] is None, f"Rule 3: target {eco} {pkg} {ver} is yanked"
        assert ver == rel_rec["version"], (
            f"Version text must match original release {rel_rec['version']!r}, got {ver!r}"
        )
        cur_pv = parse_version(eco, dep["packages"][(eco, pkg)])
        assert target_pv > cur_pv, f"Rule 3: target {ver} not strictly newer than {cur_pv.text}"

    used = count_plan_slots(upgrades)
    assert used <= slots, f"Rule 3: used {used} slots > budget {slots}"

    # Rule 4: if used < slots, NO un-upgraded (dep, eco, pkg) on an eligible deployment
    # may have ANY unyanked strictly newer release closing >= 1 open exposure!
    if used < slots:
        open_by_dep_ep: dict[tuple[str, str, str], list[str]] = {}
        for (dep_id, aid) in exposures:
            adv = advisories[aid]
            open_by_dep_ep.setdefault((dep_id, adv["ecosystem"], adv["package"]), []).append(aid)

        for (dep_id, eco, pkg), aids in open_by_dep_ep.items():
            if (dep_id, eco, pkg) in seen_dep_ep:
                continue
            dep = deps[dep_id]
            if dow not in dep["windows"] or is_dep_frozen(dep["freezes"], day):
                continue
            cur_pv = parse_version(eco, dep["packages"][(eco, pkg)])
            for rel_rec in releases.get((eco, pkg), {}).values():
                if rel_rec["yanked_day"] is not None:
                    continue
                cand_pv = rel_rec["pv"]
                if cand_pv <= cur_pv:
                    continue
                for aid in aids:
                    if not version_in_ranges(eco, cand_pv, advisories[aid]["parsed_ranges"]):
                        raise AssertionError(
                            f"Rule 4 violation on day {day} (used {used} < slots {slots}): "
                            f"({dep_id}, {eco}, {pkg}) -> {rel_rec['version']} closes {aid}"
                        )


def reference_stage2_starting_policy(
    day: int,
    slots: int,
    deps: dict[str, dict[str, Any]],
    releases: dict[tuple[str, str], dict[str, dict[str, Any]]],
    advisories: dict[str, dict[str, Any]],
    exposures: dict[tuple[str, str], dict[str, int]],
) -> list[dict[str, str]]:
    """Exact reference implementation of stage-2.md 'A starting policy'."""
    if slots <= 0:
        return []
    dow = day % 7

    # Pre-sort unyanked releases ascending per (eco, pkg)
    sorted_unyanked: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for ep, rel_map in releases.items():
        u_list = [r for r in rel_map.values() if r["yanked_day"] is None]
        u_list.sort(key=lambda r: r["pv"])
        sorted_unyanked[ep] = u_list

    # List open exposures on in-window, unfrozen deployments that some unyanked newer release closes
    ranked: list[tuple[int, str, str, str, str]] = []
    for (dep_id, aid), exp in exposures.items():
        dep = deps[dep_id]
        if dow not in dep["windows"] or is_dep_frozen(dep["freezes"], day):
            continue
        adv = advisories[aid]
        eco = adv["ecosystem"]
        pkg = adv["package"]
        cur_pv = parse_version(eco, dep["packages"][(eco, pkg)])
        has_closer = any(
            r["pv"] > cur_pv and not version_in_ranges(eco, r["pv"], adv["parsed_ranges"])
            for r in sorted_unyanked.get((eco, pkg), [])
        )
        if not has_closer:
            continue
        exp_mult = 10 if (adv["exploited_day"] is not None and adv["exploited_day"] <= day) else 1
        ov_mult = 5 if day > exp["fix_by"] else 1
        weight = dep["criticality"] * adv["severity"] * exp_mult * ov_mult
        ranked.append((-weight, dep_id, aid, eco, pkg))

    ranked.sort()

    upgrades: list[dict[str, str]] = []
    upgraded_dp: set[tuple[str, str, str]] = set()
    active_shared: set[tuple[str, str, str]] = set()
    used_slots = 0

    for _neg_w, dep_id, aid, eco, pkg in ranked:
        if (dep_id, eco, pkg) in upgraded_dp:
            continue
        dep = deps[dep_id]
        adv = advisories[aid]
        cur_pv = parse_version(eco, dep["packages"][(eco, pkg)])
        chosen_ver: str | None = None
        chosen_ck: str | None = None
        for r in sorted_unyanked.get((eco, pkg), []):
            if r["pv"] <= cur_pv:
                continue
            if version_in_ranges(eco, r["pv"], adv["parsed_ranges"]):
                continue
            # Check slot cost of adding this upgrade
            if eco == "plain":
                add_cost = 1
            else:
                add_cost = 0 if (eco, pkg, r["pv"].canon_key) in active_shared else 1
            if used_slots + add_cost <= slots:
                chosen_ver = r["version"]
                chosen_ck = r["pv"].canon_key
                used_slots += add_cost
                if eco != "plain":
                    active_shared.add((eco, pkg, chosen_ck))
                break
        if chosen_ver is not None:
            upgraded_dp.add((dep_id, eco, pkg))
            upgrades.append(
                {
                    "deployment_id": dep_id,
                    "ecosystem": eco,
                    "package": pkg,
                    "version": chosen_ver,
                }
            )
    return upgrades


def apply_upgrades_and_score_day(
    day: int,
    upgrades: list[dict[str, str]],
    deps: dict[str, dict[str, Any]],
    advisories: dict[str, dict[str, Any]],
    exposures: dict[tuple[str, str], dict[str, int]],
) -> int:
    touched_deps: set[str] = set()
    for u in upgrades:
        dep_id = u["deployment_id"]
        deps[dep_id]["packages"][(u["ecosystem"], u["package"])] = u["version"]
        touched_deps.add(dep_id)

    for dep_id in touched_deps:
        pkgs = deps[dep_id]["packages"]
        for aid, adv in advisories.items():
            ep = (adv["ecosystem"], adv["package"])
            key = (dep_id, aid)
            if ep in pkgs and version_in_ranges(
                adv["ecosystem"], parse_version(adv["ecosystem"], pkgs[ep]), adv["parsed_ranges"]
            ):
                if key not in exposures:
                    exposures[key] = {
                        "opened_day": day,
                        "fix_by": day + sla_days(adv["severity"]),
                    }
            else:
                exposures.pop(key, None)

    total = 0
    for (dep_id, aid), exp in exposures.items():
        adv = advisories[aid]
        exp_mult = 10 if (adv["exploited_day"] is not None and adv["exploited_day"] <= day) else 1
        ov_mult = 5 if day > exp["fix_by"] else 1
        total += deps[dep_id]["criticality"] * adv["severity"] * exp_mult * ov_mult
    return total


def test_yanks_freezes_and_plan_units() -> None:
    """Verify POST /yanks, POST /freezes, POST /plans contracts, Rules 1/3/4, SIGKILL & reset."""
    with tempfile.TemporaryDirectory(prefix="exposure-s2-2-unit-") as tmpdir:
        port = find_free_port()
        proc = start_server(port, tmpdir)
        try:
            cli = Client(port)
            try:
                st, _ = cli.request(
                    "POST",
                    "/_test/reset",
                    {
                        "teams": [
                            {"team_id": "t1", "token": "t1-tok"},
                            {"team_id": "t2", "token": "t2-tok"},
                        ],
                        "deployments": [
                            {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0, 3]},
                            {"deployment_id": "d2", "team_id": "t1", "criticality": 2, "windows": [0, 3]},
                            {"deployment_id": "d3", "team_id": "t2", "criticality": 4, "windows": [0, 3]},
                        ],
                        "feed_token": "feed-tok",
                        "scanner_token": "scan-tok",
                        "ops_token": "ops-tok",
                    },
                )
                assert st == 204

                # 1. Method guards (405) + keep-alive cleanliness on /yanks, /freezes, /plans
                raw = http.client.HTTPConnection("127.0.0.1", port, timeout=5.0)
                try:
                    for ep in ("/yanks", "/freezes", "/plans"):
                        for m in ("GET", "PUT", "DELETE"):
                            raw.request(m, ep, body=b'{"x":1}' if m == "PUT" else None, headers={"Content-Type": "application/json"} if m == "PUT" else {})
                            r = raw.getresponse()
                            b = json.loads(r.read())
                            assert_error(r.status, b, 405, "method_not_allowed", f"{m} {ep}")
                            raw.request("GET", "/health")
                            hr = raw.getresponse()
                            assert hr.status == 200 and json.loads(hr.read()) == {"status": "ok"}
                finally:
                    raw.close()

                # 2. Seed releases across ecosystems
                for eco, pkg, ver, k in (
                    (None, "libz", "1.0.0", "rp1"),
                    (None, "libz", "2.0.0", "rp2"),
                    ("heron", "libz", "1.0", "rh1"),
                    ("heron", "libz", "2.0", "rh2"),
                    ("heron", "libz", "3.0", "rh3"),
                    ("wren", "libz", "1.0.0-alpha", "rw1"),
                    ("wren", "libz", "1.0.0+rel.1", "rw2"),
                    ("crane", "libz", "1.0", "rc1"),
                    ("crane", "libz", "2.0", "rc2"),
                ):
                    payload = {"package": pkg, "version": ver, "day": 1}
                    if eco is not None:
                        payload["ecosystem"] = eco
                    st, _ = cli.request("POST", "/releases", payload, token="feed-tok", idem_key=k)
                    assert st == 201

                # 3. POST /yanks §4 order, equivalent-version yank, unknown_release, already_yanked
                st, b = cli.request("POST", "/yanks", {"package": "libz", "version": "1.0.0", "day": 2})
                assert_error(st, b, 401, "unauthenticated", "yanks 401")
                for bad_tok in ("ops-tok", "scan-tok", "t1-tok"):
                    st, b = cli.request(
                        "POST",
                        "/yanks",
                        {"package": "libz", "version": "1.0.0", "day": 2},
                        token=bad_tok,
                        idem_key=f"y403-{bad_tok}",
                    )
                    assert_error(st, b, 403, "forbidden", f"yanks 403 for {bad_tok}")
                for bad_payload in (
                    {"ecosystem": "npm", "package": "libz", "version": "1.0.0", "day": 2},
                    {"ecosystem": None, "package": "libz", "version": "1.0.0", "day": 2},
                    {"package": "libz", "version": "1.0.0", "day": 2, "extra": 1},
                    {"package": "libz", "version": "not-a-ver", "day": 2},
                ):
                    st, b = cli.request("POST", "/yanks", bad_payload, token="feed-tok", idem_key="y422")
                    assert_error(st, b, 422, "validation_failed", f"yanks 422 {bad_payload}")
                st, b = cli.request(
                    "POST",
                    "/yanks",
                    {"ecosystem": "heron", "package": "libz", "version": "9.9", "day": 5},
                    token="feed-tok",
                    idem_key="y-unk",
                )
                assert_error(st, b, 409, "unknown_release", "yanks unknown_release")
                # Confirm unknown_release did NOT advance highest_accepted_day to 5 (day=2 still valid!)
                # Yank heron 2.0 using EQUIVALENT spelling "0!2.0.0.0" -> must return original "2.0"!
                st, b = cli.request(
                    "POST",
                    "/yanks",
                    {"ecosystem": "heron", "package": "libz", "version": "0!2.0.0.0", "day": 2},
                    token="feed-tok",
                    idem_key="y-heron-2",
                )
                assert st == 200 and b == {
                    "yank": {"ecosystem": "heron", "package": "libz", "version": "2.0", "day": 2}
                }, f"unexpected yank response: {st} {b}"
                # Replay y-heron-2 -> exact replay; reuse with diff body -> 409 idempotency_key_reuse
                st, b2 = cli.request(
                    "POST",
                    "/yanks",
                    {"ecosystem": "heron", "package": "libz", "version": "0!2.0.0.0", "day": 2},
                    token="feed-tok",
                    idem_key="y-heron-2",
                )
                assert st == 200 and b2 == b
                st, b_err = cli.request(
                    "POST",
                    "/yanks",
                    {"ecosystem": "heron", "package": "libz", "version": "2.0", "day": 2},
                    token="feed-tok",
                    idem_key="y-heron-2",
                )
                assert_error(st, b_err, 409, "idempotency_key_reuse", "yanks reuse")
                # Already yanked (different equivalent spelling!)
                st, b_err = cli.request(
                    "POST",
                    "/yanks",
                    {"ecosystem": "heron", "package": "libz", "version": "2.0.0", "day": 2},
                    token="feed-tok",
                    idem_key="y-heron-2-dup",
                )
                assert_error(st, b_err, 409, "already_yanked", "yanks already_yanked")
                # Stale time on yanks
                st, b_err = cli.request(
                    "POST",
                    "/yanks",
                    {"package": "libz", "version": "2.0.0", "day": 1},
                    token="feed-tok",
                    idem_key="y-stale",
                )
                assert_error(st, b_err, 409, "stale_time", "yanks stale_time")
                # Re-releasing a yanked release still -> 409 already_released
                st, b_err = cli.request(
                    "POST",
                    "/releases",
                    {"ecosystem": "heron", "package": "libz", "version": "2.0.0", "day": 2},
                    token="feed-tok",
                    idem_key="rel-yanked-again",
                )
                assert_error(st, b_err, 409, "already_released", "re-release yanked")
                # Scan MAY still report a yanked release!
                st, b = cli.request(
                    "POST",
                    "/deployments/d1/scans",
                    {
                        "day": 2,
                        "packages": [
                            {"ecosystem": "heron", "package": "libz", "version": "2.0.0"},
                            {"ecosystem": "wren", "package": "libz", "version": "1.0.0-alpha+scan.1"},
                            {"ecosystem": "crane", "package": "libz", "version": "1.0"},
                            {"package": "libz", "version": "1.0.0"},
                        ],
                    },
                    token="scan-tok",
                    idem_key="scan-d1-yanked",
                )
                assert st == 200

                # 4. POST /freezes §4 order, ownership 404, overlapping freezes, inclusive [from, until]
                st, b = cli.request("POST", "/freezes", {"deployment_id": "d1", "from": 3, "until": 5, "day": 2})
                assert_error(st, b, 401, "unauthenticated", "freezes 401")
                for bad_tok in ("feed-tok", "scan-tok"):
                    st, b = cli.request(
                        "POST",
                        "/freezes",
                        {"deployment_id": "d1", "from": 3, "until": 5, "day": 2},
                        token=bad_tok,
                        idem_key=f"f403-{bad_tok}",
                    )
                    assert_error(st, b, 403, "forbidden", f"freezes 403 {bad_tok}")
                for bad_f in (
                    {"deployment_id": "d1", "from": 1, "until": 5, "day": 2},  # from < day
                    {"deployment_id": "d1", "from": 5, "until": 4, "day": 2},  # until < from
                    {"deployment_id": "d1", "from": 2, "until": 5, "day": 2, "extra": 1},
                    {"deployment_id": "d1", "from": True, "until": 5, "day": 2},
                ):
                    st, b = cli.request("POST", "/freezes", bad_f, token="ops-tok", idem_key="f422")
                    assert_error(st, b, 422, "validation_failed", f"freezes 422 {bad_f}")
                # Stale time BEFORE step-7 404 deployment check!
                st, b = cli.request(
                    "POST",
                    "/freezes",
                    {"deployment_id": "ghost", "from": 5, "until": 6, "day": 1},
                    token="ops-tok",
                    idem_key="f-stale-before-404",
                )
                assert_error(st, b, 409, "stale_time", "freezes stale_time before 404")
                # Step-7 404 for unknown deployment (ops) and other team's deployment (team -> 404, NOT 403!)
                st, b = cli.request(
                    "POST",
                    "/freezes",
                    {"deployment_id": "ghost", "from": 8, "until": 9, "day": 8},
                    token="ops-tok",
                    idem_key="f-404-ops",
                )
                assert_error(st, b, 404, "not_found", "freezes unknown dep ops")
                st, b = cli.request(
                    "POST",
                    "/freezes",
                    {"deployment_id": "d3", "from": 8, "until": 9, "day": 8},
                    token="t1-tok",
                    idem_key="f-404-team",
                )
                assert_error(st, b, 404, "not_found", "freezes other team dep -> 404 not 403")
                # Confirm 404 did NOT advance highest_accepted_day to 8 (day=3 still valid!)
                # Team t1 freezes own d2 for [3, 7] on day 3; ops adds overlapping freeze [6, 10] on d2
                st, b = cli.request(
                    "POST",
                    "/freezes",
                    {"deployment_id": "d2", "from": 3, "until": 7, "day": 3},
                    token="t1-tok",
                    idem_key="f-t1-d2",
                )
                assert st == 201 and b == {
                    "freeze": {"deployment_id": "d2", "from": 3, "until": 7, "day": 3}
                }
                st, b = cli.request(
                    "POST",
                    "/freezes",
                    {"deployment_id": "d2", "from": 6, "until": 10, "day": 3},
                    token="ops-tok",
                    idem_key="f-ops-d2-overlap",
                )
                assert st == 201

                # 5. Scan d1, d2, d3 + publish advisories to test shared slots, yanks, freezes, original version text!
                # Reset cleanly for crystal-clear unit tests of Rules 1/3/4
                st, _ = cli.request(
                    "POST",
                    "/_test/reset",
                    {
                        "teams": [{"team_id": "t1", "token": "t1-tok"}],
                        "deployments": [
                            {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0, 3]},
                            {"deployment_id": "d2", "team_id": "t1", "criticality": 3, "windows": [0, 3]},
                            {"deployment_id": "d3", "team_id": "t1", "criticality": 3, "windows": [0, 3]},
                        ],
                        "feed_token": "feed-tok",
                        "scanner_token": "scan-tok",
                        "ops_token": "ops-tok",
                    },
                )
                assert st == 204
                for eco, pkg, ver, k in (
                    ("wren", "libz", "1.0.0-alpha", "u-rw1"),
                    ("wren", "libz", "1.0.0+rel.1", "u-rw2"),  # will be yanked!
                    ("wren", "libz", "2.0.0+rel.2", "u-rw3"),  # unyanked fix!
                    ("plain", "libz", "1.0.0", "u-rp1"),
                    ("plain", "libz", "2.0.0", "u-rp2"),
                ):
                    st, _ = cli.request(
                        "POST",
                        "/releases",
                        {"ecosystem": eco, "package": pkg, "version": ver, "day": 1},
                        token="feed-tok",
                        idem_key=k,
                    )
                    assert st == 201
                # Yank wren 1.0.0+rel.1 (using equivalent "1.0.0")
                st, b = cli.request(
                    "POST",
                    "/yanks",
                    {"ecosystem": "wren", "package": "libz", "version": "1.0.0", "day": 1},
                    token="feed-tok",
                    idem_key="u-yank-w1",
                )
                assert st == 200 and b["yank"]["version"] == "1.0.0+rel.1"

                # Advisory on wren libz [1.0.0-alpha, 1.0.0) and plain libz [1.0.0, 2.0.0)
                st, _ = cli.request(
                    "POST",
                    "/advisories",
                    {
                        "advisory_id": "AW1",
                        "ecosystem": "wren",
                        "package": "libz",
                        "ranges": [{"introduced": "1.0.0-alpha", "fixed": "1.0.0"}],
                        "severity": 80,
                        "likelihood": 100,
                        "day": 1,
                    },
                    token="feed-tok",
                    idem_key="u-aw1",
                )
                assert st == 201
                st, _ = cli.request(
                    "POST",
                    "/advisories",
                    {
                        "advisory_id": "AP1",
                        "ecosystem": "plain",
                        "package": "libz",
                        "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}],
                        "severity": 50,
                        "likelihood": 100,
                        "day": 1,
                    },
                    token="feed-tok",
                    idem_key="u-ap1",
                )
                assert st == 201

                # Scan all 3 deployments with wren 1.0.0-alpha+scan and plain 1.0.0
                for d_id in ("d1", "d2", "d3"):
                    st, _ = cli.request(
                        "POST",
                        f"/deployments/{d_id}/scans",
                        {
                            "day": 2,
                            "packages": [
                                {"ecosystem": "wren", "package": "libz", "version": "1.0.0-alpha+scan"},
                                {"ecosystem": "plain", "package": "libz", "version": "1.0.0"},
                            ],
                        },
                        token="scan-tok",
                        idem_key=f"u-scan-{d_id}",
                    )
                    assert st == 200

                # Freeze d3 on [3, 7] (inclusive!)
                st, _ = cli.request(
                    "POST",
                    "/freezes",
                    {"deployment_id": "d3", "from": 3, "until": 7, "day": 2},
                    token="ops-tok",
                    idem_key="u-frz-d3",
                )
                assert st == 201

                # Day 3 (3 % 7 == 3, in window for d1/d2/d3; d3 is FROZEN!):
                # With slots=1, planner MUST choose shared-slot wren cohort upgrading BOTH d1 & d2 to "2.0.0+rel.2"
                # (NOT yanked 1.0.0+rel.1, NOT frozen d3, emitting original release text "2.0.0+rel.2"!)
                st, p3 = cli.request(
                    "POST",
                    "/plans",
                    {"day": 3, "slots": 1},
                    token="ops-tok",
                    idem_key="u-plan-3",
                )
                assert st == 201, f"plan day 3 failed: {st} {p3}"
                assert p3["plan"]["upgrades"] == [
                    {"deployment_id": "d1", "ecosystem": "wren", "package": "libz", "version": "2.0.0+rel.2"},
                    {"deployment_id": "d2", "ecosystem": "wren", "package": "libz", "version": "2.0.0+rel.2"},
                ], f"unexpected day 3 upgrades: {p3}"
                assert count_plan_slots(p3["plan"]["upgrades"]) == 1

                # Rule 1: plan did NOT mutate d1's installed packages!
                st, d1_after = cli.request("GET", "/deployments/d1", token="ops-tok")
                assert st == 200 and any(
                    p["ecosystem"] == "wren" and p["version"] == "1.0.0-alpha+scan"
                    for p in d1_after["deployment"]["packages"]
                )

                # already_planned on day 3
                st, b_err = cli.request(
                    "POST", "/plans", {"day": 3, "slots": 1}, token="ops-tok", idem_key="u-plan-3-dup"
                )
                assert_error(st, b_err, 409, "already_planned", "plans already_planned")

                # Day 7 (still frozen for d3, inclusive until=7): slots=0 -> empty upgrades
                st, p7 = cli.request(
                    "POST", "/plans", {"day": 7, "slots": 0}, token="ops-tok", idem_key="u-plan-7"
                )
                assert st == 201 and p7["plan"]["upgrades"] == []

                # Day 10 (10 % 7 == 3, d3 is NO LONGER FROZEN since until=7 < 10!):
                # slots=2: 1 slot upgrades ALL 3 deployments (d1,d2,d3) for wren, 1 slot upgrades 1 plain deployment!
                st, p10 = cli.request(
                    "POST", "/plans", {"day": 10, "slots": 2}, token="ops-tok", idem_key="u-plan-10"
                )
                assert st == 201
                u10 = p10["plan"]["upgrades"]
                assert count_plan_slots(u10) == 2
                wren_u = [u for u in u10 if u["ecosystem"] == "wren"]
                plain_u = [u for u in u10 if u["ecosystem"] == "plain"]
                assert {u["deployment_id"] for u in wren_u} == {"d1", "d2", "d3"}
                assert len(plain_u) == 1

                # 6. Regression fallback Rule-4 test on shared-slot cohort (slots=2, 2 deployments regress-only)
                st, _ = cli.request(
                    "POST",
                    "/_test/reset",
                    {
                        "teams": [{"team_id": "t1", "token": "t1-tok"}],
                        "deployments": [
                            {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0]},
                            {"deployment_id": "d2", "team_id": "t1", "criticality": 3, "windows": [0]},
                        ],
                        "feed_token": "feed-tok",
                        "scanner_token": "scan-tok",
                        "ops_token": "ops-tok",
                    },
                )
                assert st == 204
                for ver, k in (("1.0", "rf1"), ("2.0", "rf2")):
                    st, _ = cli.request(
                        "POST",
                        "/releases",
                        {"ecosystem": "crane", "package": "libz", "version": ver, "day": 1},
                        token="feed-tok",
                        idem_key=k,
                    )
                    assert st == 201
                # Low-sev advisory on 1.0, high-sev regression on 2.0
                st, _ = cli.request(
                    "POST",
                    "/advisories",
                    {
                        "advisory_id": "A-LOW",
                        "ecosystem": "crane",
                        "package": "libz",
                        "ranges": [{"introduced": "1.0", "fixed": "2.0"}],
                        "severity": 10,
                        "likelihood": 0,
                        "day": 1,
                    },
                    token="feed-tok",
                    idem_key="rf-a1",
                )
                assert st == 201
                st, _ = cli.request(
                    "POST",
                    "/advisories",
                    {
                        "advisory_id": "A-HIGH",
                        "ecosystem": "crane",
                        "package": "libz",
                        "ranges": [{"introduced": "2.0", "fixed": None}],
                        "severity": 95,
                        "likelihood": 0,
                        "day": 1,
                    },
                    token="feed-tok",
                    idem_key="rf-a2",
                )
                assert st == 201
                for d_id in ("d1", "d2"):
                    st, _ = cli.request(
                        "POST",
                        f"/deployments/{d_id}/scans",
                        {"day": 2, "packages": [{"ecosystem": "crane", "package": "libz", "version": "1.0"}]},
                        token="scan-tok",
                        idem_key=f"rf-s-{d_id}",
                    )
                    assert st == 200
                # slots=2 (exceeds 1 shared slot): Rule 4 requires BOTH d1 and d2 upgraded so 0 witnesses remain!
                st, prf = cli.request(
                    "POST", "/plans", {"day": 7, "slots": 2}, token="ops-tok", idem_key="rf-plan"
                )
                assert st == 201 and len(prf["plan"]["upgrades"]) == 2

                # 7. SIGKILL persistence of yanks, freezes, and plans
                cli.close()
                stop_server(proc, sig=signal.SIGKILL)
                proc = start_server(port, tmpdir)
                cli = Client(port)
                st, b_err = cli.request(
                    "POST", "/plans", {"day": 7, "slots": 1}, token="ops-tok", idem_key="rf-plan-after-kill"
                )
                assert_error(st, b_err, 409, "already_planned", "plan survived SIGKILL")
                st, b_rep = cli.request(
                    "POST", "/plans", {"day": 7, "slots": 2}, token="ops-tok", idem_key="rf-plan"
                )
                assert st == 201 and b_rep == prf
            finally:
                cli.close()
        finally:
            stop_server(proc)


def _version_for_eco(eco: str, idx: int) -> str:
    if eco == "plain":
        return f"1.{idx}.0"
    if eco == "wren":
        return f"1.{idx}.0+b.{idx}" if idx % 2 == 0 else f"1.{idx}.0-rc.1"
    if eco == "heron":
        return f"1.{idx}" if idx % 3 != 0 else f"1.{idx}.post1"
    return f"1.{idx}~rc1" if idx % 3 == 0 else f"1.{idx}-1"


def test_quarter_simulation_vs_stage2_baseline() -> tuple[int, int]:
    """90-day multi-ecosystem quarter simulation proving 0 invariant violations and lower loss than Stage-2 baseline."""
    rng = random.Random(20262)
    with tempfile.TemporaryDirectory(prefix="exposure-s2-2-sim-") as tmpdir:
        port = find_free_port()
        proc = start_server(port, tmpdir)
        try:
            cli = Client(port)
            try:
                teams = [{"team_id": f"t{i}", "token": f"t{i}-tok"} for i in range(4)]
                dep_specs = []
                for i in range(20):
                    # Mix narrow 1-day and 2-day windows so deferral gaps & freezes matter!
                    wins = [i % 7] if i % 2 == 0 else sorted({i % 7, (i + 3) % 7})
                    dep_specs.append(
                        {
                            "deployment_id": f"d{i:02d}",
                            "team_id": f"t{i % 4}",
                            "criticality": (i % 5) + 1,
                            "windows": wins,
                        }
                    )
                st, _ = cli.request(
                    "POST",
                    "/_test/reset",
                    {
                        "teams": teams,
                        "deployments": dep_specs,
                        "feed_token": "feed-tok",
                        "scanner_token": "scan-tok",
                        "ops_token": "ops-tok",
                    },
                )
                assert st == 204

                # 16 packages (4 per ecosystem), 10 releases each
                pkg_list = [(ECOSYSTEMS[i % 4], f"pkg-{i:02d}") for i in range(16)]
                releases: dict[tuple[str, str], dict[str, dict[str, Any]]] = {ep: {} for ep in pkg_list}
                rel_ordered: dict[tuple[str, str], list[str]] = {ep: [] for ep in pkg_list}
                req_id = 0
                for eco, pkg in pkg_list:
                    vers = [_version_for_eco(eco, v) for v in range(10)]
                    pvs = sorted((parse_version(eco, v) for v in vers))
                    for pv in pvs:
                        req_id += 1
                        st, _ = cli.request(
                            "POST",
                            "/releases",
                            {"ecosystem": eco, "package": pkg, "version": pv.text, "day": 0},
                            token="feed-tok",
                            idem_key=f"sim-r-{req_id}",
                        )
                        assert st == 201
                        releases[(eco, pkg)][pv.canon_key] = {
                            "version": pv.text,
                            "pv": pv,
                            "yanked_day": None,
                        }
                        rel_ordered[(eco, pkg)].append(pv.text)

                svc_deps: dict[str, dict[str, Any]] = {}
                ref_deps: dict[str, dict[str, Any]] = {}
                for ds in dep_specs:
                    chosen_eps = rng.sample(pkg_list, 6)
                    pkg_map = {
                        ep: rel_ordered[ep][rng.randint(0, 3)] for ep in chosen_eps
                    }
                    svc_deps[ds["deployment_id"]] = {
                        "criticality": ds["criticality"],
                        "windows": list(ds["windows"]),
                        "freezes": [],
                        "packages": dict(pkg_map),
                    }
                    ref_deps[ds["deployment_id"]] = {
                        "criticality": ds["criticality"],
                        "windows": list(ds["windows"]),
                        "freezes": [],
                        "packages": dict(pkg_map),
                    }
                    req_id += 1
                    st, _ = cli.request(
                        "POST",
                        f"/deployments/{ds['deployment_id']}/scans",
                        {
                            "day": 0,
                            "packages": [
                                {"ecosystem": eco, "package": pkg, "version": ver}
                                for (eco, pkg), ver in pkg_map.items()
                            ],
                        },
                        token="scan-tok",
                        idem_key=f"sim-init-scan-{req_id}",
                    )
                    assert st == 200

                advisories: dict[str, dict[str, Any]] = {}
                svc_exposures: dict[tuple[str, str], dict[str, int]] = {}
                ref_exposures: dict[tuple[str, str], dict[str, int]] = {}

                svc_total_loss = 0
                ref_total_loss = 0
                adv_seq = 0

                for day in range(90):
                    # Publish new advisories periodically
                    if day % 4 == 0:
                        for _ in range(2):
                            adv_seq += 1
                            eco, pkg = rng.choice(pkg_list)
                            vers = rel_ordered[(eco, pkg)]
                            lo_i = rng.randint(0, 5)
                            hi_i = rng.randint(lo_i + 1, min(9, lo_i + 4))
                            sev = rng.choice([30, 55, 78, 95])
                            lik = rng.choice([50, 250, 600, 850])
                            aid = f"SA-{adv_seq:03d}"
                            raw_rng = [{"introduced": vers[lo_i], "fixed": vers[hi_i]}]
                            req_id += 1
                            st, _ = cli.request(
                                "POST",
                                "/advisories",
                                {
                                    "advisory_id": aid,
                                    "ecosystem": eco,
                                    "package": pkg,
                                    "ranges": raw_rng,
                                    "severity": sev,
                                    "likelihood": lik,
                                    "day": day,
                                },
                                token="feed-tok",
                                idem_key=f"sim-adv-{req_id}",
                            )
                            assert st == 201
                            parsed_r = [(parse_version(eco, vers[lo_i]), parse_version(eco, vers[hi_i]))]
                            advisories[aid] = {
                                "ecosystem": eco,
                                "package": pkg,
                                "parsed_ranges": parsed_r,
                                "severity": sev,
                                "likelihood": lik,
                                "exploited_day": None,
                            }
                            for d_map, e_map in ((svc_deps, svc_exposures), (ref_deps, ref_exposures)):
                                for dep_id, d_st in d_map.items():
                                    if (eco, pkg) in d_st["packages"] and version_in_ranges(
                                        eco, parse_version(eco, d_st["packages"][(eco, pkg)]), parsed_r
                                    ):
                                        e_map[(dep_id, aid)] = {
                                            "opened_day": day,
                                            "fix_by": day + sla_days(sev),
                                        }

                    # Schedule upcoming multi-day freezes (gives freeze-aware gap real leverage!)
                    if day in (5, 20, 40, 60):
                        for dep_i in range(day % 5, 20, 5):
                            dep_id = f"d{dep_i:02d}"
                            f_from = day + 3
                            f_until = day + 17
                            req_id += 1
                            st, _ = cli.request(
                                "POST",
                                "/freezes",
                                {"deployment_id": dep_id, "from": f_from, "until": f_until, "day": day},
                                token="ops-tok",
                                idem_key=f"sim-frz-{req_id}",
                            )
                            assert st == 201
                            svc_deps[dep_id]["freezes"].append((f_from, f_until))
                            ref_deps[dep_id]["freezes"].append((f_from, f_until))

                    # Yank an intermediate release on select days
                    if day in (12, 32, 52):
                        eco, pkg = pkg_list[day % len(pkg_list)]
                        y_ver = rel_ordered[(eco, pkg)][6]
                        y_ck = parse_version(eco, y_ver).canon_key
                        if releases[(eco, pkg)][y_ck]["yanked_day"] is None:
                            req_id += 1
                            st, _ = cli.request(
                                "POST",
                                "/yanks",
                                {"ecosystem": eco, "package": pkg, "version": y_ver, "day": day},
                                token="feed-tok",
                                idem_key=f"sim-yank-{req_id}",
                            )
                            assert st == 200
                            releases[(eco, pkg)][y_ck]["yanked_day"] = day

                    # Flag high-likelihood advisories exploited
                    if day % 7 == 3:
                        cands = [
                            aid
                            for aid, a in sorted(advisories.items())
                            if a["exploited_day"] is None and a["likelihood"] >= 600
                        ]
                        for aid in cands[:2]:
                            req_id += 1
                            st, _ = cli.request(
                                "POST",
                                f"/advisories/{aid}/exploited",
                                {"day": day},
                                token="feed-tok",
                                idem_key=f"sim-exp-{req_id}",
                            )
                            assert st == 200
                            advisories[aid]["exploited_day"] = day

                    # Ask for day's plan with tight slot budget (slots=2)
                    slots = 2
                    req_id += 1
                    st, body = cli.request(
                        "POST",
                        "/plans",
                        {"day": day, "slots": slots},
                        token="ops-tok",
                        idem_key=f"sim-plan-{req_id}",
                    )
                    assert st == 201, f"sim day {day} plan failed: {st} {body}"
                    svc_upgrades = body["plan"]["upgrades"]

                    # Verify EVERY Stage-2 Rule 3 & Rule 4 invariant!
                    verify_stage2_plan_invariants(
                        day, slots, svc_upgrades, svc_deps, releases, advisories, svc_exposures
                    )

                    # Carry out service's plan via scanner
                    by_dep: dict[str, dict[tuple[str, str], str]] = {}
                    for u in svc_upgrades:
                        dep_id = u["deployment_id"]
                        if dep_id not in by_dep:
                            by_dep[dep_id] = dict(svc_deps[dep_id]["packages"])
                        by_dep[dep_id][(u["ecosystem"], u["package"])] = u["version"]
                    for dep_id, pkg_map in by_dep.items():
                        req_id += 1
                        st, _ = cli.request(
                            "POST",
                            f"/deployments/{dep_id}/scans",
                            {
                                "day": day,
                                "packages": [
                                    {"ecosystem": e, "package": p, "version": v}
                                    for (e, p), v in sorted(pkg_map.items())
                                ],
                            },
                            token="scan-tok",
                            idem_key=f"sim-apply-{req_id}",
                        )
                        assert st == 200

                    svc_day_loss = apply_upgrades_and_score_day(
                        day, svc_upgrades, svc_deps, advisories, svc_exposures
                    )
                    svc_total_loss += svc_day_loss

                    if day % 10 == 0:
                        st, summ = cli.request("GET", "/summary", token="ops-tok")
                        assert st == 200 and summ["risk"] == svc_day_loss, (
                            f"day {day} summary risk {summ['risk']} != mirror {svc_day_loss}"
                        )

                    ref_upgrades = reference_stage2_starting_policy(
                        day, slots, ref_deps, releases, advisories, ref_exposures
                    )
                    verify_stage2_plan_invariants(
                        day, slots, ref_upgrades, ref_deps, releases, advisories, ref_exposures
                    )
                    ref_total_loss += apply_upgrades_and_score_day(
                        day, ref_upgrades, ref_deps, advisories, ref_exposures
                    )

                assert svc_total_loss < ref_total_loss, (
                    f"Stage-2 service loss ({svc_total_loss}) must beat starting policy ({ref_total_loss})"
                )
                return svc_total_loss, ref_total_loss
            finally:
                cli.close()
        finally:
            stop_server(proc)


def test_max_scale_plan_latency() -> float:
    """Benchmark Stage-2 POST /plans at full §2 max scale across all 4 ecosystems with yanks & freezes."""
    rng = random.Random(777)
    with tempfile.TemporaryDirectory(prefix="exposure-s2-2-scale-") as tmpdir:
        port = find_free_port()
        proc = start_server(port, tmpdir)
        try:
            cli = Client(port, timeout=30.0)
            try:
                teams = [{"team_id": f"team-{i:02d}", "token": f"tok-{i:02d}"} for i in range(20)]
                deployments = [
                    {
                        "deployment_id": f"dep-{i:03d}",
                        "team_id": f"team-{i % 20:02d}",
                        "criticality": (i % 5) + 1,
                        "windows": [0] if i % 5 < 2 else ([0, 3] if i % 5 == 2 else [1, 4]),
                    }
                    for i in range(300)
                ]
                st, _ = cli.request(
                    "POST",
                    "/_test/reset",
                    {
                        "teams": teams,
                        "deployments": deployments,
                        "feed_token": "feed-tok",
                        "scanner_token": "scan-tok",
                        "ops_token": "ops-tok",
                    },
                )
                assert st == 204

                # 100 packages (25 per ecosystem) x 30 releases = 3,000 releases
                pkg_specs = [(ECOSYSTEMS[i % 4], f"pkg-{i:03d}") for i in range(100)]
                vers_by_ep: dict[tuple[str, str], list[str]] = {}
                for p_idx, (eco, pkg) in enumerate(pkg_specs):
                    pvs = sorted(
                        parse_version(eco, _version_for_eco(eco, v)) for v in range(30)
                    )
                    vers_by_ep[(eco, pkg)] = [pv.text for pv in pvs]
                    for v_idx, pv in enumerate(pvs):
                        st, _ = cli.request(
                            "POST",
                            "/releases",
                            {"ecosystem": eco, "package": pkg, "version": pv.text, "day": 0},
                            token="feed-tok",
                            idem_key=f"ms-r-{p_idx}-{v_idx}",
                        )
                        assert st == 201

                # Yank 100 releases (1 per package)
                for p_idx, (eco, pkg) in enumerate(pkg_specs):
                    st, _ = cli.request(
                        "POST",
                        "/yanks",
                        {"ecosystem": eco, "package": pkg, "version": vers_by_ep[(eco, pkg)][20], "day": 1},
                        token="feed-tok",
                        idem_key=f"ms-y-{p_idx}",
                    )
                    assert st == 200

                # 600 advisories (6 per package)
                for p_idx, (eco, pkg) in enumerate(pkg_specs):
                    vers = vers_by_ep[(eco, pkg)]
                    for a_idx in range(6):
                        lo_i = a_idx * 3
                        hi_i = min(29, lo_i + 12)
                        st, _ = cli.request(
                            "POST",
                            "/advisories",
                            {
                                "advisory_id": f"MSA-{p_idx:03d}-{a_idx}",
                                "ecosystem": eco,
                                "package": pkg,
                                "ranges": [{"introduced": vers[lo_i], "fixed": vers[hi_i]}],
                                "severity": 30 + a_idx * 14,
                                "likelihood": a_idx * 180,
                                "day": 1,
                            },
                            token="feed-tok",
                            idem_key=f"ms-a-{p_idx}-{a_idx}",
                        )
                        assert st == 201

                # 300 deployments x 30 packages = 9,000 installed packages
                for d_idx in range(300):
                    chosen = rng.sample(pkg_specs, 30)
                    pkgs_payload = [
                        {
                            "ecosystem": eco,
                            "package": pkg,
                            "version": vers_by_ep[(eco, pkg)][rng.randint(0, 14)],
                        }
                        for eco, pkg in chosen
                    ]
                    st, _ = cli.request(
                        "POST",
                        f"/deployments/dep-{d_idx:03d}/scans",
                        {"day": 2, "packages": pkgs_payload},
                        token="scan-tok",
                        idem_key=f"ms-s-{d_idx}",
                    )
                    assert st == 200

                # Freeze 30 deployments today (day 7) and 30 deployments in future ([8, 25])
                for d_idx in range(0, 30):
                    st, _ = cli.request(
                        "POST",
                        "/freezes",
                        {"deployment_id": f"dep-{d_idx:03d}", "from": 5, "until": 9, "day": 2},
                        token="ops-tok",
                        idem_key=f"ms-f-now-{d_idx}",
                    )
                    assert st == 201
                for d_idx in range(30, 60):
                    st, _ = cli.request(
                        "POST",
                        "/freezes",
                        {"deployment_id": f"dep-{d_idx:03d}", "from": 8, "until": 25, "day": 2},
                        token="ops-tok",
                        idem_key=f"ms-f-fut-{d_idx}",
                    )
                    assert st == 201

                t0 = time.monotonic()
                st, body = cli.request(
                    "POST",
                    "/plans",
                    {"day": 7, "slots": 200},
                    token="ops-tok",
                    idem_key="ms-plan-7",
                )
                elapsed_ms = (time.monotonic() - t0) * 1000.0
                assert st == 201, f"max-scale plan failed: {st} {body}"
                upgrades = body["plan"]["upgrades"]
                used_slots = count_plan_slots(upgrades)
                assert used_slots == 200, f"expected 200 used slots, got {used_slots}"
                # Shared slots should yield MANY more upgrades than 200!
                assert len(upgrades) > 200, f"expected shared-slot fan-out > 200 upgrades, got {len(upgrades)}"
                # Frozen deployments dep-000..dep-029 must NOT appear in plan!
                frozen_ids = {f"dep-{i:03d}" for i in range(30)}
                assert not ({u["deployment_id"] for u in upgrades} & frozen_ids)
                assert elapsed_ms < 1000.0, f"max-scale POST /plans took {elapsed_ms:.1f}ms >= 1000ms"
                return elapsed_ms
            finally:
                cli.close()
        finally:
            stop_server(proc)


def run_checks() -> None:
    test_yanks_freezes_and_plan_units()
    svc_loss, ref_loss = test_quarter_simulation_vs_stage2_baseline()
    reduction_pct = (1.0 - (svc_loss / ref_loss)) * 100.0
    plan_ms = test_max_scale_plan_latency()
    print(
        f"S2.2 CHECK PASSED: all assertions green "
        f"(yanks, freezes, shared-slot Rules 1/3/4 + regression fallback + SIGKILL/reset, "
        f"90-day multi-eco quarter loss={svc_loss} vs Stage-2 baseline={ref_loss} [{reduction_pct:.1f}% lower], "
        f"max-scale POST /plans latency={plan_ms:.1f}ms < 1000ms)."
    )


if __name__ == "__main__":
    run_checks()

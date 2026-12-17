#!/usr/bin/env python3
"""Clean-state verification & benchmark suite for Stage 1, sub-stage S1.3."""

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

STAGE1_DIR = Path(__file__).resolve().parent.parent


def find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def start_server(port: int, data_dir: str) -> subprocess.Popen[bytes]:
    env = os.environ.copy()
    env["PORT"] = str(port)
    env["HOST"] = "127.0.0.1"
    env["DATA_DIR"] = data_dir
    env["PYTHONPATH"] = str(STAGE1_DIR)
    proc = subprocess.Popen(
        [sys.executable, "-m", "exposure"],
        cwd=str(STAGE1_DIR),
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    deadline = time.monotonic() + 10.0
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            stderr = proc.stderr.read().decode("utf-8", errors="replace") if proc.stderr else ""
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
        time.sleep(0.05)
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
    """Persistent HTTP/1.1 client for fast, clean requests."""

    def __init__(self, port: int) -> None:
        self.port = port
        self._conn = http.client.HTTPConnection("127.0.0.1", port, timeout=15.0)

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
            self._conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=15.0)
            self._conn.request(method, path, body=body, headers=headers)
            resp = self._conn.getresponse()
            data = resp.read()
        if not data:
            return resp.status, None
        return resp.status, json.loads(data.decode("utf-8"))


def assert_error(
    status: int, body: Any, expected_status: int, expected_code: str, ctx: str
) -> None:
    assert status == expected_status, (
        f"{ctx}: expected {expected_status}, got {status} ({body})"
    )
    assert isinstance(body, dict) and set(body.keys()) == {"error"}, f"{ctx}: bad envelope {body}"
    err = body["error"]
    assert err["code"] == expected_code, f"{ctx}: expected code {expected_code!r}, got {err['code']!r}"


def parse_ver(v: str) -> tuple[int, int, int]:
    a, b, c = v.split(".")
    return int(a), int(b), int(c)


def in_ranges(v: tuple[int, int, int], ranges: list[dict[str, str | None]]) -> bool:
    for r in ranges:
        intro = None if r["introduced"] is None else parse_ver(r["introduced"])
        fixed = None if r["fixed"] is None else parse_ver(r["fixed"])
        if (intro is None or v >= intro) and (fixed is None or v < fixed):
            return True
    return False


def sla_days(sev: int) -> int:
    if sev >= 90:
        return 7
    if sev >= 70:
        return 30
    if sev >= 40:
        return 90
    return 180


def verify_plan_invariants(
    day: int,
    slots: int,
    upgrades: list[dict[str, str]],
    deployments: dict[str, dict[str, Any]],
    releases: dict[str, list[str]],
    advisories: dict[str, dict[str, Any]],
    open_exposures: dict[tuple[str, str], dict[str, Any]],
) -> None:
    """Assert §1 rules 3 and 4 exhaustively on a returned plan."""
    assert len(upgrades) <= slots, f"Rule 3 violated: len(upgrades)={len(upgrades)} > slots={slots}"
    seen_dp: set[tuple[str, str]] = set()
    dow = day % 7

    for u in upgrades:
        assert set(u.keys()) == {"deployment_id", "package", "version"}, f"bad upgrade keys: {u}"
        dep_id, pkg, target_ver = u["deployment_id"], u["package"], u["version"]
        assert (dep_id, pkg) not in seen_dp, f"Rule 3 violated: duplicate ({dep_id}, {pkg})"
        seen_dp.add((dep_id, pkg))

        dep = deployments[dep_id]
        assert dow in dep["windows"], f"Rule 3 violated: {dep_id} not in window on day {day}"
        assert pkg in dep["packages"], f"Rule 3 violated: {dep_id} does not run {pkg}"
        cur_ver = dep["packages"][pkg]
        assert target_ver in releases.get(pkg, []), f"Rule 3 violated: {pkg} {target_ver} unreleased"
        assert parse_ver(target_ver) > parse_ver(cur_ver), (
            f"Rule 3 violated: {target_ver} is not strictly newer than {cur_ver}"
        )

    # Rule 4: if len(upgrades) < slots, NO further allowed upgrade may close any open exposure.
    if len(upgrades) < slots:
        for (dep_id, adv_id), _exp in open_exposures.items():
            adv = advisories[adv_id]
            pkg = adv["package"]
            if (dep_id, pkg) in seen_dp:
                continue
            dep = deployments[dep_id]
            if dow not in dep["windows"]:
                continue
            cur_v = parse_ver(dep["packages"][pkg])
            for cand_v in releases.get(pkg, []):
                cv = parse_ver(cand_v)
                if cv > cur_v and not in_ranges(cv, adv["ranges"]):
                    raise AssertionError(
                        f"Rule 4 violated on day {day}: len(upgrades)={len(upgrades)} < slots={slots}, "
                        f"yet ({dep_id}, {pkg}) -> {cand_v} would close {adv_id}"
                    )


def reference_s14_plan(
    day: int,
    slots: int,
    deployments: dict[str, dict[str, Any]],
    releases: dict[str, list[str]],
    advisories: dict[str, dict[str, Any]],
    open_exposures: dict[tuple[str, str], dict[str, Any]],
) -> list[dict[str, str]]:
    """Exact reference implementation of the §14 starting policy."""
    if slots == 0:
        return []
    dow = day % 7
    ranked: list[tuple[int, str, str, str, str]] = []
    for (dep_id, adv_id), exp in open_exposures.items():
        dep = deployments[dep_id]
        if dow not in dep["windows"]:
            continue
        adv = advisories[adv_id]
        pkg = adv["package"]
        cur_v = parse_ver(dep["packages"][pkg])
        # Oldest released version newer than current outside every range of THAT advisory
        newer_closing = sorted(
            (parse_ver(v), v)
            for v in releases.get(pkg, [])
            if parse_ver(v) > cur_v and not in_ranges(parse_ver(v), adv["ranges"])
        )
        if not newer_closing:
            continue
        exp_mult = 10 if (adv["exploited_day"] is not None and adv["exploited_day"] <= day) else 1
        ov_mult = 5 if day > exp["fix_by"] else 1
        weight = dep["criticality"] * adv["severity"] * exp_mult * ov_mult
        ranked.append((-weight, dep_id, adv_id, pkg, newer_closing[0][1]))

    ranked.sort(key=lambda x: (x[0], x[1], x[2]))
    chosen_dp: set[tuple[str, str]] = set()
    upgrades: list[dict[str, str]] = []
    for _neg_w, dep_id, _adv_id, pkg, target_v in ranked:
        if len(upgrades) >= slots:
            break
        if (dep_id, pkg) in chosen_dp:
            continue
        chosen_dp.add((dep_id, pkg))
        upgrades.append({"deployment_id": dep_id, "package": pkg, "version": target_v})
    return upgrades


def apply_upgrades_and_score_day(
    day: int,
    upgrades: list[dict[str, str]],
    deployments: dict[str, dict[str, Any]],
    advisories: dict[str, dict[str, Any]],
    open_exposures: dict[tuple[str, str], dict[str, Any]],
) -> int:
    """Apply upgrades to local mirror state and return exact §11 day loss."""
    by_dep: dict[str, list[tuple[str, str]]] = {}
    for u in upgrades:
        by_dep.setdefault(u["deployment_id"], []).append((u["package"], u["version"]))
    for dep_id, up_list in by_dep.items():
        dep = deployments[dep_id]
        for pkg, new_v in up_list:
            dep["packages"][pkg] = new_v
        # Reconcile exposures for dep_id
        for adv_id, adv in advisories.items():
            pkg = adv["package"]
            key = (dep_id, adv_id)
            if pkg in dep["packages"] and in_ranges(parse_ver(dep["packages"][pkg]), adv["ranges"]):
                if key not in open_exposures:
                    open_exposures[key] = {
                        "opened_day": day,
                        "fix_by": day + sla_days(adv["severity"]),
                    }
            else:
                open_exposures.pop(key, None)

    loss = 0
    for (dep_id, adv_id), exp in open_exposures.items():
        dep = deployments[dep_id]
        adv = advisories[adv_id]
        exp_mult = 10 if (adv["exploited_day"] is not None and adv["exploited_day"] <= day) else 1
        ov_mult = 5 if day > exp["fix_by"] else 1
        loss += dep["criticality"] * adv["severity"] * exp_mult * ov_mult
    return loss


def test_contract_invariants_and_policy_units(cli: Client, proc_ref: list[subprocess.Popen[bytes]], tmpdir: str) -> None:
    # Reset fixture
    st, _ = cli.request(
        "POST",
        "/_test/reset",
        {
            "teams": [{"team_id": "t1", "token": "t1-tok"}],
            "deployments": [
                {"deployment_id": "d_win0", "team_id": "t1", "criticality": 3, "windows": [0]},
                {"deployment_id": "d_daily", "team_id": "t1", "criticality": 3, "windows": [0, 1, 2, 3, 4, 5, 6]},
                {"deployment_id": "d_out", "team_id": "t1", "criticality": 5, "windows": [3]},
            ],
            "feed_token": "feed-tok",
            "scanner_token": "scan-tok",
            "ops_token": "ops-tok",
        },
    )
    assert st == 204

    # Regression: HTTP/1.1 keep-alive stays clean after 404/405 with request bodies
    # (no silent reconnect wrapper; verify both drained Content-Length and Connection: close paths)
    ka = http.client.HTTPConnection("127.0.0.1", cli.port, timeout=5.0)
    try:
        for bad_method, bad_path, exp_st, exp_code in [
            ("POST", "/plans/", 404, "not_found"),
            ("POST", "/health", 405, "method_not_allowed"),
            ("POST", "/deployments/d_win0", 405, "method_not_allowed"),
        ]:
            ka.request(
                bad_method,
                bad_path,
                body=b'{"day":2,"slots":1}',
                headers={"Content-Type": "application/json"},
            )
            r1 = ka.getresponse()
            b1 = json.loads(r1.read().decode("utf-8"))
            assert_error(r1.status, b1, exp_st, exp_code, f"keep-alive {bad_method} {bad_path}")

            ka.request("GET", "/health")
            r2 = ka.getresponse()
            b2 = json.loads(r2.read().decode("utf-8"))
            assert r2.status == 200 and b2 == {"status": "ok"}, (
                f"keep-alive poisoned after {bad_method} {bad_path}: {r2.status} {b2}"
            )

        # Chunked body on 404 must send Connection: close and leave next request clean
        chunk_body = b'13\r\n{"day":2,"slots":1}\r\n0\r\n\r\n'
        ka.putrequest("POST", "/plans/")
        ka.putheader("Transfer-Encoding", "chunked")
        ka.endheaders()
        ka.send(chunk_body)
        r3 = ka.getresponse()
        b3 = json.loads(r3.read().decode("utf-8"))
        assert_error(r3.status, b3, 404, "not_found", "chunked 404")
        assert (r3.getheader("Connection") or "").lower() == "close", (
            f"expected Connection: close on unread chunked 404, got {r3.getheader('Connection')!r}"
        )

        ka.request("GET", "/health")
        r4 = ka.getresponse()
        b4 = json.loads(r4.read().decode("utf-8"))
        assert r4.status == 200 and b4 == {"status": "ok"}, f"post-chunked-404 GET /health failed: {r4.status} {b4}"
    finally:
        ka.close()

    # §4 check order on POST /plans
    st, body = cli.request("GET", "/plans", token="ops-tok")
    assert_error(st, body, 405, "method_not_allowed", "GET /plans")

    st, body = cli.request("POST", "/plans", raw_body=b"{bad")
    assert_error(st, body, 401, "unauthenticated", "step 1 on POST /plans")

    for tok in ("feed-tok", "scan-tok", "t1-tok"):
        st, body = cli.request("POST", "/plans", raw_body=b"{bad", token=tok)
        assert_error(st, body, 403, "forbidden", f"step 2 on POST /plans ({tok})")

    for label, payload, key in [
        ("missing key", {"day": 0, "slots": 1}, None),
        ("empty key", {"day": 0, "slots": 1}, ""),
        ("extra key", {"day": 0, "slots": 1, "x": 1}, "bad-plan-1"),
        ("missing slots", {"day": 0}, "bad-plan-1"),
        ("slots -1", {"day": 0, "slots": -1}, "bad-plan-1"),
        ("slots 1001", {"day": 0, "slots": 1001}, "bad-plan-1"),
        ("slots bool", {"day": 0, "slots": True}, "bad-plan-1"),
        ("slots float", {"day": 0, "slots": 1.0}, "bad-plan-1"),
        ("day -1", {"day": -1, "slots": 1}, "bad-plan-1"),
        ("day bool", {"day": False, "slots": 1}, "bad-plan-1"),
    ]:
        st, body = cli.request("POST", "/plans", payload, token="ops-tok", idem_key=key)
        assert_error(st, body, 422, "validation_failed", f"POST /plans ({label})")

    # Publish releases and advisories to test:
    # 1) Multi-advisory jump (libz 1.0.0 -> 1.2.0 closes A1 & A2, vs §14 picking 1.1.0)
    # 2) Regression avoidance (liby 1.0.0 -> 1.2.0 clean, vs 1.1.0 introducing regression A-REG)
    # 3) Forced regression fallback & sev=0 fallback under Rule 4
    # 4) Downgrade forbidden (libno 2.0.0 with older 1.0.0 clean must NOT downgrade!)
    for idx, (pkg, ver) in enumerate([
        ("libz", "1.0.0"), ("libz", "1.1.0"), ("libz", "1.2.0"),
        ("liby", "1.0.0"), ("liby", "1.1.0"), ("liby", "1.2.0"),
        ("libreg", "1.0.0"), ("libreg", "2.0.0"),
        ("libzero", "1.0.0"), ("libzero", "1.1.0"),
        ("libno", "1.0.0"), ("libno", "2.0.0"),
        ("libstill", "1.0.0"), ("libstill", "1.0.1"),
    ]):
        st, _ = cli.request(
            "POST", "/releases", {"package": pkg, "version": ver, "day": 0}, token="feed-tok", idem_key=f"u-r-{idx}"
        )
        assert st == 201

    advs = [
        ("A-Z1", "libz", [{"introduced": "1.0.0", "fixed": "1.1.0"}], 50, 0),
        ("A-Z2", "libz", [{"introduced": "1.0.0", "fixed": "1.2.0"}], 40, 0),
        ("A-Y1", "liby", [{"introduced": "1.0.0", "fixed": "1.1.0"}], 50, 0),
        ("A-YREG", "liby", [{"introduced": "1.1.0", "fixed": "1.2.0"}], 90, 0),
        ("A-REG1", "libreg", [{"introduced": "1.0.0", "fixed": "2.0.0"}], 10, 0),
        ("A-REG2", "libreg", [{"introduced": "2.0.0", "fixed": None}], 90, 0),
        ("A-ZERO", "libzero", [{"introduced": "1.0.0", "fixed": "1.1.0"}], 0, 0),
        ("A-NO", "libno", [{"introduced": "2.0.0", "fixed": None}], 95, 1000),
        ("A-STILL", "libstill", [{"introduced": "1.0.0", "fixed": None}], 95, 1000),
    ]
    for aid, pkg, rngs, sev, lik in advs:
        st, _ = cli.request(
            "POST",
            "/advisories",
            {"advisory_id": aid, "package": pkg, "ranges": rngs, "severity": sev, "likelihood": lik, "day": 0},
            token="feed-tok",
            idem_key=f"u-a-{aid}",
        )
        assert st == 201

    # Scan d_win0 (window=[0], gap=7) and d_daily (window=[0..6], gap=1) and d_out (window=[3])
    st, _ = cli.request(
        "POST",
        "/deployments/d_win0/scans",
        {
            "day": 0,
            "packages": [
                {"package": "libz", "version": "1.0.0"},
                {"package": "liby", "version": "1.0.0"},
                {"package": "libreg", "version": "1.0.0"},
                {"package": "libzero", "version": "1.0.0"},
                {"package": "libno", "version": "2.0.0"},
                {"package": "libstill", "version": "1.0.0"},
            ],
        },
        token="scan-tok",
        idem_key="u-s-win0",
    )
    assert st == 200
    st, _ = cli.request(
        "POST",
        "/deployments/d_daily/scans",
        {"day": 0, "packages": [{"package": "libz", "version": "1.0.0"}]},
        token="scan-tok",
        idem_key="u-s-daily",
    )
    assert st == 200
    st, _ = cli.request(
        "POST",
        "/deployments/d_out/scans",
        {"day": 0, "packages": [{"package": "libz", "version": "1.0.0"}]},
        token="scan-tok",
        idem_key="u-s-out",
    )
    assert st == 200

    # Day 0: slots=0 -> empty plan, claims day 0
    st, body = cli.request("POST", "/plans", {"day": 0, "slots": 0}, token="ops-tok", idem_key="bad-plan-1")
    assert st == 201 and body == {"plan": {"day": 0, "slots": 0, "upgrades": []}}, f"slots=0 failed: {st} {body}"

    # Second plan on day 0 with fresh key -> 409 already_planned (recorded!)
    st, body = cli.request("POST", "/plans", {"day": 0, "slots": 5}, token="ops-tok", idem_key="day0-dup")
    assert_error(st, body, 409, "already_planned", "second plan on day 0")
    st, body = cli.request("POST", "/plans", {"day": 0, "slots": 5}, token="ops-tok", idem_key="day0-dup")
    assert_error(st, body, 409, "already_planned", "replay already_planned")

    # Day 7 (7 % 7 == 0): in-window are d_win0 and d_daily (NOT d_out!).
    # Test slots=1000 (max boundary): MUST pick all 5 closeable upgrades:
    #   1. (d_win0, libz) -> 1.2.0 (closes BOTH A-Z1 & A-Z2! beats d_daily due to gap=7 vs gap=1!)
    #   2. (d_win0, liby) -> 1.2.0 (avoids A-YREG regression on 1.1.0!)
    #   3. (d_daily, libz) -> 1.2.0
    #   4. (d_win0, libzero) -> 1.1.0 (Rule 4: sev=0 still closes an open exposure!)
    #   5. (d_win0, libreg) -> 2.0.0 (Rule 4: negative net-benefit regression still closes A-REG1, ranked LAST!)
    # MUST NOT touch d_out (out of window), libno (no newer release / no downgrade), or libstill (1.0.1 doesn't close A-STILL).
    st, exp_before = cli.request("GET", "/exposures", token="ops-tok")
    assert st == 200
    st, dep_before = cli.request("GET", "/deployments/d_win0", token="ops-tok")
    assert st == 200

    st, body = cli.request("POST", "/plans", {"day": 7, "slots": 1000}, token="ops-tok", idem_key="plan-day7")
    assert st == 201, f"day 7 plan failed: {st} {body}"
    upgrades = body["plan"]["upgrades"]
    assert len(upgrades) == 5, f"expected exactly 5 upgrades (Rule 3 & 4), got {upgrades}"
    assert upgrades[0] == {"deployment_id": "d_win0", "package": "libz", "version": "1.2.0"}, f"expected multi-adv + gap winner first: {upgrades}"
    assert upgrades[1] == {"deployment_id": "d_win0", "package": "liby", "version": "1.2.0"}, f"expected regression-free 1.2.0 second: {upgrades}"
    assert upgrades[2] == {"deployment_id": "d_daily", "package": "libz", "version": "1.2.0"}, f"expected d_daily third: {upgrades}"
    assert upgrades[3] == {"deployment_id": "d_win0", "package": "libzero", "version": "1.1.0"}, f"expected sev=0 fourth: {upgrades}"
    assert upgrades[4] == {"deployment_id": "d_win0", "package": "libreg", "version": "2.0.0"}, f"expected regression fallback last: {upgrades}"

    # Rule 1: POST /plans MUST NOT mutate deployments or exposures
    st, exp_after = cli.request("GET", "/exposures", token="ops-tok")
    assert st == 200 and exp_after == exp_before, "Rule 1 violated: exposures changed after POST /plans"
    st, dep_after = cli.request("GET", "/deployments/d_win0", token="ops-tok")
    assert st == 200 and dep_after == dep_before, "Rule 1 violated: deployment changed after POST /plans"

    # Stale day=0 beats already_planned on day 0 (step 6 before step 7!)
    st, body = cli.request("POST", "/plans", {"day": 0, "slots": 1}, token="ops-tok", idem_key="stale-day0")
    assert_error(st, body, 409, "stale_time", "step 6 stale_time beats already_planned")

    # Cross-path idempotency reuse: ops reusing a /deployments/d_out/changes key on /plans -> 409 idempotency_key_reuse
    st, _ = cli.request(
        "POST", "/deployments/d_out/changes", {"day": 8, "windows": [1]}, token="ops-tok", idem_key="ops-chg-1"
    )
    assert st == 200
    st, body = cli.request("POST", "/plans", {"day": 8, "slots": 1}, token="ops-tok", idem_key="ops-chg-1")
    assert_error(st, body, 409, "idempotency_key_reuse", "cross-path ops key reuse on /plans")

    # Window change took effect immediately: on day 8 (8 % 7 == 1), d_out is NOW in window!
    st, body = cli.request("POST", "/plans", {"day": 8, "slots": 1}, token="ops-tok", idem_key="plan-day8")
    assert st == 201 and body["plan"]["upgrades"] == [
        {"deployment_id": "d_out", "package": "libz", "version": "1.2.0"}
    ], f"changed window not reflected in plan: {body}"

    # Upcoming 5x fix_by cliff & likelihood tie-breaking + exploited > likelihood=1000
    st, _ = cli.request(
        "POST",
        "/_test/reset",
        {
            "teams": [{"team_id": "t1", "token": "t1-tok"}],
            "deployments": [
                {"deployment_id": "d_cliff", "team_id": "t1", "criticality": 3, "windows": [0]},
                {"deployment_id": "d_far", "team_id": "t1", "criticality": 3, "windows": [0]},
                {"deployment_id": "d_lik_hi", "team_id": "t1", "criticality": 3, "windows": [0]},
                {"deployment_id": "d_lik_lo", "team_id": "t1", "criticality": 3, "windows": [0]},
                {"deployment_id": "d_exp", "team_id": "t1", "criticality": 3, "windows": [0]},
            ],
            "feed_token": "feed-tok",
            "scanner_token": "scan-tok",
            "ops_token": "ops-tok",
        },
    )
    assert st == 204
    for i, p in enumerate(["p-cliff", "p-far", "p-lhi", "p-llo", "p-exp"]):
        cli.request("POST", "/releases", {"package": p, "version": "1.0.0", "day": 0}, token="feed-tok", idem_key=f"c-r1-{i}")
        cli.request("POST", "/releases", {"package": p, "version": "2.0.0", "day": 0}, token="feed-tok", idem_key=f"c-r2-{i}")

    # p-cliff opens day 0 with sev=90 -> fix_by=7 (on day 7, NOT overdue today, but overdue days 8..13 -> 6 overdue days in gap=7 -> factor 7+24=31!)
    # p-far opens day 7 with sev=95 -> fix_by=14 (0 overdue days in [7..13] -> factor 7!)
    cli.request("POST", "/advisories", {"advisory_id": "A-CLIFF", "package": "p-cliff", "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}], "severity": 90, "likelihood": 0, "day": 0}, token="feed-tok", idem_key="ca1")
    cli.request("POST", "/deployments/d_cliff/scans", {"day": 0, "packages": [{"package": "p-cliff", "version": "1.0.0"}]}, token="scan-tok", idem_key="cs1")

    cli.request("POST", "/advisories", {"advisory_id": "A-FAR", "package": "p-far", "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}], "severity": 95, "likelihood": 0, "day": 7}, token="feed-tok", idem_key="ca2")
    cli.request("POST", "/advisories", {"advisory_id": "A-LHI", "package": "p-lhi", "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}], "severity": 50, "likelihood": 900, "day": 7}, token="feed-tok", idem_key="ca3")
    cli.request("POST", "/advisories", {"advisory_id": "A-LLO", "package": "p-llo", "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}], "severity": 50, "likelihood": 0, "day": 7}, token="feed-tok", idem_key="ca4")
    cli.request("POST", "/advisories", {"advisory_id": "A-EXP", "package": "p-exp", "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}], "severity": 50, "likelihood": 0, "day": 7}, token="feed-tok", idem_key="ca5")
    cli.request("POST", "/advisories/A-EXP/exploited", {"day": 7}, token="feed-tok", idem_key="ce1")

    for dep_id, pkg in [("d_far", "p-far"), ("d_lik_hi", "p-lhi"), ("d_lik_lo", "p-llo"), ("d_exp", "p-exp")]:
        st, _ = cli.request("POST", f"/deployments/{dep_id}/scans", {"day": 7, "packages": [{"package": pkg, "version": "1.0.0"}]}, token="scan-tok", idem_key=f"cs-{dep_id}")
        assert st == 200

    st, body = cli.request("POST", "/plans", {"day": 7, "slots": 5}, token="ops-tok", idem_key="plan-cliff")
    assert st == 201
    order = [u["deployment_id"] for u in body["plan"]["upgrades"]]
    # Expected ranking:
    #   d_exp:   3*50*10000*7  = 10,500,000
    #   d_cliff: 3*90*1000*31  =  8,370,000 (beats d_far despite lower sev 90 < 95!)
    #   d_far:   3*95*1000*7   =  1,995,000
    #   d_lik_hi:3*50*1900*7   =  1,995,000 (ties d_far on net_score, d_far wins on net_today 285 > 150!)
    #   d_lik_lo:3*50*1000*7   =  1,050,000
    assert order == ["d_exp", "d_cliff", "d_far", "d_lik_hi", "d_lik_lo"], f"unexpected priority order: {order}"

    # MAX_INT64 day exactness + SIGKILL durability of plans
    max_day = (1 << 63) - 1
    st, body = cli.request("POST", "/plans", {"day": max_day, "slots": 2}, token="ops-tok", idem_key="plan-max")
    assert st == 201 and len(body["plan"]["upgrades"]) == 2 and body["plan"]["day"] == max_day

    # SIGKILL and restart on same DATA_DIR
    stop_server(proc_ref[0], sig=signal.SIGKILL)
    cli.close()
    new_port = find_free_port()
    proc_ref[0] = start_server(new_port, tmpdir)
    cli2 = Client(new_port)
    try:
        # Plan for max_day persisted -> fresh key gets 409 already_planned; replay gets 201!
        st, body2 = cli2.request("POST", "/plans", {"day": max_day, "slots": 1}, token="ops-tok", idem_key="plan-max-dup")
        assert_error(st, body2, 409, "already_planned", "post-SIGKILL already_planned")

        st, replay = cli2.request("POST", "/plans", {"day": max_day, "slots": 2}, token="ops-tok", idem_key="plan-max")
        assert st == 201 and replay == body, f"post-SIGKILL plan replay mismatch: {replay} vs {body}"

        # Replay earlier plan-cliff even though highest_accepted_day == max_day!
        st, replay_cliff = cli2.request("POST", "/plans", {"day": 7, "slots": 5}, token="ops-tok", idem_key="plan-cliff")
        assert st == 201 and [u["deployment_id"] for u in replay_cliff["plan"]["upgrades"]] == order

        # Reset wipes plans cleanly
        st, _ = cli2.request(
            "POST",
            "/_test/reset",
            {"teams": [], "deployments": [], "feed_token": "f", "scanner_token": "s", "ops_token": "o"},
        )
        assert st == 204
        st, body_r = cli2.request("POST", "/plans", {"day": 0, "slots": 5}, token="o", idem_key="post-reset-p0")
        assert st == 201 and body_r == {"plan": {"day": 0, "slots": 5, "upgrades": []}}
    finally:
        cli2.close()


def test_quarter_simulation_vs_s14(port: int) -> tuple[int, int]:
    """Run a 90-day deterministic simulation comparing service vs §14 baseline."""
    rng = random.Random(20261217)
    cli = Client(port)
    try:
        teams = [{"team_id": f"t{i}", "token": f"tok-t{i}"} for i in range(4)]
        deployments_list: list[dict[str, Any]] = []
        # Diverse maintenance windows: some weekly (gap=7), some twice-weekly, some daily (gap=1)
        window_profiles = [[0], [2], [4], [0, 3], [1, 5], [0, 1, 2, 3, 4, 5, 6]]
        for i in range(24):
            deployments_list.append(
                {
                    "deployment_id": f"d{i:02d}",
                    "team_id": f"t{i % 4}",
                    "criticality": (i % 5) + 1,
                    "windows": sorted(window_profiles[i % len(window_profiles)]),
                }
            )

        st, _ = cli.request(
            "POST",
            "/_test/reset",
            {
                "teams": teams,
                "deployments": deployments_list,
                "feed_token": "feed-tok",
                "scanner_token": "scan-tok",
                "ops_token": "ops-tok",
            },
        )
        assert st == 204

        packages = [f"pkg-{i:02d}" for i in range(10)]
        # Mirror states: one for our service, one for §14 reference
        svc_deps = {
            d["deployment_id"]: {
                "criticality": d["criticality"],
                "windows": list(d["windows"]),
                "packages": {},
            }
            for d in deployments_list
        }
        ref_deps = {
            d["deployment_id"]: {
                "criticality": d["criticality"],
                "windows": list(d["windows"]),
                "packages": {},
            }
            for d in deployments_list
        }
        releases: dict[str, list[str]] = {p: [] for p in packages}
        advisories: dict[str, dict[str, Any]] = {}
        svc_exposures: dict[tuple[str, str], dict[str, Any]] = {}
        ref_exposures: dict[tuple[str, str], dict[str, Any]] = {}

        # Publish initial 1.0.0 .. 1.4.0 for every package on day 0
        req_id = 0
        for p in packages:
            for minor in range(5):
                ver = f"1.{minor}.0"
                req_id += 1
                st, _ = cli.request(
                    "POST",
                    "/releases",
                    {"package": p, "version": ver, "day": 0},
                    token="feed-tok",
                    idem_key=f"q-rel-{req_id}",
                )
                assert st == 201
                releases[p].append(ver)

        # Initial scans on day 0: each deployment runs 5 packages at 1.0.0 or 1.1.0
        for d in deployments_list:
            dep_id = d["deployment_id"]
            chosen_pkgs = rng.sample(packages, 5)
            scan_pkgs = [{"package": p, "version": rng.choice(["1.0.0", "1.1.0"])} for p in chosen_pkgs]
            req_id += 1
            st, _ = cli.request(
                "POST",
                f"/deployments/{dep_id}/scans",
                {"day": 0, "packages": scan_pkgs},
                token="scan-tok",
                idem_key=f"q-scan-{req_id}",
            )
            assert st == 200
            for item in scan_pkgs:
                svc_deps[dep_id]["packages"][item["package"]] = item["version"]
                ref_deps[dep_id]["packages"][item["package"]] = item["version"]

        # Schedule multi-advisory waves, regressions, releases, and exploitation events across 90 days
        svc_total_loss = 0
        ref_total_loss = 0
        adv_counter = 0

        for day in range(90):
            # Periodically publish new releases
            if day in (10, 25, 40, 55, 70):
                minor = 5 + (day // 15)
                for p in packages:
                    ver = f"1.{minor}.0"
                    if ver not in releases[p]:
                        req_id += 1
                        st, _ = cli.request(
                            "POST",
                            "/releases",
                            {"package": p, "version": ver, "day": day},
                            token="feed-tok",
                            idem_key=f"q-rel-{req_id}",
                        )
                        assert st == 201
                        releases[p].append(ver)

            # Publish multi-advisory + regression waves every 5 days
            if day % 5 == 0 and day < 80:
                wave_pkgs = rng.sample(packages, 3)
                for p in wave_pkgs:
                    rels = sorted(releases[p], key=parse_ver)
                    # Publish 2 overlapping advisories with different fixed versions so §14 steps incrementally
                    # while our planner jumps directly to the clean release!
                    if len(rels) >= 4:
                        mid_fixed = rels[-2]
                        top_fixed = rels[-1]
                        for rngs, sev, lik in [
                            ([{"introduced": "1.0.0", "fixed": mid_fixed}], rng.choice([75, 85, 92]), rng.choice([100, 700])),
                            ([{"introduced": "1.0.0", "fixed": top_fixed}], rng.choice([65, 80, 90]), rng.choice([200, 850])),
                            # Regression trap at mid_fixed:
                            ([{"introduced": mid_fixed, "fixed": top_fixed}], rng.choice([70, 90]), rng.choice([300, 900])),
                        ]:
                            adv_counter += 1
                            aid = f"QA{adv_counter:03d}"
                            req_id += 1
                            st, _ = cli.request(
                                "POST",
                                "/advisories",
                                {
                                    "advisory_id": aid,
                                    "package": p,
                                    "ranges": rngs,
                                    "severity": sev,
                                    "likelihood": lik,
                                    "day": day,
                                },
                                token="feed-tok",
                                idem_key=f"q-adv-{req_id}",
                            )
                            assert st == 201
                            advisories[aid] = {
                                "package": p,
                                "ranges": rngs,
                                "severity": sev,
                                "likelihood": lik,
                                "exploited_day": None,
                            }
                            for deps_map, exp_map in ((svc_deps, svc_exposures), (ref_deps, ref_exposures)):
                                for dep_id, d_state in deps_map.items():
                                    if p in d_state["packages"] and in_ranges(parse_ver(d_state["packages"][p]), rngs):
                                        exp_map[(dep_id, aid)] = {
                                            "opened_day": day,
                                            "fix_by": day + sla_days(sev),
                                        }

            # Flag high-likelihood advisories exploited ~3 days after publication
            if day % 7 == 3:
                candidates_exp = [
                    aid
                    for aid, a in sorted(advisories.items())
                    if a["exploited_day"] is None and a["likelihood"] >= 700
                ]
                for aid in candidates_exp[:2]:
                    req_id += 1
                    st, _ = cli.request(
                        "POST",
                        f"/advisories/{aid}/exploited",
                        {"day": day},
                        token="feed-tok",
                        idem_key=f"q-exp-{req_id}",
                    )
                    assert st == 200
                    advisories[aid]["exploited_day"] = day

            # Ask for day's plan with tight slot budget (slots = 3)
            slots = 3
            req_id += 1
            st, body = cli.request(
                "POST",
                "/plans",
                {"day": day, "slots": slots},
                token="ops-tok",
                idem_key=f"q-plan-{req_id}",
            )
            assert st == 201, f"sim day {day} plan failed: {st} {body}"
            svc_upgrades = body["plan"]["upgrades"]

            # Verify §1 rules 3 & 4 strictly on every single day of the quarter!
            verify_plan_invariants(day, slots, svc_upgrades, svc_deps, releases, advisories, svc_exposures)

            # Carry out service's plan via scanner
            by_dep: dict[str, dict[str, str]] = {}
            for u in svc_upgrades:
                dep_id = u["deployment_id"]
                if dep_id not in by_dep:
                    by_dep[dep_id] = dict(svc_deps[dep_id]["packages"])
                by_dep[dep_id][u["package"]] = u["version"]
            for dep_id, pkg_map in by_dep.items():
                req_id += 1
                st, _ = cli.request(
                    "POST",
                    f"/deployments/{dep_id}/scans",
                    {
                        "day": day,
                        "packages": [{"package": p, "version": v} for p, v in sorted(pkg_map.items())],
                    },
                    token="scan-tok",
                    idem_key=f"q-apply-{req_id}",
                )
                assert st == 200

            svc_day_loss = apply_upgrades_and_score_day(day, svc_upgrades, svc_deps, advisories, svc_exposures)
            svc_total_loss += svc_day_loss

            # Cross-check our mirror loss against GET /summary on every 10th day!
            if day % 10 == 0:
                st, summ = cli.request("GET", "/summary", token="ops-tok")
                assert st == 200 and summ["risk"] == svc_day_loss, (
                    f"day {day} summary risk {summ['risk']} != mirror loss {svc_day_loss}"
                )

            # Reference §14 baseline plan & day loss
            ref_upgrades = reference_s14_plan(day, slots, ref_deps, releases, advisories, ref_exposures)
            ref_day_loss = apply_upgrades_and_score_day(day, ref_upgrades, ref_deps, advisories, ref_exposures)
            ref_total_loss += ref_day_loss

        assert svc_total_loss < ref_total_loss, (
            f"Service quarter loss ({svc_total_loss}) must be strictly lower than §14 baseline ({ref_total_loss})"
        )
        return svc_total_loss, ref_total_loss
    finally:
        cli.close()


def test_max_scale_plan_latency(port: int) -> float:
    """Benchmark POST /plans at full §2 max volume:
    20 teams, 300 deployments, 100 packages, 3,000 releases, 600 advisories, 30 pkgs/deployment.
    """
    rng = random.Random(999)
    cli = Client(port)
    try:
        teams = [{"team_id": f"team-{i:02d}", "token": f"tok-{i:02d}"} for i in range(20)]
        deployments = [
            {
                "deployment_id": f"dep-{i:03d}",
                "team_id": f"team-{i % 20:02d}",
                "criticality": (i % 5) + 1,
                # Ensure ~60% of deployments are in window on day 7 (dow=0)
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

        # Directly populate max volume via SQLite? NO — use the real HTTP API for 100% black-box fidelity!
        # Wait: 3000 releases + 600 advisories + 300 scans = 3900 sequential HTTP calls.
        # Keep-alive on a single Client makes 3900 calls very fast (~3-6s total).
        packages = [f"pkg-{i:03d}" for i in range(100)]
        for p_idx, pkg in enumerate(packages):
            for v_idx in range(30):
                st, _ = cli.request(
                    "POST",
                    "/releases",
                    {"package": pkg, "version": f"1.{v_idx}.0", "day": 0},
                    token="feed-tok",
                    idem_key=f"ms-r-{p_idx}-{v_idx}",
                )
                assert st == 201

        # 600 advisories (6 per package)
        for p_idx, pkg in enumerate(packages):
            for a_idx in range(6):
                intro_m = a_idx * 3
                fixed_m = min(29, intro_m + 12)
                st, _ = cli.request(
                    "POST",
                    "/advisories",
                    {
                        "advisory_id": f"MSA-{p_idx:03d}-{a_idx}",
                        "package": pkg,
                        "ranges": [{"introduced": f"1.{intro_m}.0", "fixed": f"1.{fixed_m}.0"}],
                        "severity": 30 + (a_idx * 14),
                        "likelihood": a_idx * 180,
                        "day": 1,
                    },
                    token="feed-tok",
                    idem_key=f"ms-a-{p_idx}-{a_idx}",
                )
                assert st == 201

        # 300 deployments × 30 packages each = 9,000 installed packages
        for d_idx in range(300):
            chosen = rng.sample(packages, 30)
            pkgs_payload = [{"package": p, "version": f"1.{rng.randint(0, 15)}.0"} for p in chosen]
            st, _ = cli.request(
                "POST",
                f"/deployments/dep-{d_idx:03d}/scans",
                {"day": 2, "packages": pkgs_payload},
                token="scan-tok",
                idem_key=f"ms-s-{d_idx}",
            )
            assert st == 200

        # Time POST /plans on day 7 (dow=0, 180 in-window deployments, thousands of open exposures!)
        t0 = time.monotonic()
        st, body = cli.request(
            "POST",
            "/plans",
            {"day": 7, "slots": 500},
            token="ops-tok",
            idem_key="ms-plan-7",
        )
        elapsed_ms = (time.monotonic() - t0) * 1000.0
        assert st == 201, f"max-scale plan failed: {st} {body}"
        assert len(body["plan"]["upgrades"]) == 500, f"expected 500 upgrades at max scale, got {len(body['plan']['upgrades'])}"
        assert elapsed_ms < 1000.0, f"max-scale POST /plans took {elapsed_ms:.1f}ms >= 1000ms limit!"
        return elapsed_ms
    finally:
        cli.close()


def run_checks() -> None:
    with tempfile.TemporaryDirectory(prefix="exposure-s1-3-") as tmpdir:
        port = find_free_port()
        proc_ref = [start_server(port, tmpdir)]
        try:
            cli = Client(port)
            try:
                test_contract_invariants_and_policy_units(cli, proc_ref, tmpdir)
            finally:
                cli.close()

            # Restart cleanly on fresh port for quarter sim & max-scale benchmark
            stop_server(proc_ref[0])
            port2 = find_free_port()
            proc_ref[0] = start_server(port2, tmpdir)

            svc_loss, ref_loss = test_quarter_simulation_vs_s14(port2)
            reduction_pct = (1.0 - (svc_loss / ref_loss)) * 100.0
            plan_ms = test_max_scale_plan_latency(port2)

            print(
                f"S1.3 CHECK PASSED: all assertions green "
                f"(§4/idempotency/SIGKILL, Rules 1/3/4 + regression fallback, "
                f"90-day quarter loss={svc_loss} vs §14 baseline={ref_loss} [{reduction_pct:.1f}% lower], "
                f"max-scale POST /plans latency={plan_ms:.1f}ms < 1000ms)."
            )
        finally:
            stop_server(proc_ref[0])


if __name__ == "__main__":
    run_checks()

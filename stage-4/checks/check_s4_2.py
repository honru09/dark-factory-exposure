#!/usr/bin/env python3
"""Clean-state, offline verification suite for Stage 4, sub-stage S4.2.

Covers:
1. POST /acceptances: strict §4 check order, team scoping, overlapping acceptances,
   expiry boundaries, overdue=false & weight=0 & exploited_open unchanged, reopen under
   still-active acceptance, SIGKILL durability.
2. Bitemporal `known` query parameter: validation order (after as_of, rejected on
   GET /deployments/{id}, min_known_day floor), exact semantics for late scans (incl.
   late-scan `via`), late exploits, amendments/withdrawals, acceptances, pagination &
   team scoping, and randomized full brute-force bitemporal oracle.
3. Stage-4 Planner (POST /plans): Rule 4 excludes accepted-today exposures, multi-day
   scoring for long vs expiring acceptances & pre-accepted newly-opened exposures,
   failed upgrades, amendments/withdrawals/late scans/exploits, Rule 3 + shared slots
   + yanks + freezes, quarter-loss strictly better than Stage-4 starting policy.
4. Max-scale latency (<1s) for POST /plans, GET /exposures?as_of&known, GET /summary?as_of&known.

Run offline:
    PYTHONDONTWRITEBYTECODE=1 unshare -rn sh -c 'ip link set lo up && python3 -S stage-4/checks/check_s4_2.py'
"""

from __future__ import annotations

import http.client
import json
import os
import random
import signal
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

STAGE_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(STAGE_DIR))

from exposure.validation import sla_days_for_severity  # noqa: E402
from exposure.versions import parse_version, version_in_ranges  # noqa: E402

MAX_INT64 = (1 << 63) - 1
LATENCY_BUDGET_MS = 1000.0


def find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def start_server(port: int, data_dir: str) -> subprocess.Popen[bytes]:
    env = os.environ.copy()
    env.update(
        PORT=str(port),
        HOST="127.0.0.1",
        DATA_DIR=data_dir,
        PYTHONPATH=str(STAGE_DIR),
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


def assert_error(st: int, body: Any, status: int, code: str, ctx: str) -> None:
    assert st == status, f"{ctx}: expected {status}, got {st} ({body})"
    assert isinstance(body, dict) and body.get("error", {}).get("code") == code, (
        f"{ctx}: expected {code}, got {body}"
    )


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
        st, b = self.c.request(
            "POST",
            "/_test/reset",
            {
                "teams": [{"team_id": t, "token": f"tok-{t}"} for t in teams],
                "deployments": [
                    {
                        "deployment_id": d,
                        "team_id": t,
                        "criticality": cr,
                        "windows": w,
                    }
                    for d, t, cr, w in deployments
                ],
                "feed_token": "feed",
                "scanner_token": "scan",
                "ops_token": "ops",
            },
        )
        assert st == 204, f"reset failed: {st} {b}"

    def close(self) -> None:
        self.c.close()
        err = stop_server(self.proc)
        assert "Traceback" not in err, f"unexpected server traceback:\n{err}"

    def key(self) -> str:
        self.n += 1
        return f"k-{self.n}"

    def post(
        self, path: str, body: Any, token: str, key: str | None = None
    ) -> tuple[int, Any]:
        return self.c.request("POST", path, body, token=token, idem_key=key or self.key())

    def get(self, path: str, token: str = "ops") -> tuple[int, Any]:
        return self.c.request("GET", path, token=token)

    def release(
        self,
        pkg: str,
        ver: str,
        day: int,
        eco: str | None = None,
        requires: Any = None,
    ) -> tuple[int, Any]:
        b: dict[str, Any] = {"package": pkg, "version": ver, "day": day}
        if eco is not None:
            b["ecosystem"] = eco
        if requires is not None:
            b["requires"] = requires
        return self.post("/releases", b, "feed")

    def yank(self, pkg: str, ver: str, day: int, eco: str | None = None) -> tuple[int, Any]:
        b: dict[str, Any] = {"package": pkg, "version": ver, "day": day}
        if eco is not None:
            b["ecosystem"] = eco
        return self.post("/yanks", b, "feed")

    def advisory(
        self,
        aid: str,
        pkg: str,
        ranges: list[dict[str, Any]],
        day: int,
        sev: int = 50,
        lik: int = 100,
        eco: str | None = None,
    ) -> tuple[int, Any]:
        b: dict[str, Any] = {
            "advisory_id": aid,
            "package": pkg,
            "ranges": ranges,
            "severity": sev,
            "likelihood": lik,
            "day": day,
        }
        if eco is not None:
            b["ecosystem"] = eco
        return self.post("/advisories", b, "feed")

    def amend(
        self, aid: str, day: int, *, ranges: Any = ..., severity: Any = ...
    ) -> tuple[int, Any]:
        b: dict[str, Any] = {"day": day}
        if ranges is not ...:
            b["ranges"] = ranges
        if severity is not ...:
            b["severity"] = severity
        return self.post(f"/advisories/{aid}/amendments", b, "feed")

    def withdraw(self, aid: str, day: int) -> tuple[int, Any]:
        return self.post(f"/advisories/{aid}/withdrawal", {"day": day}, "feed")

    def exploited(self, aid: str, day: int, since: Any = ...) -> tuple[int, Any]:
        b: dict[str, Any] = {"day": day}
        if since is not ...:
            b["since"] = since
        return self.post(f"/advisories/{aid}/exploited", b, "feed")

    def scan(
        self,
        dep: str,
        day: int,
        pkgs: list[tuple[str, str] | tuple[str, str, str]],
    ) -> tuple[int, Any]:
        items = []
        for p in pkgs:
            if len(p) == 2:
                items.append({"package": p[0], "version": p[1]})
            else:
                items.append({"ecosystem": p[0], "package": p[1], "version": p[2]})
        return self.post(
            f"/deployments/{dep}/scans", {"day": day, "packages": items}, "scan"
        )

    def change(
        self,
        dep: str,
        day: int,
        *,
        criticality: int | None = None,
        windows: list[int] | None = None,
    ) -> tuple[int, Any]:
        b: dict[str, Any] = {"day": day}
        if criticality is not None:
            b["criticality"] = criticality
        if windows is not None:
            b["windows"] = windows
        return self.post(f"/deployments/{dep}/changes", b, "ops")

    def freeze(
        self, dep: str, from_d: int, until_d: int, day: int, token: str = "ops"
    ) -> tuple[int, Any]:
        return self.post(
            "/freezes",
            {"deployment_id": dep, "from": from_d, "until": until_d, "day": day},
            token,
        )

    def accept(
        self,
        dep: str,
        aid: str,
        until: int,
        day: int,
        token: str = "ops",
        key: str | None = None,
    ) -> tuple[int, Any]:
        return self.post(
            "/acceptances",
            {"deployment_id": dep, "advisory_id": aid, "until": until, "day": day},
            token,
            key=key,
        )

    def plan(self, day: int, slots: int) -> tuple[int, Any]:
        return self.post("/plans", {"day": day, "slots": slots}, "ops")

    def all_exposures(
        self,
        *,
        as_of: int | None = None,
        known: int | None = None,
        dep: str | None = None,
        eco: str | None = None,
        token: str = "ops",
        limit: int = 500,
    ) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        after: str | None = None
        while True:
            qs = [f"limit={limit}"]
            if dep is not None:
                qs.append(f"deployment_id={dep}")
            if eco is not None:
                qs.append(f"ecosystem={eco}")
            if as_of is not None:
                qs.append(f"as_of={as_of}")
            if known is not None:
                qs.append(f"known={known}")
            if after is not None:
                qs.append(f"after={after}")
            st, b = self.get(f"/exposures?{'&'.join(qs)}", token=token)
            assert st == 200, f"GET /exposures?{'&'.join(qs)} failed: {st} {b}"
            out.extend(b["exposures"])
            if not b["has_more"]:
                break
            last = b["exposures"][-1]
            after = f"{last['deployment_id']}/{last['advisory_id']}"
        return out


# --------------------------------------------------------------------------- Test 1: POST /acceptances


def test_acceptances_and_section4(port: int, data_dir: str) -> None:
    env = Env(
        port,
        data_dir,
        [
            ("d1", "t1", 3, [0, 1, 2, 3, 4, 5, 6]),
            ("d2", "t2", 4, [0, 1, 2, 3, 4, 5, 6]),
        ],
    )
    assert env.release("libz", "1.0.0", 0)[0] == 201
    assert env.release("libz", "2.0.0", 0)[0] == 201
    assert env.scan("d1", 1, [("libz", "1.0.0")])[0] == 200
    assert env.scan("d2", 1, [("libz", "1.0.0")])[0] == 200
    # A1 sev 95 (SLA 7 -> fix_by 8), exploited on day 2
    assert env.advisory("A1", "libz", [{"introduced": "1.0.0", "fixed": "2.0.0"}], 1, sev=95)[0] == 201
    assert env.exploited("A1", 2)[0] == 200
    # A2 withdrawn on day 3
    assert env.advisory("A2", "libz", [{"introduced": "1.0.0", "fixed": "2.0.0"}], 2, sev=50)[0] == 201
    assert env.withdraw("A2", 3)[0] == 200

    # Advance highest_accepted_day to 10 (now A1 on d1 and d2 is OVERDUE: 10 > 8!)
    assert env.release("other", "1.0.0", 10)[0] == 201

    # §4 check order on POST /acceptances:
    # 401 > 403 > 422 > idem > stale_time > 404 > 409 not_exposed
    st, b = env.c.request("POST", "/acceptances", {}, token="bad", idem_key="x")
    assert_error(st, b, 401, "unauthenticated", "acc 401")
    for role_tok in ("feed", "scan"):
        st, b = env.c.request("POST", "/acceptances", {}, token=role_tok, idem_key="x")
        assert_error(st, b, 403, "forbidden", f"acc 403 for {role_tok}")
    st, b = env.c.request("GET", "/acceptances", token="ops")
    assert_error(st, b, 405, "method_not_allowed", "GET /acceptances -> 405")

    # 422 checks (must NOT consume key)
    k_reuse = "acc-valid-reuse"
    bad_bodies = [
        {"deployment_id": "d1", "advisory_id": "A1", "until": 9, "day": 10},  # until < day
        {"deployment_id": "d1", "advisory_id": "A1", "until": True, "day": 10},
        {"deployment_id": "d1", "advisory_id": "A1", "until": 20, "day": -1},
        {"deployment_id": "d1", "advisory_id": "A1", "until": 20, "day": 10, "extra": 1},
        {"deployment_id": "d1", "advisory_id": "A1", "until": 20},
        {"deployment_id": "bad id!", "advisory_id": "A1", "until": 20, "day": 10},
    ]
    for bb in bad_bodies:
        st, b = env.c.request("POST", "/acceptances", bb, token="ops", idem_key=k_reuse)
        assert_error(st, b, 422, "validation_failed", f"acc 422 {bb}")
    st, b = env.c.request(
        "POST",
        "/acceptances",
        {"deployment_id": "d1", "advisory_id": "A1", "until": 20, "day": 10},
        token="ops",
    )
    assert_error(st, b, 422, "validation_failed", "acc missing Idempotency-Key")

    # 409 stale_time beats 404 unknown deployment & 409 not_exposed (and is recorded!)
    st, b = env.accept("NOPE", "NOPE", 9, 9, token="ops", key="acc-stale")
    assert_error(st, b, 409, "stale_time", "stale_time beats 404 and not_exposed")
    st, b = env.accept("NOPE", "NOPE", 9, 9, token="ops", key="acc-stale")
    assert_error(st, b, 409, "stale_time", "replay recorded stale_time")

    # 404 not_found beats 409 not_exposed (unknown dep AND another team's dep)
    st, b = env.accept("NOPE", "UNKNOWN", 20, 10, token="ops", key="acc-404-ops")
    assert_error(st, b, 404, "not_found", "unknown dep 404")
    st, b = env.accept("d2", "A1", 20, 10, token="tok-t1", key="acc-404-t1")
    assert_error(st, b, 404, "not_found", "other team's dep 404")

    # 409 not_exposed (unknown advisory, withdrawn advisory)
    st, b = env.accept("d1", "UNKNOWN", 20, 10, token="tok-t1", key="acc-ne-unk")
    assert_error(st, b, 409, "not_exposed", "unknown advisory -> 409 not_exposed")
    st, b = env.accept("d1", "A2", 20, 10, token="tok-t1", key="acc-ne-withdrawn")
    assert_error(st, b, 409, "not_exposed", "withdrawn advisory -> 409 not_exposed")

    # Team t1 accepts (d1, A1) on day 10 until 15 using k_reuse (proving 422s didn't consume it)
    st, b = env.accept("d1", "A1", 15, 10, token="tok-t1", key=k_reuse)
    assert st == 201 and b == {
        "acceptance": {"deployment_id": "d1", "advisory_id": "A1", "from": 10, "until": 15}
    }, f"bad acceptance resp: {st} {b}"
    # Replay -> identical 201; different body -> 409 idempotency_key_reuse
    st2, b2 = env.accept("d1", "A1", 15, 10, token="tok-t1", key=k_reuse)
    assert st2 == 201 and b2 == b
    st3, b3 = env.accept("d1", "A1", 16, 10, token="tok-t1", key=k_reuse)
    assert_error(st3, b3, 409, "idempotency_key_reuse", "acc key reuse")

    # Check live day 10: d1 accepted_until=15, overdue=False, exploited=True; d2 not accepted, overdue=True
    exps10 = {e["deployment_id"]: e for e in env.all_exposures()}
    assert exps10["d1"]["accepted_until"] == 15
    assert exps10["d1"]["overdue"] is False
    assert exps10["d1"]["exploited"] is True
    assert exps10["d2"]["accepted_until"] is None
    assert exps10["d2"]["overdue"] is True

    # Summary day 10: BOTH open (2), BOTH exploited_open (2), ONLY d2 overdue (1), risk = ONLY d2!
    sm10 = env.get("/summary")[1]
    assert sm10 == {
        "day": 10,
        "open_exposures": 2,
        "overdue": 1,
        "exploited_open": 2,
        "risk": 4 * 95 * 10 * 5,
    }, f"unexpected summary day 10: {sm10}"

    # Overlapping acceptance: ops adds (d1, A1, from=12, until=25) and (d1, A1, from=12, until=18)
    assert env.accept("d1", "A1", 25, 12, token="ops")[0] == 201
    assert env.accept("d1", "A1", 18, 12, token="ops")[0] == 201
    assert {e["deployment_id"]: e for e in env.all_exposures()}["d1"]["accepted_until"] == 25
    # as_of=11 only sees first acceptance (until=15)!
    assert {e["deployment_id"]: e for e in env.all_exposures(as_of=11)}["d1"]["accepted_until"] == 15
    # as_of=9 (before from=10): not accepted, overdue (9 > 8)!
    e9 = {e["deployment_id"]: e for e in env.all_exposures(as_of=9)}["d1"]
    assert e9["accepted_until"] is None and e9["overdue"] is True

    # Close exposure on d1 at day 15 (patch to 2.0.0), then attempt accept -> 409 not_exposed
    assert env.scan("d1", 15, [("libz", "2.0.0")])[0] == 200
    st, b = env.accept("d1", "A1", 30, 15, token="ops")
    assert_error(st, b, 409, "not_exposed", "closed exposure -> 409 not_exposed")

    # Reopen exposure on d1 at day 20 (rollback to 1.0.0) under STILL-ACTIVE acceptance (until=25)!
    assert env.scan("d1", 20, [("libz", "1.0.0")])[0] == 200
    e20 = {e["deployment_id"]: e for e in env.all_exposures()}["d1"]
    assert e20["opened_day"] == 20 and e20["accepted_until"] == 25 and e20["overdue"] is False

    # Boundary: day 25 (still accepted) vs day 26 (expired! opened 20, SLA 7 -> fix_by 27 -> not overdue on 26, overdue on 28)
    assert env.release("other", "2.0.0", 25)[0] == 201
    assert {e["deployment_id"]: e for e in env.all_exposures()}["d1"]["accepted_until"] == 25
    assert env.get("/summary")[1]["risk"] == 4 * 95 * 10 * 5

    assert env.release("other", "3.0.0", 28)[0] == 201
    e28 = {e["deployment_id"]: e for e in env.all_exposures()}["d1"]
    assert e28["accepted_until"] is None and e28["overdue"] is True
    assert env.get("/summary")[1]["risk"] == (3 + 4) * 95 * 10 * 5

    # SIGKILL durability check for acceptances
    pre_25 = env.all_exposures(as_of=25)
    pre_28 = env.all_exposures()
    pre_s25 = env.get("/summary?as_of=25")[1]
    env.c.close()
    stop_server(env.proc, sig=signal.SIGKILL)
    env.proc = start_server(port, data_dir)
    env.c = Client(port)
    assert env.all_exposures(as_of=25) == pre_25
    assert env.all_exposures() == pre_28
    assert env.get("/summary?as_of=25")[1] == pre_s25
    # Replayed acceptance after SIGKILL still returns 201
    st, b = env.accept("d1", "A1", 15, 10, token="tok-t1", key=k_reuse)
    assert st == 201 and b["acceptance"]["until"] == 15

    env.close()
    print("  [PASS] test_acceptances_and_section4")


# --------------------------------------------------------------------------- Test 2: Bitemporal `known` validation & story


def test_known_validation_and_story(env: Env) -> None:
    env.reset(
        [
            ("d1", "t1", 3, [0, 1, 2, 3, 4, 5, 6]),
            ("d2", "t2", 4, [0, 1, 2, 3, 4, 5, 6]),
        ]
    )
    assert env.advisory("A1", "libz", [{"introduced": "1.0.0", "fixed": "2.0.0"}], 2, sev=80, eco="wren")[0] == 201
    assert env.release("libz", "1.0.0", 3, eco="wren")[0] == 201
    assert env.release("mid", "1.0.0", 8, eco="wren", requires=[{"package": "libz", "range": {"introduced": "1.0.0", "fixed": "2.0.0"}}])[0] == 201
    assert env.release("top", "1.0.0", 10, eco="wren", requires=[{"package": "mid", "range": {"introduced": "1.0.0", "fixed": "2.0.0"}}])[0] == 201
    # Day 10 late scan at day 5 with [top, mid, libz]
    assert env.scan("d1", 5, [("wren", "top", "1.0.0"), ("wren", "mid", "1.0.0"), ("wren", "libz", "1.0.0")])[0] == 200
    # Day 12 late exploit of A1 with since=5
    assert env.exploited("A1", 12, since=5)[0] == 200
    # Day 14 acceptance on d1 until 20
    assert env.accept("d1", "A1", 20, 14, token="tok-t1")[0] == 201

    # Validation matrix
    # 1. `known` rejected on GET /deployments/{id}
    for q in ("?known=10", "?as_of=5&known=10", "?as_of=5&known=bad"):
        st, b = env.get(f"/deployments/d1{q}")
        assert_error(st, b, 422, "validation_failed", f"deployments{q}")
    # 404 still beats invalid query on GET /deployments/{id}
    st, b = env.get("/deployments/NOPE?as_of=5&known=10")
    assert_error(st, b, 404, "not_found", "deployments 404 beats known 422")

    # 2. `known` on GET /exposures and GET /summary
    for ep in ("/exposures", "/summary"):
        for q in (
            "?known=5",
            "?as_of=5&known=4",
            "?as_of=5&known=15",
            "?as_of=5&known=-1",
            "?as_of=5&known=abc",
            "?as_of=5&known=",
            "?as_of=5&known",
            "?as_of=5&known=10&known=10",
            "?as_of=5&known=05",
            "?as_of=5&known=+5",
            "?as_of=abc&known=bad",
        ):
            st, b = env.get(f"{ep}{q}")
            assert_error(st, b, 422, "validation_failed", f"{ep}{q}")

    # On GET /exposures, 404 unknown dep beats invalid as_of/known
    st, b = env.get("/exposures?deployment_id=NOPE&as_of=5&known=bad")
    assert_error(st, b, 404, "not_found", "exposures dep 404 beats known 422")
    st, b = env.get("/exposures?deployment_id=d2&as_of=5&known=bad", token="tok-t1")
    assert_error(st, b, 404, "not_found", "exposures other team 404 beats known 422")

    # as_of == highest & known == highest is valid and equals live!
    assert env.all_exposures(as_of=14, known=14) == env.all_exposures()
    assert env.get("/summary?as_of=14&known=14")[1] == env.get("/summary")[1]

    # Story verification on day as_of=5 across known=5, 9, 10, 11, 12, 14:
    # - known=5..9: late scan (arrived day 10) not known yet -> 0 exposures!
    for k in (5, 8, 9):
        assert env.all_exposures(as_of=5, known=k) == []
        assert env.get(f"/summary?as_of=5&known={k}")[1] == {
            "day": 5, "open_exposures": 0, "overdue": 0, "exploited_open": 0, "risk": 0,
        }
    # - known=10..11: late scan + day-10 top/mid releases known, exploit (day 12) NOT known!
    for k in (10, 11):
        exps = env.all_exposures(as_of=5, known=k)
        assert len(exps) == 1
        assert exps[0]["via"] == ["top"]
        assert exps[0]["exploited"] is False
        assert env.get(f"/summary?as_of=5&known={k}")[1]["risk"] == 3 * 80
    # - known=12..14: late exploit (since=5, arrived day 12) IS known!
    for k in (12, 14):
        exps = env.all_exposures(as_of=5, known=k)
        assert len(exps) == 1 and exps[0]["via"] == ["top"] and exps[0]["exploited"] is True
        assert env.get(f"/summary?as_of=5&known={k}")[1]["risk"] == 3 * 80 * 10

    # Verify min_known_day enforcement (ahead of S4.3 import setting it)
    conn = sqlite3.connect(os.path.join(env.data_dir, "exposure.db"))
    conn.execute("UPDATE meta SET min_known_day = 10 WHERE id = 1")
    conn.commit()
    conn.close()
    for ep in ("/exposures", "/summary"):
        st, b = env.get(f"{ep}?as_of=5&known=9")
        assert_error(st, b, 422, "validation_failed", f"min_known_day floor on {ep}")
        st, _ = env.get(f"{ep}?as_of=5&known=10")
        assert st == 200, f"known==min_known_day should succeed on {ep}"

    print("  [PASS] test_known_validation_and_story")


# --------------------------------------------------------------------------- Test 3: Randomized Bitemporal Brute-Force Oracle


class BitemporalOracle:
    """Completely independent from-scratch bitemporal oracle replaying ONLY seq <= max_seq."""

    def __init__(self, deployments: list[tuple[str, str, int, list[int]]]) -> None:
        self.deps: dict[str, str] = {d: t for d, t, _c, _w in deployments}
        self.init_state: dict[str, tuple[int, list[int]]] = {
            d: (cr, sorted(w)) for d, _t, cr, w in deployments
        }
        # Accepted event log: (seq, day, kind, payload)
        self.events: list[tuple[int, int, str, Any]] = []
        self.day_rise: list[tuple[int, int]] = []
        self.seq = 0
        self.highest_day = 0

    def record(self, day: int, kind: str, payload: Any) -> int:
        self.seq += 1
        if day > self.highest_day:
            self.highest_day = day
            self.day_rise.append((self.seq, day))
        self.events.append((self.seq, day, kind, payload))
        return self.seq

    def max_seq_for_known(self, known: int | None) -> int:
        if known is None:
            return self.seq
        for s, nd in self.day_rise:
            if nd > known:
                return s - 1
        return self.seq

    def query(
        self, as_of: int, known: int | None = None
    ) -> tuple[list[dict[str, Any]], dict[str, int]]:
        ms = self.max_seq_for_known(known)
        prefix = [e for e in self.events if e[0] <= ms]

        # Collect per-entity state from prefix ONLY
        dep_changes: dict[str, list[tuple[int, int, int]]] = {
            d: [(0, 0, self.init_state[d][0])] for d in self.deps
        }
        scans: dict[str, list[tuple[int, int, dict[tuple[str, str], tuple[str, str]]]]] = {
            d: [] for d in self.deps
        }
        req_map: dict[tuple[str, str, str], list[str]] = {}
        advs: dict[str, tuple[str, str]] = {}
        adv_revs: dict[str, list[tuple[int, int, str, list[dict[str, Any]], int]]] = {}
        adv_exploited: dict[str, int] = {}
        acceptances: list[tuple[str, str, int, int]] = []

        for seq, day, kind, p in prefix:
            if kind == "release":
                eco, pkg, ver, reqs = p
                if reqs:
                    req_map[(eco, pkg, parse_version(eco, ver).canon_key)] = [
                        r["package"] for r in reqs
                    ]
            elif kind == "adv":
                aid, eco, pkg, rngs, sev = p
                advs[aid] = (eco, pkg)
                adv_revs[aid] = [(day, seq, "publish", rngs, sev)]
            elif kind == "amend":
                aid, rngs, sev = p
                prev = adv_revs[aid][-1]
                adv_revs[aid].append(
                    (day, seq, "amend", rngs if rngs is not None else prev[3], sev if sev is not None else prev[4])
                )
            elif kind == "withdraw":
                aid = p
                prev = adv_revs[aid][-1]
                adv_revs[aid].append((day, seq, "withdraw", prev[3], prev[4]))
            elif kind == "exploit":
                aid, since = p
                adv_exploited[aid] = since if since is not None else day
            elif kind == "scan":
                dep, pkgs = p
                pmap = {(eco, pkg): (ver, parse_version(eco, ver).canon_key) for eco, pkg, ver in pkgs}
                scans[dep].append((day, seq, pmap))
            elif kind == "change":
                dep, crit = p
                dep_changes[dep].append((day, seq, crit))
            elif kind == "accept":
                dep, aid, until = p
                acceptances.append((dep, aid, day, until))

        acc_until_map: dict[tuple[str, str], int] = {}
        for dep, aid, fday, uday in acceptances:
            if fday <= as_of <= uday:
                prev_u = acc_until_map.get((dep, aid))
                if prev_u is None or uday > prev_u:
                    acc_until_map[(dep, aid)] = uday

        def _via(running: dict[tuple[str, str], tuple[str, str]]) -> dict[tuple[str, str], list[str]]:
            by_eco: dict[str, dict[str, str]] = {}
            for (eco, pkg), (_ver, ck) in running.items():
                by_eco.setdefault(eco, {})[pkg] = ck
            res: dict[tuple[str, str], list[str]] = {}
            for eco, pkgs in by_eco.items():
                edges: dict[str, list[str]] = {}
                reqd: set[str] = set()
                for pkg, ck in pkgs.items():
                    t = [n for n in req_map.get((eco, pkg, ck), []) if n != pkg and n in pkgs]
                    edges[pkg] = t
                    reqd.update(t)
                via: dict[str, set[str]] = {p: set() for p in pkgs}
                for top in pkgs:
                    if top in reqd:
                        continue
                    st = [top]
                    seen = {top}
                    while st:
                        u = st.pop()
                        via[u].add(top)
                        for v in edges[u]:
                            if v not in seen:
                                seen.add(v)
                                st.append(v)
                for pkg in pkgs:
                    res[(eco, pkg)] = sorted(via[pkg])
            return res

        exposures: list[dict[str, Any]] = []
        open_n = overdue_n = exploited_n = risk = 0

        for dep in sorted(self.deps):
            ch = [c for c in dep_changes[dep] if c[0] <= as_of]
            ch.sort(key=lambda x: (x[0], x[1]))
            crit = ch[-1][2]
            sc_le = [x for x in scans[dep] if x[0] <= as_of]
            sc_le.sort(key=lambda x: (x[0], x[1]))
            running = sc_le[-1][2] if sc_le else {}
            via_map = _via(running)

            for aid in sorted(advs):
                eco, pkg = advs[aid]
                revs_le = [r for r in adv_revs[aid] if r[0] <= as_of]
                if not revs_le:
                    continue
                revs_le.sort(key=lambda x: (x[0], x[1]))
                sev_at_d = revs_le[-1][4]

                ev_list: list[tuple[int, int, str, Any]] = []
                for sday, sseq, pmap in sc_le:
                    v = pmap.get((eco, pkg))
                    ev_list.append((sday, sseq, "scan", None if v is None else parse_version(eco, v[0])))
                for rday, rseq, rkind, rngs, _sev in revs_le:
                    if rkind == "withdraw":
                        ev_list.append((rday, rseq, "rev", None))
                    else:
                        pr = [
                            (
                                None if r["introduced"] is None else parse_version(eco, r["introduced"]),
                                None if r["fixed"] is None else parse_version(eco, r["fixed"]),
                            )
                            for r in rngs
                        ]
                        ev_list.append((rday, rseq, "rev", pr))
                ev_list.sort(key=lambda x: (x[0], x[1]))

                cur_v = None
                cur_r = None
                is_open = False
                opened_day = 0
                for ev_day, _ev_seq, etype, payload in ev_list:
                    if etype == "scan":
                        cur_v = payload
                    else:
                        cur_r = payload
                    now = cur_v is not None and cur_r is not None and version_in_ranges(eco, cur_v, cur_r)
                    if not is_open and now:
                        is_open = True
                        opened_day = ev_day
                    elif is_open and not now:
                        is_open = False

                if is_open:
                    fix_by = opened_day + sla_days_for_severity(sev_at_d)
                    exp_day = adv_exploited.get(aid)
                    is_exp = exp_day is not None and exp_day <= as_of
                    acc_u = acc_until_map.get((dep, aid))
                    is_ov = (as_of > fix_by) and (acc_u is None)
                    ver_str = running[(eco, pkg)][0]
                    exposures.append(
                        {
                            "deployment_id": dep,
                            "advisory_id": aid,
                            "ecosystem": eco,
                            "package": pkg,
                            "version": ver_str,
                            "via": via_map.get((eco, pkg), []),
                            "opened_day": opened_day,
                            "fix_by": fix_by,
                            "exploited": is_exp,
                            "overdue": is_ov,
                            "accepted_until": acc_u,
                        }
                    )
                    open_n += 1
                    if is_ov:
                        overdue_n += 1
                    if is_exp:
                        exploited_n += 1
                    if acc_u is None:
                        risk += crit * sev_at_d * (10 if is_exp else 1) * (5 if is_ov else 1)

        summary = {
            "day": as_of,
            "open_exposures": open_n,
            "overdue": overdue_n,
            "exploited_open": exploited_n,
            "risk": risk,
        }
        return exposures, summary


def test_bitemporal_differential_oracle(env: Env) -> None:
    rng = random.Random(2026122142)
    deps = [
        ("d1", "t1", 2, [0, 2, 4]),
        ("d2", "t1", 4, [1, 3, 5]),
        ("d3", "t2", 5, [0, 1, 2, 3, 4, 5, 6]),
        ("d4", "t2", 1, [6]),
    ]
    env.reset(deps)
    oracle = BitemporalOracle(deps)

    catalog = [
        ("plain", "liba", ["1.0.0", "1.1.0", "1.2.0", "2.0.0"]),
        ("plain", "app", ["1.0.0", "2.0.0"]),
        ("wren", "wlib", ["1.0.0-alpha.1", "1.0.0", "1.1.0", "2.0.0"]),
        ("heron", "hlib", ["1.0a1", "1.0", "1.1", "2.0"]),
        ("crane", "clib", ["1.0~rc1-1", "1.0-1", "1.1-1", "2.0-1"]),
    ]
    for eco, pkg, vers in catalog:
        for v in vers:
            reqs = (
                [{"package": "liba", "range": {"introduced": "1.0.0", "fixed": "2.0.0"}}]
                if (eco == "plain" and pkg == "app")
                else []
            )
            assert env.release(pkg, v, 0, eco=eco, requires=reqs)[0] == 201
            oracle.record(0, "release", (eco, pkg, v, reqs))

    def rand_ranges(vers: list[str]) -> list[dict[str, Any]]:
        i = rng.randrange(len(vers))
        j = rng.randrange(i + 1, len(vers) + 1)
        return [
            {
                "introduced": None if (i == 0 and rng.random() < 0.3) else vers[i],
                "fixed": None if j == len(vers) else vers[j],
            }
        ]

    cur_day = 0
    active_advs: list[tuple[str, str, str, list[str], int]] = []
    withdrawn_set: set[str] = set()
    exploited_set: set[str] = set()
    adv_counter = 0

    for _ in range(170):
        if rng.random() < 0.35:
            cur_day += rng.choice([1, 1, 2, 3])
        op = rng.choices(
            ["adv", "amend", "withdraw", "exploit", "scan", "late_scan", "change", "accept", "late_rel"],
            weights=[10, 14, 5, 8, 18, 22, 6, 14, 3],
        )[0]

        if op == "adv" and len(active_advs) < 14:
            adv_counter += 1
            aid = f"A{adv_counter}"
            eco, pkg, vers = rng.choice(catalog)
            rngs = rand_ranges(vers)
            sev = rng.choice([25, 50, 75, 95])
            assert env.advisory(aid, pkg, rngs, cur_day, sev=sev, eco=eco)[0] == 201
            oracle.record(cur_day, "adv", (aid, eco, pkg, rngs, sev))
            active_advs.append((aid, eco, pkg, vers, cur_day))
        elif op == "amend":
            cands = [a for a in active_advs if a[0] not in withdrawn_set]
            if not cands:
                continue
            aid, _eco, _pkg, vers, _pday = rng.choice(cands)
            mode = rng.choice(["both", "ranges", "sev"])
            nr = rand_ranges(vers) if mode in ("both", "ranges") else None
            ns = rng.choice([20, 55, 80, 95]) if mode in ("both", "sev") else None
            kw: dict[str, Any] = {}
            if nr is not None:
                kw["ranges"] = nr
            if ns is not None:
                kw["severity"] = ns
            assert env.amend(aid, cur_day, **kw)[0] == 200
            oracle.record(cur_day, "amend", (aid, nr, ns))
        elif op == "withdraw":
            cands = [a for a in active_advs if a[0] not in withdrawn_set]
            if not cands:
                continue
            aid, *_ = rng.choice(cands)
            assert env.withdraw(aid, cur_day)[0] == 200
            oracle.record(cur_day, "withdraw", aid)
            withdrawn_set.add(aid)
        elif op == "exploit":
            cands = [a for a in active_advs if a[0] not in withdrawn_set and a[0] not in exploited_set]
            if not cands:
                continue
            aid, _e, _p, _v, pday = rng.choice(cands)
            if rng.random() < 0.7 and pday <= cur_day:
                since = rng.randint(pday, cur_day)
                assert env.exploited(aid, cur_day, since=since)[0] == 200
                oracle.record(cur_day, "exploit", (aid, since))
            else:
                assert env.exploited(aid, cur_day)[0] == 200
                oracle.record(cur_day, "exploit", (aid, None))
            exploited_set.add(aid)
        elif op in ("scan", "late_scan"):
            dep = rng.choice([d[0] for d in deps])
            sday = max(0, cur_day - rng.randint(0, 14)) if (op == "late_scan" and cur_day > 0) else cur_day
            chosen = []
            for eco, pkg, vers in catalog:
                if rng.random() < 0.6:
                    chosen.append((eco, pkg, rng.choice(vers)))
            assert env.scan(dep, sday, chosen)[0] == 200
            oracle.record(sday, "scan", (dep, chosen))
        elif op == "change":
            dep = rng.choice([d[0] for d in deps])
            crit = rng.randint(1, 5)
            assert env.change(dep, cur_day, criticality=crit)[0] == 200
            oracle.record(cur_day, "change", (dep, crit))
        elif op == "accept":
            live_exps = env.all_exposures()
            if not live_exps:
                continue
            pick = rng.choice(live_exps)
            until = cur_day + rng.choice([0, 2, 5, 12, 30])
            st, _ = env.accept(pick["deployment_id"], pick["advisory_id"], until, cur_day, token="ops")
            assert st == 201
            oracle.record(cur_day, "accept", (pick["deployment_id"], pick["advisory_id"], until))
        elif op == "late_rel":
            # Add a new release with `requires` later in time to exercise release seq cutoff
            ver = f"3.{cur_day}.{rng.randint(0, 99)}"
            reqs = [{"package": "liba", "range": {"introduced": "1.0.0", "fixed": "2.0.0"}}]
            st, _ = env.release("app", ver, cur_day, eco="plain", requires=reqs)
            if st == 201:
                oracle.record(cur_day, "release", ("plain", "app", ver, reqs))
                catalog[1][2].append(ver)

    hi = oracle.highest_day
    # Sample ~60 (as_of, known) pairs across the full triangle + key day_rise boundaries!
    rise_days = sorted({0, hi} | {nd for _s, nd in oracle.day_rise})
    pairs: set[tuple[int, int]] = set()
    for d in rise_days[:: max(1, len(rise_days) // 12)]:
        for k in rise_days[:: max(1, len(rise_days) // 12)]:
            if d <= k:
                pairs.add((d, k))
    for _ in range(30):
        d = rng.randint(0, hi)
        k = rng.randint(d, hi)
        pairs.add((d, k))

    checked = 0
    for as_of, known in sorted(pairs):
        exp_exps, exp_sum = oracle.query(as_of, known)
        # Exercise pagination (limit=3) with known!
        got_exps = env.all_exposures(as_of=as_of, known=known, limit=3)
        assert got_exps == exp_exps, (
            f"Exposures mismatch at (as_of={as_of}, known={known}):\nGOT: {got_exps}\nEXP: {exp_exps}"
        )
        st, got_sum = env.get(f"/summary?as_of={as_of}&known={known}")
        assert st == 200 and got_sum == exp_sum, (
            f"Summary mismatch at (as_of={as_of}, known={known}):\nGOT: {got_sum}\nEXP: {exp_sum}"
        )
        # Also verify team scoping with known!
        got_t1 = env.all_exposures(as_of=as_of, known=known, token="tok-t1", limit=2)
        exp_t1 = [e for e in exp_exps if e["deployment_id"] in ("d1", "d2")]
        assert got_t1 == exp_t1, f"Team t1 mismatch at ({as_of}, {known})"
        checked += 1

    print(f"  [PASS] test_bitemporal_differential_oracle (verified {checked} (as_of, known) pairs + pagination + team scoping)")


# --------------------------------------------------------------------------- Test 4: Stage-4 Planner


def test_stage4_planner(env: Env) -> None:
    # --- 4a: Rule 4 ignores accepted-today exposures ---
    env.reset(
        [
            ("d1", "t1", 5, [0, 1, 2, 3, 4, 5, 6]),
            ("d2", "t1", 3, [0, 1, 2, 3, 4, 5, 6]),
        ]
    )
    assert env.release("libz", "1.0.0", 0)[0] == 201
    assert env.release("libz", "2.0.0", 0)[0] == 201
    assert env.advisory("A1", "libz", [{"introduced": "1.0.0", "fixed": "2.0.0"}], 0, sev=95)[0] == 201
    assert env.scan("d1", 0, [("libz", "1.0.0")])[0] == 200
    assert env.scan("d2", 0, [("libz", "1.0.0")])[0] == 200

    # Accept BOTH d1 and d2 until day 30 (well past next window day 1)
    assert env.accept("d1", "A1", 30, 0)[0] == 201
    assert env.accept("d2", "A1", 30, 0)[0] == 201
    # Plan on day 0 with slots=10 -> MUST return [] because all exposures are long-accepted!
    st, pl = env.plan(0, 10)
    assert st == 201 and pl["plan"]["upgrades"] == [], f"long-accepted patched: {pl}"

    # --- 4b: Negative-net-risk Rule-4 contrast (unaccepted vs accepted) ---
    env.reset([("d1", "t1", 5, [0, 1, 2, 3, 4, 5, 6])])
    assert env.release("libz", "1.0.0", 0)[0] == 201
    assert env.release("libz", "2.0.0", 0)[0] == 201
    # A1 low sev on 1.0.0; A2 critical sev on 2.0.0 -> upgrading 1.0.0 -> 2.0.0 has negative net score!
    assert env.advisory("A1", "libz", [{"introduced": "1.0.0", "fixed": "2.0.0"}], 0, sev=10)[0] == 201
    assert env.advisory("A2", "libz", [{"introduced": "2.0.0", "fixed": None}], 0, sev=100)[0] == 201
    assert env.scan("d1", 0, [("libz", "1.0.0")])[0] == 200
    # Unaccepted A1 -> Rule 4 REQUIRES taking the upgrade when slots=1!
    st, pl0 = env.plan(0, 1)
    assert st == 201 and len(pl0["plan"]["upgrades"]) == 1
    # Now accept A1 (expiring soon, until=0, gap=1 -> or until=2 with gap=7) -> Rule 4 MUST NOT force negative move!
    env.reset([("d1", "t1", 5, [0])])  # window only on day 0, 7, 14 -> gap = 7
    assert env.release("libz", "1.0.0", 0)[0] == 201
    assert env.release("libz", "2.0.0", 0)[0] == 201
    assert env.advisory("A1", "libz", [{"introduced": "1.0.0", "fixed": "2.0.0"}], 0, sev=10)[0] == 201
    assert env.advisory("A2", "libz", [{"introduced": "2.0.0", "fixed": None}], 0, sev=100)[0] == 201
    assert env.scan("d1", 0, [("libz", "1.0.0")])[0] == 200
    assert env.accept("d1", "A1", 2, 0)[0] == 201  # expires before day 7, but net score is deeply negative!
    st, pl0 = env.plan(0, 1)
    assert st == 201 and pl0["plan"]["upgrades"] == [], f"Phase 2 forced negative upgrade for accepted A1: {pl0}"

    # --- 4c: Expiring acceptance vs long acceptance + pre-accepted newly-opened exposure ---
    # d1 has window only on day 0, 7, 14 (gap=7) and A1 accepted until day 1 (5 uncovered high-risk days: 2..6!).
    # d2 has window daily (gap=1) and A1 accepted until day 30 (0 uncovered days).
    # d3 has unaccepted low-sev A3 (sev 15, gap=1).
    env.reset(
        [
            ("d1", "t1", 5, [0]),
            ("d2", "t1", 5, [0, 1, 2, 3, 4, 5, 6]),
            ("d3", "t1", 1, [0, 1, 2, 3, 4, 5, 6]),
        ]
    )
    assert env.release("libz", "1.0.0", 0)[0] == 201
    assert env.release("libz", "2.0.0", 0)[0] == 201
    assert env.advisory("A1", "libz", [{"introduced": "1.0.0", "fixed": "2.0.0"}], 0, sev=95)[0] == 201
    assert env.advisory("A3", "libz", [{"introduced": "1.0.0", "fixed": "2.0.0"}], 0, sev=15)[0] == 201
    assert env.scan("d1", 0, [("libz", "1.0.0")])[0] == 200
    assert env.scan("d2", 0, [("libz", "1.0.0")])[0] == 200
    assert env.scan("d3", 0, [("libz", "1.0.0")])[0] == 200
    assert env.accept("d1", "A1", 1, 0)[0] == 201
    assert env.accept("d1", "A3", 30, 0)[0] == 201
    assert env.accept("d2", "A1", 30, 0)[0] == 201
    assert env.accept("d2", "A3", 30, 0)[0] == 201
    assert env.accept("d3", "A1", 30, 0)[0] == 201
    # With slots=1, d1's expiring acceptance (5 days * 5 * 95 = 2375) beats d3 (1 day * 1 * 15 = 15)!
    st, pl = env.plan(0, 1)
    assert st == 201 and len(pl["plan"]["upgrades"]) == 1
    assert pl["plan"]["upgrades"][0]["deployment_id"] == "d1", f"expected d1 over d3: {pl}"

    # --- 4d: Pre-accepted newly-opened exposure incurs 0 penalty ---
    env.reset([("d1", "t1", 5, [0, 1, 2, 3, 4, 5, 6])])
    for v in ("1.0.0", "2.0.0", "3.0.0"):
        assert env.release("libz", v, 0)[0] == 201
    # A2 covers 2.0.0 (sev 100); d1 runs 2.0.0 on day 0 and accepts A2 until day 50!
    assert env.advisory("A2", "libz", [{"introduced": "2.0.0", "fixed": "3.0.0"}], 0, sev=100)[0] == 201
    assert env.scan("d1", 0, [("libz", "2.0.0")])[0] == 200
    assert env.accept("d1", "A2", 50, 0)[0] == 201
    # Later d1 rolls back to 1.0.0 on day 1; A1 covers 1.0.0 (sev 50), A3 covers 3.0.0 (sev 90 unaccepted).
    assert env.advisory("A1", "libz", [{"introduced": "1.0.0", "fixed": "2.0.0"}], 1, sev=50)[0] == 201
    assert env.advisory("A3", "libz", [{"introduced": "3.0.0", "fixed": None}], 1, sev=90)[0] == 201
    assert env.scan("d1", 1, [("libz", "1.0.0")])[0] == 200
    # Upgrading to 2.0.0 reopens PRE-ACCEPTED A2 (weight 0!), whereas 3.0.0 opens unaccepted A3 (sev 90)!
    st, pl = env.plan(1, 1)
    assert st == 201 and pl["plan"]["upgrades"] == [
        {"deployment_id": "d1", "ecosystem": "plain", "package": "libz", "version": "2.0.0"}
    ], f"expected 2.0.0 (pre-accepted A2): {pl}"

    # --- 4e: Failed upgrade (team doesn't execute plan -> replanned next window) ---
    # Team did NOT scan 2.0.0 on day 1; on day 2 planner plans d1 -> 2.0.0 again!
    st, pl2 = env.plan(2, 1)
    assert st == 201 and pl2["plan"]["upgrades"] == [
        {"deployment_id": "d1", "ecosystem": "plain", "package": "libz", "version": "2.0.0"}
    ], f"failed upgrade not replanned: {pl2}"

    # --- 4e2: Rule 3 requires + yanks + freezes + shared slots with acceptances ---
    env.reset(
        [
            ("d1", "t1", 5, [0, 1, 2, 3, 4, 5, 6]),
            ("d2", "t1", 4, [0, 1, 2, 3, 4, 5, 6]),
            ("d3", "t1", 5, [0, 1, 2, 3, 4, 5, 6]),
        ]
    )
    assert env.release("libz", "1.0.0", 0, eco="wren")[0] == 201
    assert env.release("libz", "2.0.0", 0, eco="wren")[0] == 201
    assert env.release("libz", "2.1.0", 0, eco="wren")[0] == 201
    assert env.yank("libz", "2.0.0", 0, eco="wren")[0] == 200  # 2.0.0 yanked -> must pick 2.1.0!
    assert env.release(
        "app",
        "1.0.0",
        0,
        eco="wren",
        requires=[{"package": "libz", "range": {"introduced": "1.0.0", "fixed": "2.0.0"}}],
    )[0] == 201
    assert env.release(
        "app",
        "2.0.0",
        0,
        eco="wren",
        requires=[{"package": "libz", "range": {"introduced": "2.0.0", "fixed": "3.0.0"}}],
    )[0] == 201
    assert env.advisory(
        "A1", "libz", [{"introduced": "1.0.0", "fixed": "2.0.0"}], 0, sev=90, eco="wren"
    )[0] == 201
    for d in ("d1", "d2", "d3"):
        assert env.scan(d, 0, [("wren", "app", "1.0.0"), ("wren", "libz", "1.0.0")])[0] == 200
    # d2 has long acceptance; d3 is frozen on day 0
    assert env.accept("d2", "A1", 30, 0)[0] == 201
    assert env.freeze("d3", 0, 5, 0)[0] == 201
    # Plan on day 0 with slots=2: must upgrade d1 (app->2.0.0, libz->2.1.0), skip yanked 2.0.0,
    # skip long-accepted d2, and skip frozen d3!
    st, pl_r3 = env.plan(0, 2)
    assert st == 201 and pl_r3["plan"]["upgrades"] == [
        {"deployment_id": "d1", "ecosystem": "wren", "package": "app", "version": "2.0.0"},
        {"deployment_id": "d1", "ecosystem": "wren", "package": "libz", "version": "2.1.0"},
    ], f"unexpected Rule-3/yank/freeze/acceptance plan: {pl_r3}"

    # --- 4f: Quarter-loss benchmark vs Stage-4 starting policy ---
    # 10 deployments: 5 weekly (window [0], frozen days 1..13 -> gap=14!) with expiring acceptance (until day 1),
    # and 5 daily (window [0..6], gap=1) with unaccepted medium-severity exposures.
    # Slots = 5 per day!
    # Starting policy leaves accepted-today exposures off the list on day 0 -> patches the 5 daily low-crit
    # deployments and lets the 5 high-crit weekly deployments burn unaccepted for 12 days (days 2..13)!
    # Our Stage-4 planner sees the 12-day uncovered burn on the frozen high-crit deployments and patches them
    # on day 0, then patches the 5 daily deployments on day 1 -> MASSIVELY lower quarter loss!
    bench_deps = (
        [(f"hi{i}", "t1", 5, [0]) for i in range(5)]
        + [(f"lo{i}", "t2", 2, [0, 1, 2, 3, 4, 5, 6]) for i in range(5)]
    )

    def run_quarter(use_starting_policy: bool) -> int:
        env.reset(bench_deps)
        assert env.release("libz", "1.0.0", 0)[0] == 201
        assert env.release("libz", "2.0.0", 0)[0] == 201
        assert env.advisory("A1", "libz", [{"introduced": "1.0.0", "fixed": "2.0.0"}], 0, sev=95)[0] == 201
        assert env.advisory("A2", "libz", [{"introduced": "1.0.0", "fixed": "2.0.0"}], 0, sev=50)[0] == 201
        for d, *_ in bench_deps:
            assert env.scan(d, 0, [("libz", "1.0.0")])[0] == 200
        for i in range(5):
            # Freeze hi{i} for days 1..13, accept A1 & A2 until day 1
            assert env.freeze(f"hi{i}", 1, 13, 0)[0] == 201
            assert env.accept(f"hi{i}", "A1", 1, 0)[0] == 201
            assert env.accept(f"hi{i}", "A2", 1, 0)[0] == 201
            # Accept A1 on lo{i} long-term (until 30), leave A2 (sev 50) unaccepted
            assert env.accept(f"lo{i}", "A1", 30, 0)[0] == 201

        total_loss = 0
        for day in range(14):
            if use_starting_policy:
                # Stage-4 starting policy: list open exposures NOT accepted on `day` on eligible deps
                exps = env.all_exposures()
                unacc = [e for e in exps if e["accepted_until"] is None]
                elig = {d for d, _t, _c, w in bench_deps if (day % 7) in w and not (d.startswith("hi") and 1 <= day <= 13)}
                cands = [e for e in unacc if e["deployment_id"] in elig]
                # Rank by today weight desc, then dep_id, adv_id
                crit_m = {d: c for d, _t, c, _w in bench_deps}
                sev_m = {"A1": 95, "A2": 50}
                cands.sort(
                    key=lambda e: (
                        -(crit_m[e["deployment_id"]] * sev_m[e["advisory_id"]] * (5 if e["overdue"] else 1)),
                        e["deployment_id"],
                        e["advisory_id"],
                    )
                )
                chosen_deps: list[str] = []
                for e in cands:
                    if e["deployment_id"] not in chosen_deps:
                        chosen_deps.append(e["deployment_id"])
                        if len(chosen_deps) == 5:
                            break
                upgrades = [{"deployment_id": d, "package": "libz", "version": "2.0.0"} for d in chosen_deps]
                # Advance day in server even when starting policy didn't call POST /plans
                if not upgrades and day > 0:
                    assert env.release("tick", f"1.{day}.0", day)[0] == 201
            else:
                st, pl = env.plan(day, 5)
                assert st == 201
                upgrades = pl["plan"]["upgrades"]

            for u in upgrades:
                assert env.scan(u["deployment_id"], day, [("libz", u["version"])])[0] == 200
            sm = env.get("/summary")[1]
            assert sm["day"] == day
            total_loss += sm["risk"]
        return total_loss

    loss_ours = run_quarter(use_starting_policy=False)
    loss_start = run_quarter(use_starting_policy=True)
    assert loss_ours < loss_start, (
        f"Stage-4 planner should beat starting policy: ours={loss_ours}, start={loss_start}"
    )

    print(f"  [PASS] test_stage4_planner (quarter loss ours={loss_ours} vs starting_policy={loss_start})")


# --------------------------------------------------------------------------- Test 5: Max-scale latency


def test_max_scale_latency(env: Env) -> None:
    deps = [
        (f"d{i:03d}", f"t{i % 20:02d}", (i % 5) + 1, [0, 1, 2, 3, 4, 5, 6])
        for i in range(300)
    ]
    env.reset(deps)
    env.c.close()
    err = stop_server(env.proc)
    assert "Traceback" not in err

    conn = sqlite3.connect(os.path.join(env.data_dir, "exposure.db"))
    conn.execute("PRAGMA synchronous = OFF")
    conn.execute("BEGIN")
    seq = 0
    ecos = ("plain", "wren", "heron", "crane")
    rel_rows = []
    for p_idx in range(100):
        eco = ecos[p_idx % 4]
        pkg = f"pkg-{p_idx:03d}"
        for v_idx in range(30):
            seq += 1
            ver = f"1.{v_idx}.0" if eco != "crane" else f"1.{v_idx}-1"
            ck = parse_version(eco, ver).canon_key
            rel_rows.append((eco, pkg, ck, ver, 0, seq, None, None, "[]"))
    conn.executemany(
        "INSERT INTO releases (ecosystem, package, canon_key, version, day, seq, yanked_day, yanked_seq, requires_json) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        rel_rows,
    )

    adv_rows = []
    rev_rows = []
    for a_idx in range(600):
        seq += 1
        p_idx = a_idx % 100
        eco = ecos[p_idx % 4]
        pkg = f"pkg-{p_idx:03d}"
        aid = f"ADV-{a_idx:04d}"
        hi_v = f"1.{15 + (a_idx % 10)}.0" if eco != "crane" else f"1.{15 + (a_idx % 10)}-1"
        rng_json = json.dumps([{"introduced": None, "fixed": hi_v}], separators=(",", ":"))
        sev = [30, 50, 75, 95][a_idx % 4]
        withdrawn = 2 if (a_idx % 20 == 0) else None
        adv_rows.append((aid, eco, pkg, rng_json, sev, 200, 1, seq, None, None, None, None, withdrawn))
        rev_rows.append((aid, "publish", 1, seq, rng_json, sev))
        if withdrawn is not None:
            seq += 1
            rev_rows.append((aid, "withdraw", 2, seq, rng_json, sev))
    conn.executemany(
        "INSERT INTO advisories (advisory_id, ecosystem, package, ranges_json, severity, likelihood, "
        "published_day, published_seq, exploited_day, exploited_seq, exploited_req_day, amended_day, withdrawn_day) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        adv_rows,
    )
    conn.executemany(
        "INSERT INTO advisory_revisions (advisory_id, kind, day, seq, ranges_json, severity) "
        "VALUES (?, ?, ?, ?, ?, ?)",
        rev_rows,
    )
    conn.execute("INSERT INTO day_rise (seq, new_day) VALUES (?, 1)", (3001,))
    conn.execute("INSERT INTO day_rise (seq, new_day) VALUES (?, 2)", (3003,))

    dp_rows = []
    scan_rows = []
    exp_rows = []
    log_rows = []
    acc_rows = []
    seq_day_10_start = seq + 1
    for d_idx in range(300):
        dep_id = f"d{d_idx:03d}"
        pkgs_5 = []
        pkgs_15 = []
        for k in range(30):
            p_idx = (d_idx * 7 + k) % 100
            eco = ecos[p_idx % 4]
            pkg = f"pkg-{p_idx:03d}"
            v5 = "1.5.0" if eco != "crane" else "1.5-1"
            v15 = "1.10.0" if eco != "crane" else "1.10-1"
            ck5 = parse_version(eco, v5).canon_key
            ck15 = parse_version(eco, v15).canon_key
            pkgs_5.append([eco, pkg, v5, ck5])
            pkgs_15.append([eco, pkg, v15, ck15])
            dp_rows.append((dep_id, eco, pkg, v15, ck15))
        pkgs_5.sort(key=lambda x: (x[0], x[1]))
        pkgs_15.sort(key=lambda x: (x[0], x[1]))
        seq += 1
        s5 = seq
        scan_rows.append((dep_id, 5, s5, json.dumps(pkgs_5, separators=(",", ":"))))
        seq += 1
        s15 = seq
        scan_rows.append((dep_id, 15, s15, json.dumps(pkgs_15, separators=(",", ":"))))
        for k in range(30):
            p_idx = (d_idx * 7 + k) % 100
            eco = ecos[p_idx % 4]
            pkg = f"pkg-{p_idx:03d}"
            for rep in range(6):
                a_idx = p_idx + rep * 100
                if a_idx % 20 == 0:
                    continue  # withdrawn
                aid = f"ADV-{a_idx:04d}"
                exp_rows.append((dep_id, aid, eco, pkg, 5, s5))
                log_rows.append((dep_id, aid, eco, pkg, 5, s5, None, None))
                if (d_idx + rep) % 3 == 0:
                    acc_rows.append((dep_id, aid, 10, 40 if rep % 2 == 0 else 16, s15))

    conn.execute("INSERT INTO day_rise (seq, new_day) VALUES (?, 5)", (seq_day_10_start,))
    conn.execute("INSERT INTO day_rise (seq, new_day) VALUES (?, 15)", (seq_day_10_start + 1,))
    conn.executemany(
        "INSERT INTO deployment_packages (deployment_id, ecosystem, package, version, canon_key) "
        "VALUES (?, ?, ?, ?, ?)",
        dp_rows,
    )
    conn.executemany(
        "INSERT INTO deployment_scans (deployment_id, day, seq, packages_json) VALUES (?, ?, ?, ?)",
        scan_rows,
    )
    conn.execute("UPDATE deployments SET last_scan_day = 15")
    conn.executemany(
        "INSERT INTO exposures (deployment_id, advisory_id, ecosystem, package, opened_day, opened_seq) "
        "VALUES (?, ?, ?, ?, ?, ?)",
        exp_rows,
    )
    conn.executemany(
        "INSERT INTO exposure_log (deployment_id, advisory_id, ecosystem, package, opened_day, opened_seq, closed_day, closed_seq) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        log_rows,
    )
    conn.executemany(
        "INSERT INTO acceptances (deployment_id, advisory_id, from_day, until_day, seq) "
        "VALUES (?, ?, ?, ?, ?)",
        acc_rows,
    )
    conn.execute("UPDATE meta SET highest_accepted_day = 15, next_seq = ? WHERE id = 1", (seq,))
    conn.commit()
    conn.close()

    env.proc = start_server(env.port, env.data_dir)
    env.c = Client(env.port)

    # Send 20 late scans on day 18 (dated day 8) so known=14 has 20 dirty deployments!
    assert env.release("tick", "1.0.0", 18)[0] == 201
    for i in range(20):
        dep_id = f"d{i:03d}"
        pkgs = [
            (ecos[(i * 7 + k) % 100 % 4], f"pkg-{(i * 7 + k) % 100:03d}", "1.28.0" if ecos[(i * 7 + k) % 100 % 4] != "crane" else "1.28-1")
            for k in range(30)
        ]
        assert env.scan(dep_id, 8, pkgs)[0] == 200

    # Measure POST /plans at max scale with acceptances & withdrawn advisories
    st, pl = env.plan(18, 50)
    assert st == 201 and len(pl["plan"]["upgrades"]) > 0
    plan_ms = env.c.last_ms
    assert plan_ms < LATENCY_BUDGET_MS, f"POST /plans too slow: {plan_ms:.1f}ms"

    # Measure GET /exposures?as_of=10&known=15&limit=500 (20 dirty deployments!)
    st, _ = env.get("/exposures?as_of=10&known=15&limit=500")
    assert st == 200
    exp_known_ms = env.c.last_ms
    assert exp_known_ms < LATENCY_BUDGET_MS, f"GET /exposures?as_of&known too slow: {exp_known_ms:.1f}ms"

    # Measure GET /summary?as_of=10&known=15 (20 dirty deployments + 280 clean!)
    st, _ = env.get("/summary?as_of=10&known=15")
    assert st == 200
    sum_known_ms = env.c.last_ms
    assert sum_known_ms < LATENCY_BUDGET_MS, f"GET /summary?as_of&known too slow: {sum_known_ms:.1f}ms"

    # Measure GET /summary live (with 17k acceptances!)
    st, _ = env.get("/summary")
    assert st == 200
    sum_live_ms = env.c.last_ms
    assert sum_live_ms < LATENCY_BUDGET_MS, f"GET /summary live too slow: {sum_live_ms:.1f}ms"

    print(
        f"  [PASS] test_max_scale_latency "
        f"(plan={plan_ms:.1f}ms, exp_known={exp_known_ms:.1f}ms, "
        f"sum_known={sum_known_ms:.1f}ms, sum_live={sum_live_ms:.1f}ms)"
    )


def main() -> None:
    print("Running Stage 4 S4.2 clean-state offline check suite...")
    with tempfile.TemporaryDirectory(prefix="s4_2_check_") as tmpdir:
        test_acceptances_and_section4(find_free_port(), os.path.join(tmpdir, "acc"))

        env = Env(
            find_free_port(),
            os.path.join(tmpdir, "main"),
            [("d1", "t1", 3, [0, 1, 2, 3, 4, 5, 6])],
        )
        try:
            test_known_validation_and_story(env)
            test_bitemporal_differential_oracle(env)
            test_stage4_planner(env)
            test_max_scale_latency(env)
        finally:
            env.close()

    print("ALL S4.2 CHECKS PASSED!")


if __name__ == "__main__":
    main()

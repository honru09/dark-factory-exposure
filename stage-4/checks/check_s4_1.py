#!/usr/bin/env python3
"""Clean-state, offline verification suite for Stage 4, sub-stage S4.1.

Covers:
1. Advisory amendments & withdrawals lifecycle, fields, and `409 withdrawn`
2. Strict §4 check order & §12 idempotency (and monotonic `seq` / `day_rise`)
3. Late exploits (`since` validation, precedence, `as_of` before/at/after `since`)
4. Late scans (14-day window boundary, >14d replay, same-day `seq` order,
   `opened_day` shift/split/merge, withdrawal interaction, `last_scan_day`)
5. Dynamic Rule-5 `fix_by` across severity amendments (live vs `as_of`, int64+ `opened_day`)
6. Planner consistency with withdrawn/amended advisories & dynamic `fix_by`
7. Randomized brute-force `(day, seq)` differential oracle vs API
8. Max-scale latency (<1s for late scan, amendment, withdrawal, reads)
9. SIGKILL crash-restart durability

Run offline:
    unshare -rn sh -c 'ip link set lo up && python3 -S stage-4/checks/check_s4_1.py'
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
        raw_body: bytes | None = None,
    ) -> tuple[int, Any]:
        headers: dict[str, str] = {}
        if token is not None:
            headers["Authorization"] = f"Bearer {token}"
        if idem_key is not None:
            headers["Idempotency-Key"] = idem_key
        body = raw_body
        if payload is not None:
            headers["Content-Type"] = "application/json"
            body = json.dumps(payload).encode("utf-8")
        elif raw_body is not None:
            headers["Content-Type"] = "application/json"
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
        f"{ctx}: expected error code {code}, got {body}"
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
        self,
        aid: str,
        day: int,
        *,
        ranges: Any = ...,
        severity: Any = ...,
        key: str | None = None,
    ) -> tuple[int, Any]:
        b: dict[str, Any] = {"day": day}
        if ranges is not ...:
            b["ranges"] = ranges
        if severity is not ...:
            b["severity"] = severity
        return self.post(f"/advisories/{aid}/amendments", b, "feed", key=key)

    def withdraw(self, aid: str, day: int, key: str | None = None) -> tuple[int, Any]:
        return self.post(f"/advisories/{aid}/withdrawal", {"day": day}, "feed", key=key)

    def exploited(
        self, aid: str, day: int, since: Any = ..., key: str | None = None
    ) -> tuple[int, Any]:
        b: dict[str, Any] = {"day": day}
        if since is not ...:
            b["since"] = since
        return self.post(f"/advisories/{aid}/exploited", b, "feed", key=key)

    def scan(
        self,
        dep: str,
        day: int,
        pkgs: list[tuple[str, str] | tuple[str, str, str]],
        key: str | None = None,
    ) -> tuple[int, Any]:
        items = []
        for p in pkgs:
            if len(p) == 2:
                items.append({"package": p[0], "version": p[1]})
            else:
                items.append({"ecosystem": p[0], "package": p[1], "version": p[2]})
        return self.post(
            f"/deployments/{dep}/scans", {"day": day, "packages": items}, "scan", key=key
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

    def all_exposures(
        self, as_of: int | None = None, token: str = "ops", limit: int = 500
    ) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        after: str | None = None
        while True:
            qs = [f"limit={limit}"]
            if as_of is not None:
                qs.append(f"as_of={as_of}")
            if after is not None:
                qs.append(f"after={after}")
            st, b = self.get(f"/exposures?{'&'.join(qs)}", token=token)
            assert st == 200, f"GET /exposures failed: {st} {b}"
            out.extend(b["exposures"])
            if not b["has_more"]:
                break
            last = b["exposures"][-1]
            after = f"{last['deployment_id']}/{last['advisory_id']}"
        return out


# --------------------------------------------------------------------------- Test 1: Amendments, withdrawals, §4 & §12


def test_amendments_withdrawals_and_section4(env: Env) -> None:
    env.reset(
        [
            ("d1", "t1", 3, [0, 1, 2, 3, 4, 5, 6]),
            ("d2", "t1", 4, [0, 1, 2, 3, 4, 5, 6]),
        ]
    )
    for ver in ("1.0.0", "1.1.0", "1.2.0", "1.3.0", "2.0.0"):
        st, _ = env.release("libz", ver, 0)
        assert st == 201
    for ver in ("1.0.0-alpha.1", "1.0.0", "2.0.0"):
        st, _ = env.release("wlib", ver, 0, eco="wren")
        assert st == 201

    st, _ = env.scan("d1", 1, [("libz", "1.0.0"), ("wren", "wlib", "1.0.0-alpha.1")])
    assert st == 200
    st, _ = env.scan("d2", 1, [("libz", "1.2.0")])
    assert st == 200

    # Publish A1 covering [1.0.0, 1.2.0) sev 50 (SLA 90)
    st, b = env.advisory(
        "A1", "libz", [{"introduced": "1.0.0", "fixed": "1.2.0"}], 2, sev=50
    )
    assert st == 201
    adv = b["advisory"]
    assert adv["amended_day"] is None and adv["withdrawn_day"] is None
    assert adv["severity"] == 50

    st, b = env.get("/advisories/A1")
    assert st == 200 and b["advisory"]["amended_day"] is None and b["advisory"]["withdrawn_day"] is None

    # Publish wren advisory A2
    st, _ = env.advisory(
        "A2", "wlib", [{"introduced": "1.0.0-alpha.1", "fixed": "1.0.0"}], 2, sev=70, eco="wren"
    )
    assert st == 201

    # Initially d1 exposed to A1 (opened 2, fix_by 92), d2 NOT exposed to A1
    exps = env.all_exposures()
    by_pair = {(e["deployment_id"], e["advisory_id"]): e for e in exps}
    assert ("d1", "A1") in by_pair and ("d2", "A1") not in by_pair
    assert by_pair[("d1", "A1")]["opened_day"] == 2
    assert by_pair[("d1", "A1")]["fix_by"] == 92
    assert by_pair[("d1", "A1")]["accepted_until"] is None

    # §4 check order on amendments: 401 -> 403 -> 404 -> 422 -> idem -> 409 stale_time -> 409 withdrawn
    st, b = env.c.request("POST", "/advisories/NOPE/amendments", {}, token="bad", idem_key="x")
    assert_error(st, b, 401, "unauthenticated", "amend 401")
    st, b = env.c.request("POST", "/advisories/NOPE/amendments", {}, token="ops", idem_key="x")
    assert_error(st, b, 403, "forbidden", "amend 403")
    st, b = env.c.request("POST", "/advisories/NOPE/amendments", {"bad": 1}, token="feed")
    assert_error(st, b, 404, "not_found", "amend 404 beats 422 missing idem/bad body")

    # 422 validation checks (do not consume idem key)
    reuse_k = "amend-v-key"
    st, b = env.c.request("POST", "/advisories/A1/amendments", {"day": 5}, token="feed", idem_key=reuse_k)
    assert_error(st, b, 422, "validation_failed", "amend missing ranges and severity")
    st, b = env.c.request(
        "POST", "/advisories/A1/amendments", {"day": 5, "severity": 80, "extra": 1}, token="feed", idem_key=reuse_k
    )
    assert_error(st, b, 422, "validation_failed", "amend extra field")
    st, b = env.c.request(
        "POST", "/advisories/A1/amendments", {"day": 5, "severity": True}, token="feed", idem_key=reuse_k
    )
    assert_error(st, b, 422, "validation_failed", "amend bool severity")
    st, b = env.c.request(
        "POST", "/advisories/A1/amendments", {"day": 5, "ranges": []}, token="feed", idem_key=reuse_k
    )
    assert_error(st, b, 422, "validation_failed", "amend empty ranges")
    # Invalid version for plain ecosystem (wren prerelease rejected on plain A1)
    st, b = env.c.request(
        "POST",
        "/advisories/A1/amendments",
        {"day": 5, "ranges": [{"introduced": "1.0.0-alpha.1", "fixed": "1.2.0"}]},
        token="feed",
        idem_key=reuse_k,
    )
    assert_error(st, b, 422, "validation_failed", "amend wrong ecosystem version")

    # Amend A1 on day 5: widen ranges to [1.0.0, 1.3.0) and raise severity to 85 (SLA 30)
    # Using the SAME key `reuse_k` proves prior 422s did not consume it!
    st, b = env.amend(
        "A1",
        5,
        ranges=[{"introduced": "1.0.0", "fixed": "1.3.0"}],
        severity=85,
        key=reuse_k,
    )
    assert st == 200, f"amend failed: {st} {b}"
    assert b["advisory"]["amended_day"] == 5
    assert b["advisory"]["severity"] == 85
    assert b["advisory"]["withdrawn_day"] is None

    # Replay amend -> identical 200
    st2, b2 = env.amend(
        "A1",
        5,
        ranges=[{"introduced": "1.0.0", "fixed": "1.3.0"}],
        severity=85,
        key=reuse_k,
    )
    assert st2 == 200 and b2 == b
    # Same key different body -> 409 idempotency_key_reuse
    st3, b3 = env.amend("A1", 5, severity=90, key=reuse_k)
    assert_error(st3, b3, 409, "idempotency_key_reuse", "amend key reuse")

    # d1 stayed open (opened_day STILL 2!), d2 newly opened on day 5!
    # Both now have severity 85 -> SLA 30 -> d1 fix_by=32, d2 fix_by=35
    by_pair = {(e["deployment_id"], e["advisory_id"]): e for e in env.all_exposures()}
    assert by_pair[("d1", "A1")]["opened_day"] == 2
    assert by_pair[("d1", "A1")]["fix_by"] == 32
    assert by_pair[("d2", "A1")]["opened_day"] == 5
    assert by_pair[("d2", "A1")]["fix_by"] == 35

    # Amend A1 ranges only on day 8: narrow to [1.1.0, 1.3.0) -> closes d1, keeps d2 open!
    st, b = env.amend("A1", 8, ranges=[{"introduced": "1.1.0", "fixed": "1.3.0"}])
    assert st == 200 and b["advisory"]["amended_day"] == 8 and b["advisory"]["severity"] == 85
    by_pair = {(e["deployment_id"], e["advisory_id"]): e for e in env.all_exposures()}
    assert ("d1", "A1") not in by_pair
    assert by_pair[("d2", "A1")]["opened_day"] == 5 and by_pair[("d2", "A1")]["fix_by"] == 35

    # Check as_of=4 (before first amendment): d1 open with sev=50 -> fix_by=92, d2 not open
    by_pair_4 = {(e["deployment_id"], e["advisory_id"]): e for e in env.all_exposures(as_of=4)}
    assert by_pair_4[("d1", "A1")]["opened_day"] == 2
    assert by_pair_4[("d1", "A1")]["fix_by"] == 92
    assert ("d2", "A1") not in by_pair_4

    # Check as_of=7 (after first amend, before second): both d1 and d2 open with sev=85
    by_pair_7 = {(e["deployment_id"], e["advisory_id"]): e for e in env.all_exposures(as_of=7)}
    assert by_pair_7[("d1", "A1")]["fix_by"] == 32
    assert by_pair_7[("d2", "A1")]["fix_by"] == 35

    # Flag A1 exploited on day 9 before withdrawing
    st, b = env.exploited("A1", 9)
    assert st == 200 and b["advisory"]["exploited_day"] == 9

    # Withdrawal §4 checks
    st, b = env.c.request("POST", "/advisories/NOPE/withdrawal", {"bad": 1}, token="feed")
    assert_error(st, b, 404, "not_found", "withdraw 404 beats 422")
    st, b = env.c.request("POST", "/advisories/A1/withdrawal", {"day": 10, "extra": 1}, token="feed", idem_key="w-bad")
    assert_error(st, b, 422, "validation_failed", "withdraw extra key")

    # Withdraw A1 on day 10
    wkey = "withdraw-a1"
    st, b = env.withdraw("A1", 10, key=wkey)
    assert st == 200
    adv = b["advisory"]
    assert adv["withdrawn_day"] == 10
    assert adv["amended_day"] == 8
    assert adv["exploited_day"] == 9
    assert adv["severity"] == 85
    assert adv["ranges"] == [{"introduced": "1.1.0", "fixed": "1.3.0"}]

    # Live exposure for A1 is now closed!
    by_pair_10 = {(e["deployment_id"], e["advisory_id"]): e for e in env.all_exposures()}
    assert ("d2", "A1") not in by_pair_10
    # Historical as_of=9 still shows d2 exposed to A1!
    by_pair_9 = {(e["deployment_id"], e["advisory_id"]): e for e in env.all_exposures(as_of=9)}
    assert ("d2", "A1") in by_pair_9 and by_pair_9[("d2", "A1")]["exploited"] is True

    # Amending, withdrawing, or flagging withdrawn A1 -> 409 withdrawn
    # Check §4 precedence: 422 beats 409 withdrawn; 409 stale_time beats 409 withdrawn
    st, b = env.c.request("POST", "/advisories/A1/amendments", {"day": 10}, token="feed", idem_key="w-422")
    assert_error(st, b, 422, "validation_failed", "422 beats 409 withdrawn")
    st, b = env.amend("A1", 9, severity=90, key="w-stale")
    assert_error(st, b, 409, "stale_time", "409 stale_time beats 409 withdrawn")
    # Replay recorded stale_time
    st2, b2 = env.amend("A1", 9, severity=90, key="w-stale")
    assert_error(st2, b2, 409, "stale_time", "replay stale_time on amend")

    st, b = env.amend("A1", 11, severity=90, key="w-amend-409")
    assert_error(st, b, 409, "withdrawn", "amend withdrawn -> 409 withdrawn")
    st, b = env.withdraw("A1", 11, key="w-again-409")
    assert_error(st, b, 409, "withdrawn", "re-withdraw -> 409 withdrawn")
    st, b = env.exploited("A1", 11, key="w-exp-409")
    assert_error(st, b, 409, "withdrawn", "flag withdrawn -> 409 withdrawn")

    # Note: none of those 409s at day 11 should have advanced highest_accepted_day!
    # Verify by reading GET /summary -> day must still be 10!
    st, sm = env.get("/summary")
    assert st == 200 and sm["day"] == 10, f"409s advanced day! {sm}"

    # New scan on day 10 matching withdrawn A1's old range must NOT open exposure!
    st, _ = env.scan("d1", 10, [("libz", "1.2.0")])
    assert st == 200
    assert ("d1", "A1") not in {(e["deployment_id"], e["advisory_id"]) for e in env.all_exposures()}

    # Planner consistency: withdraw A2? First verify planner ignores withdrawn A1 when planning!
    # Publish A3 covering libz [1.2.0, 1.3.0) so upgrading d1 from 1.2.0 -> 1.3.0 closes A3.
    # Also publish A4 on libz [1.3.0, 2.0.0) and withdraw A4: planner should still freely pick 1.3.0!
    st, _ = env.advisory("A3", "libz", [{"introduced": "1.2.0", "fixed": "1.3.0"}], 11, sev=95)
    assert st == 201
    st, _ = env.advisory("A4", "libz", [{"introduced": "1.3.0", "fixed": "2.0.0"}], 11, sev=99)
    assert st == 201
    st, _ = env.withdraw("A4", 11)
    assert st == 200
    st, pl = env.post("/plans", {"day": 11, "slots": 5}, "ops")
    assert st == 201
    ups = {(u["deployment_id"], u["package"]): u["version"] for u in pl["plan"]["upgrades"]}
    assert ("d1", "libz") in ups and ups[("d1", "libz")] in ("1.3.0", "2.0.0")

    print("  [PASS] test_amendments_withdrawals_and_section4")


# --------------------------------------------------------------------------- Test 2: Late exploits


def test_late_exploits(env: Env) -> None:
    env.reset([("d1", "t1", 3, [0, 1, 2, 3, 4, 5, 6])])
    assert env.release("libz", "1.0.0", 0)[0] == 201
    assert env.scan("d1", 5, [("libz", "1.0.0")])[0] == 200
    assert env.advisory("A1", "libz", [{"introduced": "1.0.0", "fixed": None}], 10, sev=80)[0] == 201
    assert env.advisory("A2", "libz", [{"introduced": "1.0.0", "fixed": None}], 10, sev=60)[0] == 201
    assert env.advisory("A3", "libz", [{"introduced": "1.0.0", "fixed": None}], 10, sev=40)[0] == 201

    # Validation errors on `since` -> 422
    for bad_since in (-1, 31, None, True, "15", 15.5, []):
        st, b = env.exploited("A1", 30, since=bad_since)
        assert_error(st, b, 422, "validation_failed", f"bad since={bad_since!r}")

    # `since < published_day` -> 409 before_publication
    st, b = env.exploited("A1", 30, since=9)
    assert_error(st, b, 409, "before_publication", "since < published_day")
    # highest_accepted_day still 10
    assert env.get("/summary")[1]["day"] == 10

    # `since == published_day` succeeds!
    st, b = env.exploited("A1", 30, since=10)
    assert st == 200 and b["advisory"]["exploited_day"] == 10

    # Precedence: withdrawn > already_exploited > before_publication
    # 1. A1 is already exploited; calling with since=5 (< published_day=10) -> 409 already_exploited!
    st, b = env.exploited("A1", 30, since=5)
    assert_error(st, b, 409, "already_exploited", "already_exploited beats before_publication")

    # 2. Withdraw A1, then call exploited with since=5 -> 409 withdrawn!
    assert env.withdraw("A1", 30)[0] == 200
    st, b = env.exploited("A1", 30, since=5)
    assert_error(st, b, 409, "withdrawn", "withdrawn beats already_exploited and before_publication")

    # 3. Flag A2 on day 30 with since=24
    st, b = env.exploited("A2", 30, since=24)
    assert st == 200 and b["advisory"]["exploited_day"] == 24

    # Check as_of before/at/after since=24!
    # A2 opened day 10, sev 60 -> SLA 90 -> fix_by 100 (not overdue on days 23..30)
    # A3 opened day 10, sev 40 -> SLA 90 -> fix_by 100 (not exploited)
    # A1 opened day 10, sev 80 -> SLA 30 -> fix_by 40, exploited since 10, withdrawn day 30
    for check_day, exp_a2 in ((23, False), (24, True), (29, True), (30, True)):
        exps = {e["advisory_id"]: e for e in env.all_exposures(as_of=check_day)}
        assert exps["A2"]["exploited"] is exp_a2, f"day {check_day}: {exps['A2']}"
        sm = env.get(f"/summary?as_of={check_day}")[1]
        # On days 23..29, A1 is still open (withdrawn day 30); on day 30, A1 is closed.
        if check_day < 30:
            expected_risk = 3 * (80 * 10 + 60 * (10 if exp_a2 else 1) + 40)
            expected_exp = 1 + (1 if exp_a2 else 0)
        else:
            expected_risk = 3 * (60 * 10 + 40)
            expected_exp = 1
        assert sm["risk"] == expected_risk, f"day {check_day}: got {sm}, exp risk {expected_risk}"
        assert sm["exploited_open"] == expected_exp, f"day {check_day}: got {sm}"

    # Verify SQLite stores exploited_seq and exploited_req_day
    conn = sqlite3.connect(os.path.join(env.data_dir, "exposure.db"))
    row = conn.execute(
        "SELECT exploited_day, exploited_seq, exploited_req_day FROM advisories WHERE advisory_id = 'A2'"
    ).fetchone()
    conn.close()
    assert row is not None and row[0] == 24 and row[1] > 0 and row[2] == 30, f"bad row: {row}"

    print("  [PASS] test_late_exploits")


# --------------------------------------------------------------------------- Test 3: Late scans


def test_late_scans(env: Env) -> None:
    env.reset(
        [
            ("d1", "t1", 2, [0, 1, 2, 3, 4, 5, 6]),
            ("d2", "t1", 3, [0, 1, 2, 3, 4, 5, 6]),
            ("d3", "t1", 4, [0, 1, 2, 3, 4, 5, 6]),
        ]
    )
    for ver in ("1.0.0", "1.5.0", "2.0.0"):
        assert env.release("libz", ver, 0)[0] == 201

    # Record a scan on day 2 with known key to test >14d replay later
    early_key = "early-d1-scan"
    st, early_resp = env.scan("d1", 2, [("libz", "2.0.0")], key=early_key)
    assert st == 200

    # Publish A1 on day 5 covering [1.0.0, 2.0.0) sev 80 (SLA 30)
    assert env.advisory("A1", "libz", [{"introduced": "1.0.0", "fixed": "2.0.0"}], 5, sev=80)[0] == 201

    # --- Case 1: Shift opened_day earlier ---
    # d1 scans 1.0.0 on day 12 -> opens day 12
    assert env.scan("d1", 12, [("libz", "1.0.0")])[0] == 200
    # Advance highest_accepted_day to 20 via a release
    assert env.release("other", "1.0.0", 20)[0] == 201

    # 14-day window boundary at highest=20: day 5 is 409 stale_time, day 6 is accepted!
    st, b = env.scan("d1", 5, [("libz", "1.0.0")])
    assert_error(st, b, 409, "stale_time", "late scan 15d ago -> stale_time")
    # Replay of day-2 scan (>14d old!) STILL returns 200!
    st, b = env.scan("d1", 2, [("libz", "2.0.0")], key=early_key)
    assert st == 200 and b == early_resp

    # Late scan on day 6 (20 - 14 = 6, exact boundary!) -> shifts d1's opened_day from 12 to 6!
    st, b = env.scan("d1", 6, [("libz", "1.0.0")])
    assert st == 200
    # Live deployment still has last_scan_day=12 (highest scan day for d1)
    assert b["deployment"]["last_scan_day"] == 12
    exps = {e["deployment_id"]: e for e in env.all_exposures()}
    assert exps["d1"]["opened_day"] == 6 and exps["d1"]["fix_by"] == 36

    # --- Case 2: Split continuous exposure into closed + reopened ---
    # Late scan on day 9 reporting safe 2.0.0 splits [6, inf) into [6, 9) and [12, inf)!
    st, b = env.scan("d1", 9, [("libz", "2.0.0")])
    assert st == 200
    assert b["deployment"]["last_scan_day"] == 12
    assert b["deployment"]["packages"] == [{"ecosystem": "plain", "package": "libz", "version": "1.0.0"}]
    # Live opened_day is now 12!
    assert {e["deployment_id"]: e for e in env.all_exposures()}["d1"]["opened_day"] == 12
    # as_of=8 -> open with opened_day=6; as_of=9..11 -> closed; as_of=12 -> open with opened_day=12
    assert {e["deployment_id"]: e for e in env.all_exposures(as_of=8)}["d1"]["opened_day"] == 6
    assert "d1" not in {e["deployment_id"] for e in env.all_exposures(as_of=9)}
    assert "d1" not in {e["deployment_id"] for e in env.all_exposures(as_of=11)}
    assert {e["deployment_id"]: e for e in env.all_exposures(as_of=12)}["d1"]["opened_day"] == 12

    # --- Case 3: Merge two exposures across an amendment ---
    # Publish A2 on day 20 covering [1.0.0, 2.0.0)
    assert env.advisory("A2", "libz", [{"introduced": "1.0.0", "fixed": "2.0.0"}], 20, sev=75)[0] == 201
    assert env.scan("d2", 21, [("libz", "1.0.0")])[0] == 200  # opens A2 at day 21
    assert env.amend("A2", 25, ranges=[{"introduced": "1.5.0", "fixed": "2.0.0"}])[0] == 200  # closes d2 at 25
    assert env.scan("d2", 28, [("libz", "1.5.0")])[0] == 200  # reopens A2 at 28
    assert {e["advisory_id"]: e for e in env.all_exposures() if e["deployment_id"] == "d2"}["A2"]["opened_day"] == 28
    # Late scan on day 23 reporting 1.5.0 bridges the amendment -> merges into single interval opened_day=21!
    st, _ = env.scan("d2", 23, [("libz", "1.5.0")])
    assert st == 200
    assert {e["advisory_id"]: e for e in env.all_exposures() if e["deployment_id"] == "d2"}["A2"]["opened_day"] == 21
    assert {e["advisory_id"]: e for e in env.all_exposures(as_of=25) if e["deployment_id"] == "d2"}["A2"]["opened_day"] == 21

    # --- Case 4: Same-day late scan orders by seq + late scan before withdrawal ---
    assert env.advisory("A3", "libz", [{"introduced": "1.0.0", "fixed": "2.0.0"}], 28, sev=90)[0] == 201
    assert env.withdraw("A3", 32)[0] == 200
    # d3 had NO scans yet; highest_accepted_day=32. Late scan for d3 at day 29 -> 1.0.0
    st, b = env.scan("d3", 29, [("libz", "1.0.0")])
    assert st == 200
    assert b["deployment"]["last_scan_day"] == 29
    assert b["deployment"]["packages"] == [{"ecosystem": "plain", "package": "libz", "version": "1.0.0"}]
    # Live (day 32): A3 is withdrawn, so d3 NOT exposed to A3; highest_accepted_day is still 32!
    assert env.get("/summary")[1]["day"] == 32
    assert ("d3", "A3") not in {(e["deployment_id"], e["advisory_id"]) for e in env.all_exposures()}
    # as_of=31 (before withdrawal): d3 IS exposed to A3 with opened_day=29!
    assert ("d3", "A3") in {(e["deployment_id"], e["advisory_id"]) for e in env.all_exposures(as_of=31)}

    # Same-day second late scan for d3 at day 29 -> 2.0.0 (higher seq!) supersedes first day-29 scan!
    st, b = env.scan("d3", 29, [("libz", "2.0.0")])
    assert st == 200
    assert b["deployment"]["last_scan_day"] == 29
    assert b["deployment"]["packages"] == [{"ecosystem": "plain", "package": "libz", "version": "2.0.0"}]
    # Exposure opened at (29, seq1) and closed at (29, seq2) -> NOT open at end of day 29 or 31!
    assert ("d3", "A3") not in {(e["deployment_id"], e["advisory_id"]) for e in env.all_exposures(as_of=29)}
    assert ("d3", "A3") not in {(e["deployment_id"], e["advisory_id"]) for e in env.all_exposures(as_of=31)}
    # GET /deployments/d3?as_of=29 returns 2.0.0 (higher seq)
    st, dep29 = env.get("/deployments/d3?as_of=29")
    assert st == 200 and dep29["deployment"]["packages"][0]["version"] == "2.0.0"

    # --- Case 5: Late scan referencing releases published after scan.day resolves full `via` ---
    env.reset([("d1", "t1", 3, [0, 1, 2, 3, 4, 5, 6])])
    assert env.advisory(
        "A1", "libz", [{"introduced": "1.0.0", "fixed": "2.0.0"}], 2, sev=80, eco="wren"
    )[0] == 201
    assert env.release("libz", "1.0.0", 3, eco="wren")[0] == 201
    assert env.release(
        "mid",
        "1.0.0",
        8,
        eco="wren",
        requires=[{"package": "libz", "range": {"introduced": "1.0.0", "fixed": "2.0.0"}}],
    )[0] == 201
    assert env.release(
        "top",
        "1.0.0",
        10,
        eco="wren",
        requires=[{"package": "mid", "range": {"introduced": "1.0.0", "fixed": "2.0.0"}}],
    )[0] == 201
    # Day 10 late scan at day=5 with [top, mid, libz]
    st, _ = env.scan(
        "d1",
        5,
        [("wren", "top", "1.0.0"), ("wren", "mid", "1.0.0"), ("wren", "libz", "1.0.0")],
    )
    assert st == 200
    for d in (5, 6, 7, 8, 9, 10):
        exps_d = env.all_exposures(as_of=d)
        assert len(exps_d) == 1 and exps_d[0]["via"] == ["top"], (
            f"wrong via at as_of={d}: {exps_d}"
        )
    exps_live = env.all_exposures()
    assert len(exps_live) == 1 and exps_live[0]["via"] == ["top"], f"wrong live via: {exps_live}"

    print("  [PASS] test_late_scans")


# --------------------------------------------------------------------------- Test 4: Dynamic fix_by & int64+


def test_dynamic_fix_by_and_int64_overflow(env: Env) -> None:
    env.reset([("d1", "t1", 5, [0, 1, 2, 3, 4, 5, 6])])
    assert env.release("libz", "1.0.0", 0)[0] == 201
    assert env.scan("d1", 10, [("libz", "1.0.0")])[0] == 200
    assert env.advisory("A1", "libz", [{"introduced": "1.0.0", "fixed": None}], 10, sev=30)[0] == 201

    # Opened day 10:
    # Day 10: sev 30 -> SLA 180 -> fix_by 190
    # Day 20: amend sev 95 -> SLA 7 -> fix_by 17 -> OVERDUE on day 20! (20 > 17)
    # Day 25: amend sev 75 -> SLA 30 -> fix_by 40 -> NOT overdue on day 25! (25 <= 40)
    assert env.amend("A1", 20, severity=95)[0] == 200
    assert env.amend("A1", 25, severity=75)[0] == 200

    # Verify as_of=19 (sev 30, fix_by 190, not overdue)
    e19 = env.all_exposures(as_of=19)[0]
    assert e19["fix_by"] == 190 and e19["overdue"] is False
    s19 = env.get("/summary?as_of=19")[1]
    assert s19["overdue"] == 0 and s19["risk"] == 5 * 30

    # Verify as_of=20 (sev 95, fix_by 17, OVERDUE!)
    e20 = env.all_exposures(as_of=20)[0]
    assert e20["fix_by"] == 17 and e20["overdue"] is True
    s20 = env.get("/summary?as_of=20")[1]
    assert s20["overdue"] == 1 and s20["risk"] == 5 * 95 * 5

    # Verify live day 25 (sev 75, fix_by 40, not overdue)
    e25 = env.all_exposures()[0]
    assert e25["fix_by"] == 40 and e25["overdue"] is False
    s25 = env.get("/summary")[1]
    assert s25["overdue"] == 0 and s25["risk"] == 5 * 75

    # Int64+ exact arithmetic test: opened_day = MAX_INT64 - 2
    env.reset([("d1", "t1", 4, [0, 1, 2, 3, 4, 5, 6])])
    big_day = MAX_INT64 - 2
    assert env.release("libz", "1.0.0", big_day)[0] == 201
    assert env.scan("d1", big_day, [("libz", "1.0.0")])[0] == 200
    assert env.advisory("A1", "libz", [{"introduced": "1.0.0", "fixed": None}], big_day, sev=30)[0] == 201
    # Amend sev to 95 at MAX_INT64
    assert env.amend("A1", MAX_INT64, severity=95)[0] == 200

    e_live = env.all_exposures()[0]
    assert e_live["fix_by"] == big_day + 7  # exceeds MAX_INT64!
    assert e_live["overdue"] is False
    s_live = env.get("/summary")[1]
    assert s_live["overdue"] == 0 and s_live["risk"] == 4 * 95

    e_prev = env.all_exposures(as_of=big_day)[0]
    assert e_prev["fix_by"] == big_day + 180  # exceeds MAX_INT64!
    assert e_prev["overdue"] is False
    s_prev = env.get(f"/summary?as_of={big_day}")[1]
    assert s_prev["overdue"] == 0 and s_prev["risk"] == 4 * 30

    print("  [PASS] test_dynamic_fix_by_and_int64_overflow")


# --------------------------------------------------------------------------- Test 5: Randomized Brute-Force Oracle


class BruteForceOracle:
    """Completely independent from-scratch (day, seq) event-stream oracle."""

    def __init__(self, deployments: list[tuple[str, str, int, list[int]]]) -> None:
        self.deps: dict[str, str] = {d: t for d, t, _c, _w in deployments}
        self.dep_changes: dict[str, list[tuple[int, int, int, list[int]]]] = {
            d: [(0, 0, cr, sorted(w))] for d, _t, cr, w in deployments
        }
        self.scans: dict[str, list[tuple[int, int, dict[tuple[str, str], tuple[str, str]]]]] = {
            d: [] for d, _t, _c, _w in deployments
        }
        self.releases: list[tuple[int, int, str, str, str, list[str]]] = []
        self.advs: dict[str, tuple[str, str, int]] = {}  # adv_id -> (eco, pkg, pub_day)
        self.adv_revs: dict[str, list[tuple[int, int, str, list[dict[str, Any]], int]]] = {}
        self.adv_exploited: dict[str, int] = {}
        self.seq = 0
        self.highest_day = 0

    def _next_seq(self, day: int) -> int:
        self.seq += 1
        if day > self.highest_day:
            self.highest_day = day
        return self.seq

    def on_release(self, eco: str, pkg: str, ver: str, day: int, reqs: list[dict[str, Any]]) -> None:
        s = self._next_seq(day)
        ck = parse_version(eco, ver).canon_key
        self.releases.append((day, s, eco, pkg, ck, [r["package"] for r in reqs]))

    def on_advisory(self, aid: str, eco: str, pkg: str, ranges: list[dict[str, Any]], sev: int, day: int) -> None:
        s = self._next_seq(day)
        self.advs[aid] = (eco, pkg, day)
        self.adv_revs[aid] = [(day, s, "publish", ranges, sev)]

    def on_amend(self, aid: str, ranges: list[dict[str, Any]] | None, sev: int | None, day: int) -> None:
        s = self._next_seq(day)
        prev = self.adv_revs[aid][-1]
        nr = ranges if ranges is not None else prev[3]
        ns = sev if sev is not None else prev[4]
        self.adv_revs[aid].append((day, s, "amend", nr, ns))

    def on_withdraw(self, aid: str, day: int) -> None:
        s = self._next_seq(day)
        prev = self.adv_revs[aid][-1]
        self.adv_revs[aid].append((day, s, "withdraw", prev[3], prev[4]))

    def on_exploited(self, aid: str, day: int, since: int | None) -> None:
        self._next_seq(day)
        self.adv_exploited[aid] = since if since is not None else day

    def on_scan(self, dep: str, day: int, pkgs: list[tuple[str, str, str]]) -> None:
        s = self._next_seq(day)
        pmap = {(eco, pkg): (ver, parse_version(eco, ver).canon_key) for eco, pkg, ver in pkgs}
        self.scans[dep].append((day, s, pmap))

    def on_change(self, dep: str, day: int, crit: int | None, wins: list[int] | None) -> None:
        s = self._next_seq(day)
        prev = self.dep_changes[dep][-1]
        nc = crit if crit is not None else prev[2]
        nw = sorted(wins) if wins is not None else prev[3]
        self.dep_changes[dep].append((day, s, nc, nw))

    def _compute_via(
        self, running: dict[tuple[str, str], tuple[str, str]], as_of: int
    ) -> dict[tuple[str, str], list[str]]:
        req_map: dict[tuple[str, str, str], list[str]] = {}
        for _rday, _s, eco, pkg, ck, names in self.releases:
            if names:
                req_map[(eco, pkg, ck)] = names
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

    def expected_deployment(self, dep: str, as_of: int) -> dict[str, Any]:
        ch = [c for c in self.dep_changes[dep] if c[0] <= as_of]
        ch.sort(key=lambda x: (x[0], x[1]))
        _, _, crit, wins = ch[-1]
        sc = [x for x in self.scans[dep] if x[0] <= as_of]
        sc.sort(key=lambda x: (x[0], x[1]))
        if not sc:
            return {
                "deployment_id": dep,
                "team_id": self.deps[dep],
                "criticality": crit,
                "windows": wins,
                "packages": [],
                "last_scan_day": None,
            }
        last_day, _seq, pmap = sc[-1]
        pkgs = [
            {"ecosystem": eco, "package": pkg, "version": ver}
            for (eco, pkg), (ver, _ck) in sorted(pmap.items())
        ]
        return {
            "deployment_id": dep,
            "team_id": self.deps[dep],
            "criticality": crit,
            "windows": wins,
            "packages": pkgs,
            "last_scan_day": last_day,
        }

    def expected_exposures_and_summary(
        self, as_of: int
    ) -> tuple[list[dict[str, Any]], dict[str, int]]:
        exposures: list[dict[str, Any]] = []
        open_n = overdue_n = exploited_n = risk = 0

        for dep in sorted(self.deps):
            dep_info = self.expected_deployment(dep, as_of)
            crit = dep_info["criticality"]
            sc_le = [x for x in self.scans[dep] if x[0] <= as_of]
            sc_le.sort(key=lambda x: (x[0], x[1]))
            running = sc_le[-1][2] if sc_le else {}
            via_map = self._compute_via(running, as_of)

            for aid in sorted(self.advs):
                eco, pkg, _pday = self.advs[aid]
                revs_le = [r for r in self.adv_revs[aid] if r[0] <= as_of]
                if not revs_le:
                    continue
                revs_le.sort(key=lambda x: (x[0], x[1]))
                sev_at_d = revs_le[-1][4]

                events: list[tuple[int, int, str, Any]] = []
                for sday, sseq, pmap in sc_le:
                    v = pmap.get((eco, pkg))
                    events.append((sday, sseq, "scan", None if v is None else parse_version(eco, v[0])))
                for rday, rseq, kind, rngs, _sev in revs_le:
                    if kind == "withdraw":
                        events.append((rday, rseq, "rev", None))
                    else:
                        parsed_r = [
                            (
                                None if r["introduced"] is None else parse_version(eco, r["introduced"]),
                                None if r["fixed"] is None else parse_version(eco, r["fixed"]),
                            )
                            for r in rngs
                        ]
                        events.append((rday, rseq, "rev", parsed_r))
                events.sort(key=lambda x: (x[0], x[1]))

                cur_v = None
                cur_r = None
                is_open = False
                opened_day = 0
                for ev_day, _ev_seq, etype, payload in events:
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
                    exp_day = self.adv_exploited.get(aid)
                    is_exp = exp_day is not None and exp_day <= as_of
                    is_ov = as_of > fix_by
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
                            "accepted_until": None,
                        }
                    )
                    open_n += 1
                    if is_ov:
                        overdue_n += 1
                    if is_exp:
                        exploited_n += 1
                    risk += crit * sev_at_d * (10 if is_exp else 1) * (5 if is_ov else 1)

        summary = {
            "day": as_of,
            "open_exposures": open_n,
            "overdue": overdue_n,
            "exploited_open": exploited_n,
            "risk": risk,
        }
        return exposures, summary


def test_randomized_differential_oracle(env: Env) -> None:
    rng = random.Random(20261221)
    deps = [
        ("d1", "t1", 2, [0, 2, 4]),
        ("d2", "t1", 4, [1, 3, 5]),
        ("d3", "t2", 5, [0, 1, 2, 3, 4, 5, 6]),
        ("d4", "t2", 1, [6]),
    ]
    env.reset(deps)
    oracle = BruteForceOracle(deps)

    catalog: list[tuple[str, str, list[str]]] = [
        ("plain", "liba", ["1.0.0", "1.1.0", "1.2.0", "2.0.0"]),
        ("plain", "app", ["1.0.0", "2.0.0"]),
        ("wren", "wlib", ["1.0.0-alpha.1", "1.0.0", "1.1.0", "2.0.0"]),
        ("heron", "hlib", ["1.0a1", "1.0", "1.1", "2.0"]),
        ("crane", "clib", ["1.0~rc1-1", "1.0-1", "1.1-1", "2.0-1"]),
    ]
    # Publish initial releases on day 0 (with app requiring liba)
    for eco, pkg, vers in catalog:
        for v in vers:
            reqs = (
                [{"package": "liba", "range": {"introduced": "1.0.0", "fixed": "2.0.0"}}]
                if (eco == "plain" and pkg == "app")
                else []
            )
            st, _ = env.release(pkg, v, 0, eco=eco, requires=reqs)
            assert st == 201
            oracle.on_release(eco, pkg, v, 0, reqs)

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
    active_advs: list[tuple[str, str, str, list[str], int]] = []  # (aid, eco, pkg, vers, pub_day)
    withdrawn_set: set[str] = set()
    exploited_set: set[str] = set()
    adv_counter = 0

    for step in range(180):
        if rng.random() < 0.35:
            cur_day += rng.choice([1, 1, 2, 3])
        op = rng.choices(
            ["adv", "amend", "withdraw", "exploit", "scan", "late_scan", "change"],
            weights=[12, 18, 6, 8, 22, 26, 8],
        )[0]

        if op == "adv" and len(active_advs) < 16:
            adv_counter += 1
            aid = f"A{adv_counter}"
            eco, pkg, vers = rng.choice(catalog)
            rngs = rand_ranges(vers)
            sev = rng.choice([20, 45, 75, 95])
            st, _ = env.advisory(aid, pkg, rngs, cur_day, sev=sev, eco=eco)
            assert st == 201
            oracle.on_advisory(aid, eco, pkg, rngs, sev, cur_day)
            active_advs.append((aid, eco, pkg, vers, cur_day))
        elif op == "amend":
            cands = [a for a in active_advs if a[0] not in withdrawn_set]
            if not cands:
                continue
            aid, eco, pkg, vers, _pday = rng.choice(cands)
            mode = rng.choice(["both", "ranges", "sev"])
            new_r = rand_ranges(vers) if mode in ("both", "ranges") else None
            new_s = rng.choice([15, 50, 80, 92]) if mode in ("both", "sev") else None
            kwargs: dict[str, Any] = {}
            if new_r is not None:
                kwargs["ranges"] = new_r
            if new_s is not None:
                kwargs["severity"] = new_s
            st, _ = env.amend(aid, cur_day, **kwargs)
            assert st == 200
            oracle.on_amend(aid, new_r, new_s, cur_day)
        elif op == "withdraw":
            cands = [a for a in active_advs if a[0] not in withdrawn_set]
            if not cands:
                continue
            aid, *_ = rng.choice(cands)
            st, _ = env.withdraw(aid, cur_day)
            assert st == 200
            oracle.on_withdraw(aid, cur_day)
            withdrawn_set.add(aid)
        elif op == "exploit":
            cands = [
                a for a in active_advs if a[0] not in withdrawn_set and a[0] not in exploited_set
            ]
            if not cands:
                continue
            aid, _eco, _pkg, _vers, pday = rng.choice(cands)
            if rng.random() < 0.65 and pday <= cur_day:
                since = rng.randint(pday, cur_day)
                st, _ = env.exploited(aid, cur_day, since=since)
                assert st == 200
                oracle.on_exploited(aid, cur_day, since)
            else:
                st, _ = env.exploited(aid, cur_day)
                assert st == 200
                oracle.on_exploited(aid, cur_day, None)
            exploited_set.add(aid)
        elif op in ("scan", "late_scan"):
            dep = rng.choice([d[0] for d in deps])
            if op == "late_scan" and cur_day > 0:
                sday = max(0, cur_day - rng.randint(0, 14))
            else:
                sday = cur_day
            chosen: list[tuple[str, str, str]] = []
            for eco, pkg, vers in catalog:
                if rng.random() < 0.6:
                    chosen.append((eco, pkg, rng.choice(vers)))
            st, _ = env.scan(dep, sday, chosen)
            assert st == 200
            oracle.on_scan(dep, sday, chosen)
        elif op == "change":
            dep = rng.choice([d[0] for d in deps])
            crit = rng.randint(1, 5)
            st, _ = env.change(dep, cur_day, criticality=crit)
            assert st == 200
            oracle.on_change(dep, cur_day, crit, None)

    # Check EVERY day 0..highest_day (plus live!) against the brute-force oracle!
    hi = oracle.highest_day
    for d in range(0, hi + 1):
        exp_exposures, exp_summary = oracle.expected_exposures_and_summary(d)
        got_exposures = env.all_exposures(as_of=d)
        assert got_exposures == exp_exposures, (
            f"Exposures mismatch at as_of={d}:\nGOT: {got_exposures}\nEXP: {exp_exposures}"
        )
        st, got_summary = env.get(f"/summary?as_of={d}")
        assert st == 200 and got_summary == exp_summary, (
            f"Summary mismatch at as_of={d}:\nGOT: {got_summary}\nEXP: {exp_summary}"
        )
        for dep_id, *_ in deps:
            st, got_dep = env.get(f"/deployments/{dep_id}?as_of={d}")
            exp_dep = oracle.expected_deployment(dep_id, d)
            assert st == 200 and got_dep["deployment"] == exp_dep, (
                f"Deployment {dep_id} mismatch at as_of={d}:\nGOT: {got_dep}\nEXP: {exp_dep}"
            )

    # Live read must match as_of=hi
    exp_live, sum_live = oracle.expected_exposures_and_summary(hi)
    assert env.all_exposures() == exp_live
    assert env.get("/summary")[1] == sum_live

    print(f"  [PASS] test_randomized_differential_oracle (checked all {hi + 1} days x 4 deployments)")


# --------------------------------------------------------------------------- Test 6: SIGKILL Durability & seq/day_rise


def test_sigkill_durability(port: int, data_dir: str) -> None:
    env = Env(port, data_dir, [("d1", "t1", 3, [0, 1, 2, 3, 4, 5, 6])])
    assert env.release("libz", "1.0.0", 0)[0] == 201
    assert env.release("libz", "2.0.0", 0)[0] == 201
    assert env.advisory("A1", "libz", [{"introduced": "1.0.0", "fixed": "2.0.0"}], 5, sev=50)[0] == 201
    assert env.scan("d1", 10, [("libz", "1.0.0")])[0] == 200
    assert env.amend("A1", 15, severity=95, key="sk-amend")[0] == 200
    assert env.exploited("A1", 18, since=12, key="sk-exp")[0] == 200
    assert env.scan("d1", 7, [("libz", "1.0.0")], key="sk-late")[0] == 200
    st, _ = env.scan("d1", 1, [("libz", "1.0.0")], key="sk-stale")
    assert st == 409

    pre_live = env.all_exposures()
    pre_as14 = env.all_exposures(as_of=14)
    pre_sum18 = env.get("/summary")[1]
    pre_sum14 = env.get("/summary?as_of=14")[1]
    pre_adv = env.get("/advisories/A1")[1]

    # Inspect seq and day_rise before crash
    conn = sqlite3.connect(os.path.join(data_dir, "exposure.db"))
    pre_meta = conn.execute(
        "SELECT highest_accepted_day, next_seq FROM meta WHERE id = 1"
    ).fetchone()
    pre_rises = conn.execute("SELECT seq, new_day FROM day_rise ORDER BY seq ASC").fetchall()
    conn.close()
    assert pre_meta == (18, 7), f"expected (18, 7) accepted requests, got {pre_meta}"
    assert pre_rises == [(3, 5), (4, 10), (5, 15), (6, 18)], f"unexpected day_rise: {pre_rises}"

    # SIGKILL and restart!
    env.c.close()
    stop_server(env.proc, sig=signal.SIGKILL)
    env.proc = start_server(port, data_dir)
    env.c = Client(port)

    assert env.all_exposures() == pre_live
    assert env.all_exposures(as_of=14) == pre_as14
    assert env.get("/summary")[1] == pre_sum18
    assert env.get("/summary?as_of=14")[1] == pre_sum14
    assert env.get("/advisories/A1")[1] == pre_adv

    # Replays survive SIGKILL without advancing seq!
    assert env.amend("A1", 15, severity=95, key="sk-amend")[0] == 200
    assert env.scan("d1", 7, [("libz", "1.0.0")], key="sk-late")[0] == 200
    st, b = env.scan("d1", 1, [("libz", "1.0.0")], key="sk-stale")
    assert_error(st, b, 409, "stale_time", "replayed stale_time after SIGKILL")

    # New mutation after restart continues seq=8 and day_rise
    assert env.withdraw("A1", 20)[0] == 200
    conn = sqlite3.connect(os.path.join(data_dir, "exposure.db"))
    post_meta = conn.execute(
        "SELECT highest_accepted_day, next_seq FROM meta WHERE id = 1"
    ).fetchone()
    post_rises = conn.execute("SELECT seq, new_day FROM day_rise ORDER BY seq ASC").fetchall()
    conn.close()
    assert post_meta == (20, 8), f"expected (20, 8), got {post_meta}"
    assert post_rises == [(3, 5), (4, 10), (5, 15), (6, 18), (8, 20)]

    env.close()
    print("  [PASS] test_sigkill_durability")


# --------------------------------------------------------------------------- Test 7: Max-scale latency


def test_max_scale_latency(env: Env) -> None:
    # 20 teams, 300 deployments, 100 packages, 3,000 releases (30 per pkg), 600 advisories (6 per pkg),
    # 30 packages per deployment!
    deps = [
        (f"d{i:03d}", f"t{i % 20:02d}", (i % 5) + 1, [0, 1, 2, 3, 4, 5, 6])
        for i in range(300)
    ]
    env.reset(deps)

    # Seed bulk state directly via SQLite (matching exact Stage-4 schema) to keep test runtime fast,
    # then exercise live HTTP requests at full max scale!
    env.c.close()
    err = stop_server(env.proc)
    assert "Traceback" not in err, f"unexpected stderr:\n{err}"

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
        adv_rows.append((aid, eco, pkg, rng_json, sev, 200, 1, seq, None, None, None, None, None))
        rev_rows.append((aid, "publish", 1, seq, rng_json, sev))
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

    # Give each of 300 deployments 30 packages, scanned on days 5 and 20
    dp_rows = []
    scan_rows = []
    exp_rows = []
    log_rows = []
    for d_idx in range(300):
        dep_id = f"d{d_idx:03d}"
        pkgs_5 = []
        pkgs_20 = []
        for k in range(30):
            p_idx = (d_idx * 7 + k) % 100
            eco = ecos[p_idx % 4]
            pkg = f"pkg-{p_idx:03d}"
            v5 = "1.5.0" if eco != "crane" else "1.5-1"
            v20 = "1.10.0" if eco != "crane" else "1.10-1"
            ck5 = parse_version(eco, v5).canon_key
            ck20 = parse_version(eco, v20).canon_key
            pkgs_5.append([eco, pkg, v5, ck5])
            pkgs_20.append([eco, pkg, v20, ck20])
            dp_rows.append((dep_id, eco, pkg, v20, ck20))
        pkgs_5.sort(key=lambda x: (x[0], x[1]))
        pkgs_20.sort(key=lambda x: (x[0], x[1]))
        seq += 1
        s5 = seq
        scan_rows.append((dep_id, 5, s5, json.dumps(pkgs_5, separators=(",", ":"))))
        seq += 1
        s20 = seq
        scan_rows.append((dep_id, 20, s20, json.dumps(pkgs_20, separators=(",", ":"))))
        for k in range(30):
            p_idx = (d_idx * 7 + k) % 100
            eco = ecos[p_idx % 4]
            pkg = f"pkg-{p_idx:03d}"
            for rep in range(6):
                aid = f"ADV-{p_idx + rep * 100:04d}"
                exp_rows.append((dep_id, aid, eco, pkg, 5, s5))
                log_rows.append((dep_id, aid, eco, pkg, 5, s5, None, None))
    conn.executemany(
        "INSERT INTO deployment_packages (deployment_id, ecosystem, package, version, canon_key) "
        "VALUES (?, ?, ?, ?, ?)",
        dp_rows,
    )
    conn.executemany(
        "INSERT INTO deployment_scans (deployment_id, day, seq, packages_json) VALUES (?, ?, ?, ?)",
        scan_rows,
    )
    conn.execute("UPDATE deployments SET last_scan_day = 20")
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
    conn.execute(
        "UPDATE meta SET highest_accepted_day = 20, next_seq = ? WHERE id = 1", (seq,)
    )
    conn.execute("INSERT INTO day_rise (seq, new_day) VALUES (?, 20)", (seq,))
    conn.commit()
    conn.close()

    env.proc = start_server(env.port, env.data_dir)
    env.c = Client(env.port)

    # 1. Late scan on d000 (day 12, changing all 30 packages -> replays 180 advisories!)
    late_pkgs = []
    for k in range(30):
        p_idx = k % 100
        eco = ecos[p_idx % 4]
        pkg = f"pkg-{p_idx:03d}"
        ver = "1.28.0" if eco != "crane" else "1.28-1"  # safe version -> splits 180 exposures!
        late_pkgs.append((eco, pkg, ver))
    st, _ = env.scan("d000", 12, late_pkgs)
    assert st == 200
    late_scan_ms = env.c.last_ms
    assert late_scan_ms < LATENCY_BUDGET_MS, f"late scan too slow: {late_scan_ms:.1f}ms"

    # 2. Advisory range amendment affecting ~90 deployments
    st, _ = env.amend("ADV-0000", 20, ranges=[{"introduced": "1.12.0", "fixed": "1.20.0"}], severity=95)
    assert st == 200
    amend_ms = env.c.last_ms
    assert amend_ms < LATENCY_BUDGET_MS, f"amendment too slow: {amend_ms:.1f}ms"

    # 3. Advisory withdrawal affecting ~90 deployments
    st, _ = env.withdraw("ADV-0001", 20)
    assert st == 200
    withdraw_ms = env.c.last_ms
    assert withdraw_ms < LATENCY_BUDGET_MS, f"withdrawal too slow: {withdraw_ms:.1f}ms"

    # 4. GET /summary live and as_of
    st, _ = env.get("/summary")
    assert st == 200
    sum_live_ms = env.c.last_ms
    assert sum_live_ms < LATENCY_BUDGET_MS, f"live summary too slow: {sum_live_ms:.1f}ms"

    st, _ = env.get("/summary?as_of=12")
    assert st == 200
    sum_asof_ms = env.c.last_ms
    assert sum_asof_ms < LATENCY_BUDGET_MS, f"as_of summary too slow: {sum_asof_ms:.1f}ms"

    # 5. GET /exposures?limit=500 live and as_of
    st, _ = env.get("/exposures?limit=500")
    assert st == 200
    exp_live_ms = env.c.last_ms
    assert exp_live_ms < LATENCY_BUDGET_MS, f"live exposures too slow: {exp_live_ms:.1f}ms"

    st, _ = env.get("/exposures?limit=500&as_of=12")
    assert st == 200
    exp_asof_ms = env.c.last_ms
    assert exp_asof_ms < LATENCY_BUDGET_MS, f"as_of exposures too slow: {exp_asof_ms:.1f}ms"

    print(
        f"  [PASS] test_max_scale_latency "
        f"(late_scan={late_scan_ms:.1f}ms, amend={amend_ms:.1f}ms, withdraw={withdraw_ms:.1f}ms, "
        f"sum_live={sum_live_ms:.1f}ms, sum_asof={sum_asof_ms:.1f}ms, "
        f"exp_live={exp_live_ms:.1f}ms, exp_asof={exp_asof_ms:.1f}ms)"
    )


def main() -> None:
    print("Running Stage 4 S4.1 clean-state offline check suite...")
    port = find_free_port()
    with tempfile.TemporaryDirectory(prefix="s4_1_check_") as tmpdir:
        env = Env(port, os.path.join(tmpdir, "main"), [("d1", "t1", 3, [0, 1, 2, 3, 4, 5, 6])])
        try:
            test_amendments_withdrawals_and_section4(env)
            test_late_exploits(env)
            test_late_scans(env)
            test_dynamic_fix_by_and_int64_overflow(env)
            test_randomized_differential_oracle(env)
            test_max_scale_latency(env)
        finally:
            env.close()

        test_sigkill_durability(find_free_port(), os.path.join(tmpdir, "sigkill"))

    print("ALL S4.1 CHECKS PASSED!")


if __name__ == "__main__":
    main()

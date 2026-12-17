#!/usr/bin/env python3
"""Clean-state, offline verification suite for Stage 3, sub-stage S3.1.

Covers: release `requires` (validation matrix), `via` on exposures, end-of-day `as_of`
reads (hand-computed story + randomized differential test against an independent
replay oracle), durability across SIGKILL, 50-in-flight mix and max-scale latency.

Run from `stage-3/`:  python3 checks/check_s3_1.py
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
import threading
import time
from pathlib import Path
from typing import Any

STAGE_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(STAGE_DIR))

from exposure.versions import parse_version, version_in_ranges  # noqa: E402

MAX_INT64 = (1 << 63) - 1
LATENCY_BUDGET_MS = 1000.0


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
        [sys.executable, "-m", "exposure"],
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
    assert body["error"]["code"] == code, f"{ctx}: expected {code}, got {body}"


class Env:
    """A booted server with ops/feed/scanner/team tokens and helpers."""

    def __init__(self, port: int, data_dir: str, deployments: list[tuple[str, str, int, list[int]]]):
        self.port = port
        self.data_dir = data_dir
        self.proc = start_server(port, data_dir)
        self.c = Client(port)
        self.n = 0
        self.hi = 0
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

    def post(self, path: str, body: Any, token: str, key: str | None = None) -> tuple[int, Any]:
        st, b = self.c.request("POST", path, body, token=token, idem_key=key or self.key())
        if st in (200, 201) and isinstance(body, dict) and isinstance(body.get("day"), int):
            self.hi = max(self.hi, body["day"])
        return st, b

    def release(self, pkg: str, ver: str, day: int, eco: str | None = None, requires: Any = None) -> tuple[int, Any]:
        b: dict[str, Any] = {"package": pkg, "version": ver, "day": day}
        if eco is not None:
            b["ecosystem"] = eco
        if requires is not None:
            b["requires"] = requires
        return self.post("/releases", b, "feed")

    def advisory(self, aid: str, pkg: str, ranges: list[dict[str, Any]], day: int, sev: int = 50, eco: str | None = None) -> tuple[int, Any]:
        b: dict[str, Any] = {
            "advisory_id": aid, "package": pkg, "ranges": ranges,
            "severity": sev, "likelihood": 100, "day": day,
        }
        if eco is not None:
            b["ecosystem"] = eco
        return self.post("/advisories", b, "feed")

    def exploited(self, aid: str, day: int) -> tuple[int, Any]:
        return self.post(f"/advisories/{aid}/exploited", {"day": day}, "feed")

    def scan(self, dep: str, day: int, pkgs: list[tuple[str, str] | tuple[str, str, str]]) -> tuple[int, Any]:
        items = []
        for p in pkgs:
            if len(p) == 3:
                items.append({"ecosystem": p[0], "package": p[1], "version": p[2]})
            else:
                items.append({"package": p[0], "version": p[1]})
        return self.post(f"/deployments/{dep}/scans", {"day": day, "packages": items}, "scan")

    def change(self, dep: str, day: int, crit: int | None = None, windows: list[int] | None = None) -> tuple[int, Any]:
        b: dict[str, Any] = {"day": day}
        if crit is not None:
            b["criticality"] = crit
        if windows is not None:
            b["windows"] = windows
        return self.post(f"/deployments/{dep}/changes", b, "ops")

    def get(self, path: str, token: str = "ops") -> tuple[int, Any]:
        return self.c.request("GET", path, token=token)

    def exposures(self, query: str = "", token: str = "ops") -> list[dict[str, Any]]:
        st, b = self.get("/exposures" + (("?" + query) if query else ""), token)
        assert st == 200, (st, b)
        return b["exposures"]

    def kill_and_restart(self) -> None:
        self.c.close()
        stop_server(self.proc, signal.SIGKILL)
        self.proc = start_server(self.port, self.data_dir)
        self.c = Client(self.port)

    def close(self) -> None:
        self.c.close()
        stop_server(self.proc)


def ok(st: int, body: Any, want: int | None = None) -> Any:
    assert (st == want) if want is not None else (st in (200, 201)), f"expected {want or '2xx'}, got {st}: {body}"
    return body


def rng(i: str | None, f: str | None) -> dict[str, Any]:
    return {"introduced": i, "fixed": f}


# --------------------------------------------------------------------------- A: requires


def test_requires_matrix(tmp: str) -> None:
    env = Env(find_free_port(), tmp, [("d1", "t1", 3, [0])])
    try:
        # Record always shows requires ([] by default), preserving text and order.
        st, b = env.release("libz", "1.0.0", 0)
        assert ok(st, b) == {"release": {"ecosystem": "plain", "package": "libz", "version": "1.0.0", "day": 0, "requires": []}}
        reqs = [
            {"package": "zeta", "range": rng("1.2.0", "2.0.0")},
            {"package": "alpha", "range": rng(None, "9.0.0")},
            {"package": "mid", "range": rng("0.0.1", None)},
            {"package": "any", "range": rng(None, None)},
        ]
        st, b = env.release("app", "1.0.0", 0, requires=reqs)
        assert ok(st, b)["release"]["requires"] == reqs  # order and text preserved
        # wren range text is preserved verbatim (pre-release/build)
        wreq = [{"package": "libz", "range": rng("1.0.0-rc.1+b5", "2.0.0+x")}]
        st, b = env.release("app", "1.0.0-rc.2+Z", 0, eco="wren", requires=wreq)
        assert ok(st, b)["release"] == {"ecosystem": "wren", "package": "app", "version": "1.0.0-rc.2+Z", "day": 0, "requires": wreq}
        # heron / crane equivalent-version texts are kept as written
        hreq = [{"package": "libz", "range": rng("1!0.5", "1!2.0.post1")}]
        st, b = env.release("app", "3.0", 0, eco="heron", requires=hreq)
        assert ok(st, b)["release"]["requires"] == hreq
        creq = [{"package": "libz", "range": rng("1:1.0~rc1-1", "1:2.0-3")}]
        st, b = env.release("app", "1.0-1", 0, eco="crane", requires=creq)
        assert ok(st, b)["release"]["requires"] == creq
        st, b = env.release("app2", "1.0.0", 0, requires=[])
        assert ok(st, b)["release"]["requires"] == []

        # 10 entries ok, 11 -> 422
        ten = [{"package": f"p{i}", "range": rng(None, None)} for i in range(10)]
        st, b = env.release("ten", "1.0.0", 0, requires=ten)
        assert ok(st, b)["release"]["requires"] == ten
        st, b = env.release("eleven", "1.0.0", 0, requires=ten + [{"package": "p10", "range": rng(None, None)}])
        assert_error(st, b, 422, "validation_failed", "11 requires")

        good = {"package": "other", "range": rng("1.0.0", "2.0.0")}
        bad_cases: list[tuple[str, Any, str | None]] = [
            ("self-require", [{"package": "me", "range": rng(None, None)}], None),
            ("duplicate package", [good, dict(good, range=rng(None, "3.0.0"))], None),
            ("extra key ecosystem", [dict(good, ecosystem="plain")], None),
            ("extra key", [dict(good, extra=1)], None),
            ("missing range", [{"package": "other"}], None),
            ("missing package", [{"range": rng(None, None)}], None),
            ("range missing fixed", [{"package": "other", "range": {"introduced": "1.0.0"}}], None),
            ("range missing introduced", [{"package": "other", "range": {"fixed": "1.0.0"}}], None),
            ("range extra key", [{"package": "other", "range": {"introduced": None, "fixed": None, "x": 1}}], None),
            ("range not object", [{"package": "other", "range": "1.0.0"}], None),
            ("range null", [{"package": "other", "range": None}], None),
            ("inverted range", [{"package": "other", "range": rng("2.0.0", "1.0.0")}], None),
            ("equal range bounds", [{"package": "other", "range": rng("2.0.0", "2.0.0")}], None),
            ("equivalent wren bounds", [{"package": "other", "range": rng("1.0.0+a", "1.0.0+b")}], "wren"),
            ("equivalent heron bounds", [{"package": "other", "range": rng("1.0", "1.0.0")}], "heron"),
            ("equivalent crane bounds", [{"package": "other", "range": rng("1.0", "0:1.0-0")}], "crane"),
            ("bad version text", [{"package": "other", "range": rng("1.0", None)}], None),
            ("version leading zero", [{"package": "other", "range": rng(None, "01.0.0")}], None),
            ("over-64 version", [{"package": "other", "range": rng(None, "1.0.0-" + "a" * 70)}], "wren"),
            ("wrong-eco version (wren text in plain)", [{"package": "other", "range": rng(None, "1.0.0-rc.1")}], None),
            ("wrong-eco version (plain text in heron)", [{"package": "other", "range": rng("1.0.0.0.0.0", None)}], "heron"),
            ("bad package name", [{"package": "Bad_Name", "range": rng(None, None)}], None),
            ("package not string", [{"package": 5, "range": rng(None, None)}], None),
            ("entry not object", ["libz"], None),
            ("requires not list", {"package": "other"}, None),
            ("requires null", None, "NULL"),
            ("requires string", "none", None),
        ]
        for name, value, eco in bad_cases:
            body: dict[str, Any] = {"package": "me", "version": "1.0.0", "day": 0, "requires": value}
            if eco == "wren":
                body["version"] = "1.0.0-rc.1"
            if eco in ("wren", "heron", "crane"):
                body["ecosystem"] = eco
            if eco == "heron":
                body["version"] = "1.0"
            if eco == "crane":
                body["version"] = "1.0-1"
            st, b = env.post("/releases", body, "feed")
            assert_error(st, b, 422, "validation_failed", f"requires: {name}")
        # none of the rejected bodies created the release
        st, b = env.release("me", "1.0.0", 0, requires=[])
        ok(st, b)
        # a required package without a release is fine
        st, b = env.release("lonely", "1.0.0", 0, requires=[{"package": "no-such-pkg", "range": rng("1.0.0", None)}])
        ok(st, b)
        # releases for the same package/version with different `requires` -> already_released
        st, b = env.release("lonely", "1.0.0", 0, requires=[])
        assert_error(st, b, 409, "already_released", "same release again")

        # 422 before auth-ordered state: a body with bad requires but wrong token is 403 first
        st, b = env.c.request("POST", "/releases", {"package": "x", "version": "1.0.0", "day": 0, "requires": 5}, token="ops", idem_key="zz")
        assert_error(st, b, 403, "forbidden", "403 before body")

        # Idempotency: same key + same body replays verbatim; differing only in requires -> 409
        key = "req-key-1"
        body1 = {"package": "idem", "version": "1.0.0", "day": 1, "requires": [{"package": "q", "range": rng(None, "2.0.0")}]}
        st1, b1 = env.post("/releases", body1, "feed", key)
        ok(st1, b1)
        st2, b2 = env.post("/releases", body1, "feed", key)
        assert (st2, b2) == (st1, b1)
        body2 = dict(body1, requires=[{"package": "q", "range": rng(None, "2.0.1")}])
        st3, b3 = env.post("/releases", body2, "feed", key)
        assert_error(st3, b3, 409, "idempotency_key_reuse", "requires-only body difference")
        body3 = {k: v for k, v in body1.items() if k != "requires"}
        st4, b4 = env.post("/releases", body3, "feed", key)
        assert_error(st4, b4, 409, "idempotency_key_reuse", "requires omitted vs given")
        # replay is recognised after a restart (SIGKILL) and still shows requires
        env.kill_and_restart()
        st5, b5 = env.post("/releases", body1, "feed", key)
        assert (st5, b5) == (st1, b1)
    finally:
        env.close()


# --------------------------------------------------------------------------- B: via


def test_via(tmp: str) -> None:
    deps = [("d1", "t1", 2, [0]), ("d2", "t1", 2, [0]), ("d3", "t2", 2, [0])]
    env = Env(find_free_port(), tmp, deps)
    try:
        def R(p: str, v: str, req: Any = None, eco: str | None = None) -> None:
            ok(*env.release(p, v, env.hi, eco=eco, requires=req))

        def adv(aid: str, pkg: str, eco: str | None = None) -> None:
            ok(*env.advisory(aid, pkg, [rng(None, None)], env.hi, eco=eco))

        def scan(dep: str, pkgs: list[Any]) -> int:
            day = env.hi + 1
            ok(*env.scan(dep, day, pkgs), want=200)
            return day

        def via_of(dep: str, token: str = "ops") -> dict[str, dict[str, Any]]:
            return {e["advisory_id"]: e for e in env.exposures(f"deployment_id={dep}&limit=500", token)}

        # --- diamond: api, worker -> libz ---------------------------------------------
        R("libz", "1.4.0")
        R("api", "1.0.0", [{"package": "libz", "range": rng("1.0.0", "2.0.0")}])
        R("worker", "1.0.0", [{"package": "libz", "range": rng(None, None)}])
        adv("A-LIBZ", "libz")
        # --- chain app -> mid -> leaf; also a requirement on a package not run --------
        R("leaf", "1.0.0")
        R("mid", "1.0.0", [{"package": "leaf", "range": rng(None, None)}, {"package": "ghost", "range": rng(None, None)}])
        R("app", "1.0.0", [{"package": "mid", "range": rng(None, None)}])
        for p in ("leaf", "mid", "app"):
            adv(f"A-{p.upper()}", p)
        scan("d1", [("libz", "1.4.0"), ("api", "1.0.0"), ("worker", "1.0.0"), ("leaf", "1.0.0"), ("mid", "1.0.0"), ("app", "1.0.0")])
        by = via_of("d1")
        assert by["A-LIBZ"]["via"] == ["api", "worker"], by["A-LIBZ"]
        assert by["A-LEAF"]["via"] == ["app"]
        assert by["A-MID"]["via"] == ["app"]
        assert by["A-APP"]["via"] == ["app"]  # top-level itself
        assert set(by["A-LIBZ"]) == {"deployment_id", "advisory_id", "ecosystem", "package", "version", "via", "opened_day", "fix_by", "exploited", "overdue"}
        adv("A-API", "api")
        adv("A-WORKER", "worker")
        by = via_of("d1")
        assert by["A-API"]["via"] == ["api"] and by["A-WORKER"]["via"] == ["worker"]

        # --- requirement whose range does not hold is still an edge --------------------
        R("libz", "3.0.0")
        scan("d2", [("libz", "3.0.0"), ("api", "1.0.0")])  # api requires libz <2.0.0 (does not hold)
        by = via_of("d2")
        assert by["A-LIBZ"]["via"] == ["api"], by["A-LIBZ"]
        assert by["A-API"]["via"] == ["api"]

        # --- cycles (including tail off a cycle with no top-level entry) -------------
        R("ctail", "1.0.0")
        R("cx", "1.0.0", [{"package": "cy", "range": rng(None, None)}])
        R("cy", "1.0.0", [{"package": "cx", "range": rng(None, None)}, {"package": "ctail", "range": rng(None, None)}])
        R("top", "1.0.0", [{"package": "c1", "range": rng(None, None)}])
        R("c1", "1.0.0", [{"package": "c2", "range": rng(None, None)}])
        R("c2", "1.0.0", [{"package": "c1", "range": rng(None, None)}])
        for p in ("ctail", "cx", "cy", "c1", "c2", "top"):
            adv(f"A-{p.upper()}", p)
        scan("d1", [("ctail", "1.0.0"), ("cx", "1.0.0"), ("cy", "1.0.0"), ("top", "1.0.0"), ("c1", "1.0.0"), ("c2", "1.0.0")])
        by = via_of("d1")
        assert by["A-CX"]["via"] == [] and by["A-CY"]["via"] == [] and by["A-CTAIL"]["via"] == [], "cycle without top-level (and its tail) -> []"
        assert by["A-C1"]["via"] == ["top"] and by["A-C2"]["via"] == ["top"], "cycle reachable from top-level"
        assert by["A-TOP"]["via"] == ["top"]

        # --- multi-ecosystem isolation -------------------------------------------------
        R("libz", "1.0.0", None, eco="wren")
        R("wapp", "1.0.0", [{"package": "libz", "range": rng(None, None)}], eco="wren")
        adv("A-WLIBZ", "libz", eco="wren")
        adv("A-PLIBZ", "libz")
        scan("d3", [("libz", "1.4.0"), ("wren", "libz", "1.0.0"), ("wren", "wapp", "1.0.0")])
        by = via_of("d3", "tok-t2")
        assert by["A-WLIBZ"]["via"] == ["wapp"], by["A-WLIBZ"]
        assert by["A-PLIBZ"]["via"] == ["libz"], "plain libz is top-level itself; the wren edge must not reach it"
        assert by["A-LIBZ"]["via"] == ["libz"]
        e = env.exposures("deployment_id=d3&ecosystem=wren", token="tok-t2")
        assert [x["via"] for x in e] == [["wapp"]]

        # --- equivalent versions in wren, heron and crane + yanked release ------------
        R("wl", "1.0.0+rel", None, eco="wren")
        R("wtop", "2.0.0+rel", [{"package": "wl", "range": rng(None, None)}], eco="wren")
        R("hl", "1.0", None, eco="heron")
        R("happ", "2.0", [{"package": "hl", "range": rng(None, None)}], eco="heron")
        R("cl", "1.0", None, eco="crane")
        R("capp", "1.2", [{"package": "cl", "range": rng(None, None)}], eco="crane")
        ok(*env.post("/yanks", {"ecosystem": "heron", "package": "happ", "version": "2.0.0", "day": env.hi}, "feed"), want=200)
        adv("A-WL", "wl", eco="wren")
        adv("A-HL", "hl", eco="heron")
        adv("A-CL", "cl", eco="crane")
        # scan writes equivalent texts: wren build ignored, heron 2.0.0 == 2.0 (even when yanked), crane 0:1.2-0 == 1.2
        scan("d3", [("wren", "wl", "1.0.0+scan"), ("wren", "wtop", "2.0.0+scan"), ("heron", "hl", "1.0.0"), ("heron", "happ", "2.0.0"), ("crane", "cl", "1.0-0"), ("crane", "capp", "0:1.2-0")])
        by = via_of("d3", "tok-t2")
        assert by["A-WL"]["via"] == ["wtop"] and by["A-WL"]["version"] == "1.0.0+scan"
        assert by["A-HL"]["via"] == ["happ"], by["A-HL"]
        assert by["A-HL"]["version"] == "1.0.0"
        assert by["A-CL"]["via"] == ["capp"], by["A-CL"]
        assert by["A-CL"]["version"] == "1.0-0"

        # --- via changes after a later release adds requires ---------------------------
        R("late", "1.0.0")
        R("base", "1.0.0")
        adv("A-BASE", "base")
        d_first = scan("d2", [("late", "1.0.0"), ("base", "1.0.0")])
        assert via_of("d2")["A-BASE"]["via"] == ["base"]
        ok(*env.release("late", "1.1.0", env.hi + 1, requires=[{"package": "base", "range": rng(None, None)}]))
        d_rel = env.hi
        assert via_of("d2")["A-BASE"]["via"] == ["base"], "a release alone does not change what the deployment runs"
        d_upg = scan("d2", [("late", "1.1.0"), ("base", "1.0.0")])
        assert via_of("d2")["A-BASE"]["via"] == ["late"], via_of("d2")["A-BASE"]
        d_back = scan("d2", [("late", "1.0.0"), ("base", "1.0.0")])
        assert via_of("d2")["A-BASE"]["via"] == ["base"], "a scan of the version without requires reverts it"
        # as_of reads the releases and packages of that day
        assert {e["advisory_id"]: e for e in env.exposures(f"deployment_id=d2&as_of={d_upg}&limit=500")}["A-BASE"]["via"] == ["late"]
        assert {e["advisory_id"]: e for e in env.exposures(f"deployment_id=d2&as_of={d_rel}&limit=500")}["A-BASE"]["via"] == ["base"]
        assert {e["advisory_id"]: e for e in env.exposures(f"deployment_id=d2&as_of={d_back}&limit=500")}["A-BASE"]["via"] == ["base"]
        assert d_first < d_rel <= d_upg < d_back

        # --- sorted, no repeats with several paths --------------------------------------
        R("sink", "1.0.0")
        R("m1", "1.0.0", [{"package": "sink", "range": rng(None, None)}])
        R("m2", "1.0.0", [{"package": "sink", "range": rng(None, None)}, {"package": "m1", "range": rng(None, None)}])
        R("zz-top", "1.0.0", [{"package": "m2", "range": rng(None, None)}, {"package": "sink", "range": rng(None, None)}])
        R("aa-top", "1.0.0", [{"package": "m1", "range": rng(None, None)}])
        adv("A-SINK", "sink")
        scan("d1", [("sink", "1.0.0"), ("m1", "1.0.0"), ("m2", "1.0.0"), ("zz-top", "1.0.0"), ("aa-top", "1.0.0")])
        by = via_of("d1")
        assert by["A-SINK"]["via"] == ["aa-top", "zz-top"], by["A-SINK"]
        # a package no longer run is simply not an edge
        scan("d1", [("mid", "1.0.0"), ("sink", "1.0.0")])  # leaf not run
        by = via_of("d1")
        assert by["A-MID"]["via"] == ["mid"] and by["A-SINK"]["via"] == ["sink"]
    finally:
        env.close()


# --------------------------------------------------------------------------- C: as_of story


def test_as_of_story(tmp: str) -> None:
    deps = [("d1", "t1", 2, [0]), ("d2", "t1", 1, [3]), ("d3", "t2", 3, [0])]
    env = Env(find_free_port(), tmp, deps)
    try:
        ok(*env.release("libz", "1.0.0", 0))
        ok(*env.release("libz", "2.0.0", 0))
        ok(*env.advisory("A1", "libz", [rng(None, "2.0.0")], 1, sev=50))      # fix_by 91
        ok(*env.scan("d1", 1, [("libz", "1.0.0")]))                              # opens (d1,A1) day 1
        ok(*env.scan("d1", 2, [("libz", "2.0.0")]))                              # closes
        ok(*env.scan("d1", 3, [("libz", "1.0.0")]))                              # reopens: opened 3, fix_by 93
        ok(*env.scan("d1", 3, [("libz", "1.0.0")]))                              # same-day rescan, no change
        ok(*env.scan("d3", 4, [("libz", "1.0.0")]))                              # d3 opens on day 4 ...
        ok(*env.scan("d3", 4, [("libz", "2.0.0")]))                              # ... and closes the same day
        ok(*env.advisory("A2", "libz", [rng(None, "2.0.0")], 5, sev=90))        # fix_by 12
        ok(*env.exploited("A1", 6))
        ok(*env.change("d1", 7, crit=5))
        ok(*env.change("d1", 8, windows=[1, 2]))
        ok(*env.scan("d2", 10, [("libz", "1.0.0")]))
        ok(*env.release("libz", "3.0.0", 13))                                   # highest day 13
        assert env.get("/summary")[1]["day"] == 13

        def ex(as_of: int) -> dict[tuple[str, str], dict[str, Any]]:
            return {(e["deployment_id"], e["advisory_id"]): e for e in env.exposures(f"as_of={as_of}&limit=500")}

        def summ(as_of: int) -> dict[str, int]:
            st, b = env.get(f"/summary?as_of={as_of}")
            assert st == 200, (st, b)
            return b

        for d in (0, 2):
            assert ex(d) == {}, d
        assert ex(0) == {} and summ(0) == {"day": 0, "open_exposures": 0, "overdue": 0, "exploited_open": 0, "risk": 0}
        e1 = ex(1)
        assert list(e1) == [("d1", "A1")]
        assert e1[("d1", "A1")] == {
            "deployment_id": "d1", "advisory_id": "A1", "ecosystem": "plain", "package": "libz",
            "version": "1.0.0", "via": ["libz"], "opened_day": 1, "fix_by": 91, "exploited": False, "overdue": False,
        }
        assert summ(1) == {"day": 1, "open_exposures": 1, "overdue": 0, "exploited_open": 0, "risk": 100}
        assert summ(2) == {"day": 2, "open_exposures": 0, "overdue": 0, "exploited_open": 0, "risk": 0}
        e3 = ex(3)
        assert list(e3) == [("d1", "A1")] and e3[("d1", "A1")]["opened_day"] == 3 and e3[("d1", "A1")]["fix_by"] == 93
        assert ex(4) == e3, "d3 opened and closed on day 4: never open at end of a day"
        assert summ(4)["open_exposures"] == 1
        e5 = ex(5)
        assert sorted(e5) == [("d1", "A1"), ("d1", "A2")] and e5[("d1", "A2")]["fix_by"] == 12
        assert summ(5) == {"day": 5, "open_exposures": 2, "overdue": 0, "exploited_open": 0, "risk": 2 * 50 + 2 * 90}
        e6 = ex(6)
        assert e6[("d1", "A1")]["exploited"] is True and e6[("d1", "A2")]["exploited"] is False
        assert ex(5)[("d1", "A1")]["exploited"] is False, "exploited later than as_of"
        assert summ(6) == {"day": 6, "open_exposures": 2, "overdue": 0, "exploited_open": 1, "risk": 2 * 50 * 10 + 2 * 90}
        assert summ(7) == {"day": 7, "open_exposures": 2, "overdue": 0, "exploited_open": 1, "risk": 5 * 50 * 10 + 5 * 90}
        assert summ(9)["risk"] == 2950
        s10 = summ(10)
        assert s10 == {"day": 10, "open_exposures": 4, "overdue": 0, "exploited_open": 2, "risk": 2950 + 1 * 50 * 10 + 1 * 90}
        assert summ(12)["risk"] == 3540 and summ(12)["overdue"] == 0, "12 > fix_by 12 is false"
        # day 13 is the highest: equals the live response
        assert summ(13) == env.get("/summary")[1] == {"day": 13, "open_exposures": 4, "overdue": 1, "exploited_open": 2, "risk": 2500 + 5 * 90 * 5 + 500 + 90}
        assert env.exposures("as_of=13&limit=500") == env.exposures("limit=500")
        e11 = ex(11)
        assert e11[("d2", "A1")]["opened_day"] == 10 and e11[("d2", "A1")]["version"] == "1.0.0"
        assert ex(9).keys() == {("d1", "A1"), ("d1", "A2")}

        # deployments as of
        def dep(did: str, as_of: int | None, token: str = "ops") -> dict[str, Any]:
            st, b = env.get(f"/deployments/{did}" + ("" if as_of is None else f"?as_of={as_of}"), token)
            assert st == 200, (st, b)
            return b["deployment"]

        d = dep("d1", 0)
        assert d == {"deployment_id": "d1", "team_id": "t1", "criticality": 2, "windows": [0], "packages": [], "last_scan_day": None}
        d = dep("d1", 1)
        assert d["packages"] == [{"ecosystem": "plain", "package": "libz", "version": "1.0.0"}] and d["last_scan_day"] == 1
        d = dep("d1", 2)
        assert d["packages"][0]["version"] == "2.0.0" and d["last_scan_day"] == 2
        d = dep("d1", 3)
        assert d["packages"][0]["version"] == "1.0.0" and d["last_scan_day"] == 3 and d["criticality"] == 2
        assert dep("d1", 6)["criticality"] == 2
        d = dep("d1", 7)
        assert d["criticality"] == 5 and d["windows"] == [0]
        d = dep("d1", 8)
        assert d["criticality"] == 5 and d["windows"] == [1, 2] and d["last_scan_day"] == 3
        assert dep("d1", 13) == dep("d1", None)
        assert dep("d2", 9) == {"deployment_id": "d2", "team_id": "t1", "criticality": 1, "windows": [3], "packages": [], "last_scan_day": None}
        assert dep("d2", None)["last_scan_day"] == 10
        assert dep("d3", 4)["packages"][0]["version"] == "2.0.0" and dep("d3", 4)["last_scan_day"] == 4
        assert dep("d3", 3, "tok-t2")["packages"] == []
        # team scoping unchanged (team t1 sees only d1/d2)
        assert {k[0] for k in {(e["deployment_id"], e["advisory_id"]) for e in env.exposures("as_of=11&limit=500", token="tok-t1")}} == {"d1", "d2"}

        # ---- as_of validation -------------------------------------------------------
        for path in ("/exposures", "/summary", "/deployments/d1"):
            for bad in ("-1", "abc", "", "1.5", "%201", "%2B1", "1e1", "0x1", "1%20", "14", "99999999999999999999999", "007"):
                st, b = env.get(f"{path}?as_of={bad}")
                assert_error(st, b, 422, "validation_failed", f"{path}?as_of={bad!r}")
            st, b = env.get(f"{path}?as_of=1&as_of=2")
            assert_error(st, b, 422, "validation_failed", f"{path} repeated as_of")
            st, b = env.get(f"{path}?as_of=")
            assert_error(st, b, 422, "validation_failed", f"{path} empty as_of")
            for good in ("0", "13"):
                st, b = env.get(f"{path}?as_of={good}")
                assert st == 200, (path, good, st, b)
        # 401/403/404 outrank an invalid as_of
        st, b = env.c.request("GET", "/summary?as_of=abc")
        assert_error(st, b, 401, "unauthenticated", "no token")
        st, b = env.c.request("GET", "/summary?as_of=abc", token="tok-t1")
        assert_error(st, b, 403, "forbidden", "team on summary")
        st, b = env.get("/deployments/nope?as_of=abc")
        assert_error(st, b, 404, "not_found", "unknown deployment path beats as_of")
        st, b = env.get("/deployments/d3?as_of=abc", "tok-t1")
        assert_error(st, b, 404, "not_found", "other team's deployment path beats as_of")
        st, b = env.get("/exposures?deployment_id=nope&as_of=abc")
        assert_error(st, b, 404, "not_found", "unknown deployment_id beats as_of")
        st, b = env.get("/exposures?deployment_id=nope&as_of=1&as_of=2")
        assert_error(st, b, 404, "not_found", "unknown deployment_id beats repeated as_of")
        st, b = env.get("/exposures?deployment_id=d3&as_of=-5", "tok-t1")
        assert_error(st, b, 404, "not_found", "other team deployment_id beats as_of")
        # limit/after are checked first (both 422): a bad limit with a good as_of is still 422
        for q in ("limit=0&as_of=1", "limit=501&as_of=abc", "after=bad&as_of=abc", "after=a/b/c&as_of=1", "as_of=1&ecosystem=npm"):
            st, b = env.get("/exposures?" + q)
            assert_error(st, b, 422, "validation_failed", q)
        # other parameters behave as without as_of
        page = env.get("/exposures?as_of=11&limit=1")[1]
        assert page["has_more"] is True and len(page["exposures"]) == 1
        nxt = env.get(f"/exposures?as_of=11&limit=500&after={page['exposures'][0]['deployment_id']}/{page['exposures'][0]['advisory_id']}")[1]
        assert len(nxt["exposures"]) == len(ex(11)) - 1
        assert [e["deployment_id"] for e in env.exposures("as_of=11&deployment_id=d2")] == ["d2", "d2"]
        assert env.exposures("as_of=11&ecosystem=wren") == []

        # ---- the past survives SIGKILL; replays still work -----------------------------
        before = {d: (ex(d), summ(d)) for d in range(0, 14)}
        deps_before = {(x, d): dep(x, d) for x in ("d1", "d2") for d in range(0, 14)}
        env.kill_and_restart()
        assert {d: (ex(d), summ(d)) for d in range(0, 14)} == before
        assert {(x, d): dep(x, d) for x in ("d1", "d2") for d in range(0, 14)} == deps_before
        # a new day later extends the history without altering the past
        ok(*env.scan("d2", 20, [("libz", "2.0.0")]))
        assert {d: (ex(d), summ(d)) for d in range(0, 14)} == before
        assert summ(20)["open_exposures"] == 2 and summ(19)["open_exposures"] == 4
        assert summ(13)["risk"] == 2500 + 5 * 90 * 5 + 500 + 90
        # empty scan preserves last_scan_day and clears packages; same-day close->reopen & multi-change
        ok(*env.scan("d3", 21, []))
        assert dep("d3", 21) == {"deployment_id": "d3", "team_id": "t2", "criticality": 3, "windows": [0], "packages": [], "last_scan_day": 21}
        assert dep("d3", 20)["last_scan_day"] == 4 and len(dep("d3", 20)["packages"]) == 1
        ok(*env.scan("d1", 22, [("libz", "2.0.0")]))  # closes (d1,A1) and (d1,A2)
        ok(*env.scan("d1", 22, [("libz", "1.0.0")]))  # reopens both same day with new opened_day=22
        ok(*env.change("d1", 22, crit=1))
        ok(*env.change("d1", 22, crit=4, windows=[6]))
        e22 = ex(22)
        assert e22[("d1", "A1")]["opened_day"] == 22 and e22[("d1", "A1")]["fix_by"] == 112
        assert e22[("d1", "A2")]["opened_day"] == 22 and e22[("d1", "A2")]["fix_by"] == 29
        assert dep("d1", 22)["criticality"] == 4 and dep("d1", 22)["windows"] == [6]
        assert dep("d1", 21)["criticality"] == 5 and dep("d1", 21)["windows"] == [1, 2]
        assert ex(21)[("d1", "A1")]["opened_day"] == 3 and ex(21)[("d1", "A2")]["opened_day"] == 5
        # MAX_INT64 boundary exactness for as_of and fix_by (> 2^63-1)
        ok(*env.release("libz", "4.0.0", MAX_INT64 - 1))
        ok(*env.scan("d3", MAX_INT64 - 1, [("libz", "1.0.0")]))  # fix_by > MAX_INT64
        ok(*env.release("libz", "5.0.0", MAX_INT64))
        e_hi_prev = ex(MAX_INT64 - 1)
        assert e_hi_prev[("d3", "A2")]["fix_by"] == (MAX_INT64 - 1) + 7
        assert e_hi_prev[("d3", "A2")]["overdue"] is False
        assert e_hi_prev[("d1", "A2")]["overdue"] is True
        assert summ(MAX_INT64) == env.get("/summary")[1]
        assert summ(MAX_INT64 - 1)["overdue"] == 2  # d1 A1 & A2 overdue; d3 A1 & A2 not overdue
        # reset clears the history
        st, _ = env.c.request("POST", "/_test/reset", {
            "teams": [{"team_id": "t1", "token": "tok-t1"}],
            "deployments": [{"deployment_id": "d1", "team_id": "t1", "criticality": 4, "windows": [1]}],
            "feed_token": "feed", "scanner_token": "scan", "ops_token": "ops"})
        assert st == 204
        assert env.get("/summary")[1] == {"day": 0, "open_exposures": 0, "overdue": 0, "exploited_open": 0, "risk": 0}
        assert dep("d1", 0) == {"deployment_id": "d1", "team_id": "t1", "criticality": 4, "windows": [1], "packages": [], "last_scan_day": None}
        assert env.get("/summary?as_of=1")[0] == 422
    finally:
        env.close()


# --------------------------------------------------------------------------- C2: oracle


class Oracle:
    """Independent replay model: recompute the world after the accepted events up to a day."""

    def __init__(self, deployments: dict[str, tuple[str, int, list[int]]]) -> None:
        self.deployments = deployments
        self.events: list[dict[str, Any]] = []

    def add(self, **ev: Any) -> None:
        self.events.append(ev)

    def world(self, d: int) -> dict[str, Any]:
        releases: dict[tuple[str, str, Any], list[str]] = {}
        advs: dict[str, dict[str, Any]] = {}
        running: dict[str, dict[tuple[str, str], tuple[str, Any]]] = {x: {} for x in self.deployments}
        last_scan: dict[str, int | None] = {x: None for x in self.deployments}
        crit = {x: v[1] for x, v in self.deployments.items()}
        wins = {x: list(v[2]) for x, v in self.deployments.items()}
        openx: dict[tuple[str, str], tuple[int, int]] = {}

        def sla(sev: int) -> int:
            return 7 if sev >= 90 else 30 if sev >= 70 else 90 if sev >= 40 else 180

        def refresh(day: int) -> None:
            holding: set[tuple[str, str]] = set()
            for dep, run in running.items():
                for (eco, pkg), (_t, pv) in run.items():
                    for aid, a in advs.items():
                        if (a["eco"], a["pkg"]) == (eco, pkg) and version_in_ranges(eco, pv, a["parsed"]):
                            holding.add((dep, aid))
            for k in list(openx):
                if k not in holding:
                    del openx[k]
            for k in holding:
                if k not in openx:
                    openx[k] = (day, day + sla(advs[k[1]]["sev"]))

        for ev in self.events:
            if ev["day"] > d:
                continue
            t = ev["t"]
            if t == "release":
                pv = parse_version(ev["eco"], ev["ver"])
                releases[(ev["eco"], ev["pkg"], pv.canon_key)] = list(ev["requires"])
            elif t == "advisory":
                parsed = [
                    (None if r["introduced"] is None else parse_version(ev["eco"], r["introduced"]),
                     None if r["fixed"] is None else parse_version(ev["eco"], r["fixed"]))
                    for r in ev["ranges"]
                ]
                advs[ev["aid"]] = {"eco": ev["eco"], "pkg": ev["pkg"], "parsed": parsed, "sev": ev["sev"], "exploited": None}
                refresh(ev["day"])
            elif t == "exploited":
                advs[ev["aid"]]["exploited"] = ev["day"]
            elif t == "scan":
                run = {}
                for eco, pkg, ver in ev["pkgs"]:
                    run[(eco, pkg)] = (ver, parse_version(eco, ver))
                running[ev["dep"]] = run
                last_scan[ev["dep"]] = ev["day"]
                refresh(ev["day"])
            elif t == "change":
                if ev["crit"] is not None:
                    crit[ev["dep"]] = ev["crit"]
                if ev["windows"] is not None:
                    wins[ev["dep"]] = sorted(ev["windows"])
        return {"releases": releases, "advs": advs, "running": running, "last_scan": last_scan,
                "crit": crit, "wins": wins, "open": openx}

    @staticmethod
    def via(w: dict[str, Any], dep: str) -> dict[tuple[str, str], list[str]]:
        run = w["running"][dep]
        nodes = list(run)
        edge: dict[tuple[str, str], set[tuple[str, str]]] = {n: set() for n in nodes}
        for (eco, pkg), (_t, pv) in run.items():
            for name in w["releases"].get((eco, pkg, pv.canon_key), []):
                if (eco, name) in run and name != pkg:
                    edge[(eco, pkg)].add((eco, name))
        incoming = {m for n in nodes for m in edge[n]}
        tops = [n for n in nodes if n not in incoming]
        out: dict[tuple[str, str], set[str]] = {n: set() for n in nodes}
        for top in tops:
            seen = {top}
            todo = [top]
            while todo:
                cur = todo.pop()
                out[cur].add(top[1])
                for m in edge[cur]:
                    if m not in seen:
                        seen.add(m)
                        todo.append(m)
        return {n: sorted(v) for n, v in out.items()}

    def exposures(self, d: int) -> list[dict[str, Any]]:
        w = self.world(d)
        vias = {dep: self.via(w, dep) for dep in self.deployments}
        rows = []
        for (dep, aid), (opened, fix_by) in sorted(w["open"].items()):
            a = w["advs"][aid]
            ver = w["running"][dep][(a["eco"], a["pkg"])][0]
            rows.append({
                "deployment_id": dep, "advisory_id": aid, "ecosystem": a["eco"], "package": a["pkg"],
                "version": ver, "via": vias[dep][(a["eco"], a["pkg"])], "opened_day": opened,
                "fix_by": fix_by, "exploited": a["exploited"] is not None and a["exploited"] <= d,
                "overdue": d > fix_by,
            })
        return rows

    def summary(self, d: int) -> dict[str, int]:
        w = self.world(d)
        rows = self.exposures(d)
        risk = 0
        for r in rows:
            sev = w["advs"][r["advisory_id"]]["sev"]
            risk += w["crit"][r["deployment_id"]] * sev * (10 if r["exploited"] else 1) * (5 if r["overdue"] else 1)
        return {"day": d, "open_exposures": len(rows), "overdue": sum(r["overdue"] for r in rows),
                "exploited_open": sum(r["exploited"] for r in rows), "risk": risk}

    def deployment(self, d: int, dep: str) -> dict[str, Any]:
        w = self.world(d)
        run = w["running"][dep]
        return {
            "deployment_id": dep, "team_id": self.deployments[dep][0], "criticality": w["crit"][dep],
            "windows": w["wins"][dep],
            "packages": [{"ecosystem": e, "package": p, "version": run[(e, p)][0]} for e, p in sorted(run)],
            "last_scan_day": w["last_scan"][dep],
        }


def run_random_differential(tmp: str, seed: int) -> int:
    rnd = random.Random(seed)
    deps = {"d1": ("t1", 2, [0]), "d2": ("t1", 3, [1]), "d3": ("t2", 1, [2]), "d4": ("t2", 5, [3, 4]), "d5": ("t1", 4, [5])}
    env = Env(find_free_port(), tmp, [(k, v[0], v[1], v[2]) for k, v in deps.items()])
    oracle = Oracle(deps)
    try:
        names = ["a", "b", "c", "d", "e", "f"]
        plain_vs = ["1.0.0", "1.1.0", "1.2.0", "2.0.0", "2.1.0"]
        heron_vs = ["1.0", "1.0.0", "1.1", "1.1.0.0", "2.0", "2.0rc1", "2.1"]
        released: dict[tuple[str, str], list[str]] = {}
        adv_n = 0
        exploited: set[str] = set()
        adv_ids: list[str] = []
        day = 0
        accepted = 0
        for step in range(220):
            day += rnd.choice([0, 0, 0, 1, 1, 2])
            kind = rnd.choices(["release", "advisory", "exploited", "scan", "change", "dup"], [26, 12, 5, 40, 10, 3])[0]
            eco = rnd.choice(["plain", "heron"])
            vs = plain_vs if eco == "plain" else heron_vs
            if kind == "release":
                pkg = rnd.choice(names)
                ver = rnd.choice(vs)
                others = [n for n in names if n != pkg]
                req = [{"package": n, "range": rng(None, None) if rnd.random() < 0.5 else rng(rnd.choice(vs[:2]), rnd.choice(vs[3:]))}
                       for n in rnd.sample(others, rnd.choice([0, 0, 1, 2, 3]))]
                for r_ in req:
                    if r_["range"]["introduced"] is not None:
                        a_, b_ = parse_version(eco, r_["range"]["introduced"]), parse_version(eco, r_["range"]["fixed"])
                        if not a_ < b_:
                            r_["range"] = rng(None, None)
                st, b = env.release(pkg, ver, day, eco=None if eco == "plain" else eco, requires=req)
                if st == 201:
                    oracle.add(t="release", day=day, eco=eco, pkg=pkg, ver=ver, requires=[r_["package"] for r_ in req])
                    released.setdefault((eco, pkg), []).append(ver)
                    accepted += 1
                else:
                    assert st == 409, (st, b)
            elif kind == "advisory":
                pkg = rnd.choice(names)
                lo, hi = sorted(rnd.sample(range(len(vs)), 2))
                cand = rnd.choice([rng(None, vs[hi]), rng(vs[lo], None), rng(vs[lo], vs[hi]), rng(None, None)])
                if cand["introduced"] and cand["fixed"] and not parse_version(eco, cand["introduced"]) < parse_version(eco, cand["fixed"]):
                    cand = rng(None, None)
                adv_n += 1
                aid = f"ADV-{adv_n}"
                sev = rnd.choice([10, 45, 75, 95])
                st, b = env.advisory(aid, pkg, [cand], day, sev=sev, eco=None if eco == "plain" else eco)
                assert st == 201, (st, b)
                oracle.add(t="advisory", day=day, aid=aid, eco=eco, pkg=pkg, ranges=[cand], sev=sev)
                adv_ids.append(aid)
                accepted += 1
            elif kind == "exploited" and adv_ids:
                aid = rnd.choice(adv_ids)
                st, b = env.exploited(aid, day)
                if aid in exploited:
                    assert_error(st, b, 409, "already_exploited", "dup exploit")
                else:
                    assert st == 200, (st, b)
                    exploited.add(aid)
                    oracle.add(t="exploited", day=day, aid=aid)
                    accepted += 1
            elif kind == "scan":
                dep = rnd.choice(list(deps))
                pkgs: list[tuple[str, str, str]] = []
                for (e_, p_), vers in sorted(released.items()):
                    if rnd.random() < 0.5:
                        pkgs.append((e_, p_, rnd.choice(vers)))
                if rnd.random() < 0.05:
                    pkgs = []
                st, b = env.scan(dep, day, pkgs)
                assert st == 200, (st, b)
                oracle.add(t="scan", day=day, dep=dep, pkgs=pkgs)
                accepted += 1
            elif kind == "change":
                dep = rnd.choice(list(deps))
                crit = rnd.choice([None, 1, 2, 3, 4, 5])
                win = rnd.choice([None, [0], [1, 3], [2, 4, 6]])
                if crit is None and win is None:
                    crit = 3
                st, b = env.change(dep, day, crit=crit, windows=win)
                assert st == 200, (st, b)
                oracle.add(t="change", day=day, dep=dep, crit=crit, windows=win)
                accepted += 1
            elif kind == "dup" and released:
                (e_, p_), vers = rnd.choice(sorted(released.items()))
                st, b = env.release(p_, vers[0], day, eco=None if e_ == "plain" else e_)
                assert_error(st, b, 409, "already_released", "dup release")
        highest = env.get("/summary")[1]["day"]
        assert highest == day or highest <= day
        for d in range(0, highest + 1):
            exp = oracle.exposures(d)
            got = env.exposures(f"as_of={d}&limit=500")
            assert got == exp, f"seed {seed} as_of={d}\n got={got}\n exp={exp}"
            assert env.get(f"/summary?as_of={d}")[1] == oracle.summary(d), f"seed {seed} summary as_of={d}"
            for dep in deps:
                st, b = env.get(f"/deployments/{dep}?as_of={d}")
                assert st == 200 and b["deployment"] == oracle.deployment(d, dep), f"seed {seed} {dep} as_of={d}: {b} vs {oracle.deployment(d, dep)}"
        # as_of at the highest day equals the live response
        live = env.exposures("limit=500")
        assert live == env.exposures(f"as_of={highest}&limit=500") == oracle.exposures(highest)
        assert env.get("/summary")[1] == env.get(f"/summary?as_of={highest}")[1]
        for dep in deps:
            assert env.get(f"/deployments/{dep}")[1] == env.get(f"/deployments/{dep}?as_of={highest}")[1]
        # all of it again after SIGKILL
        env.kill_and_restart()
        for d in range(0, highest + 1, max(1, highest // 8)):
            assert env.exposures(f"as_of={d}&limit=500") == oracle.exposures(d)
            assert env.get(f"/summary?as_of={d}")[1] == oracle.summary(d)
        return accepted
    finally:
        env.close()


# --------------------------------------------------------------------------- D: scale + concurrency


def test_max_scale_and_concurrency(tmp: str) -> dict[str, float]:
    rnd = random.Random(7)
    n_dep, n_pkg, n_ver, n_adv, n_days = 300, 100, 30, 600, 180
    teams = [f"t{i}" for i in range(20)]
    deps = [(f"dep-{i:03d}", teams[i % 20], 1 + i % 5, [i % 7]) for i in range(n_dep)]
    env = Env(find_free_port(), tmp, deps)
    timings: dict[str, float] = {}
    try:
        pkgs = [f"pkg-{i:03d}" for i in range(n_pkg)]
        t_build = time.perf_counter()
        # releases spread over days 0..~89 (30 per package), some with requires
        schedule: dict[int, list[tuple[str, str]]] = {}
        for p in pkgs:
            for v in range(n_ver):
                schedule.setdefault(rnd.randrange(0, 90), []).append((p, f"1.{v}.0"))
        advs = [(f"ADV-{i:04d}", rnd.choice(pkgs), rnd.randrange(0, n_days)) for i in range(n_adv)]
        adv_by_day: dict[int, list[tuple[str, str]]] = {}
        for a, p, dd in advs:
            adv_by_day.setdefault(dd, []).append((a, p))
        released_ver: dict[str, list[str]] = {p: [] for p in pkgs}
        # scans: each deployment scanned 6 times between day 10 and 179
        scan_days: dict[int, list[str]] = {}
        for dep, *_ in deps:
            for _ in range(6):
                scan_days.setdefault(rnd.randrange(10, n_days), []).append(dep)
        c = env.c
        n = 0
        for day in range(n_days):
            for p, ver in schedule.get(day, []):
                req = []
                if rnd.random() < 0.3:
                    req = [{"package": q, "range": rng("1.0.0", "1.20.0")} for q in rnd.sample([x for x in pkgs if x != p], rnd.randint(1, 10))]
                st, b = c.request("POST", "/releases", {"package": p, "version": ver, "day": day, "requires": req}, token="feed", idem_key=f"r{n}")
                assert st == 201, (st, b)
                released_ver[p].append(ver)
                n += 1
            for a, p in adv_by_day.get(day, []):
                lo = rnd.randrange(0, 15)
                hi = lo + rnd.randrange(1, 15)
                st, b = c.request("POST", "/advisories", {"advisory_id": a, "package": p, "ranges": [rng(f"1.{lo}.0", f"1.{hi}.0")], "severity": rnd.choice([30, 60, 80, 95]), "likelihood": 100, "day": day}, token="feed", idem_key=f"a{n}")
                assert st == 201, (st, b)
                n += 1
            if day % 25 == 24:
                aid = advs[day][0]
                st, b = c.request("POST", f"/advisories/{aid}/exploited", {"day": day}, token="feed", idem_key=f"x{n}")
                n += 1
            for dep in scan_days.get(day, []):
                avail = [p for p in pkgs if released_ver[p]]
                chosen = rnd.sample(avail, min(30, len(avail)))
                body = {"day": day, "packages": [{"package": p, "version": rnd.choice(released_ver[p])} for p in chosen]}
                st, b = c.request("POST", f"/deployments/{dep}/scans", body, token="scan", idem_key=f"s{n}")
                assert st == 200, (st, b)
                n += 1
            if day in (60, 120):
                st, b = c.request("POST", f"/deployments/{deps[day][0]}/changes", {"day": day, "criticality": 5}, token="ops", idem_key=f"c{n}")
                assert st == 200
                n += 1
        timings["build_s"] = time.perf_counter() - t_build
        st, summ_now = c.request("GET", "/summary", token="ops")
        assert st == 200 and summ_now["day"] >= 150
        assert summ_now["open_exposures"] > 1000, summ_now

        def timed(path: str, token: str = "ops") -> Any:
            best = 0.0
            for _ in range(3):
                st, b = c.request("GET", path, token=token)
                assert st == 200, (path, st, b)
                best = max(best, c.last_ms)
            assert best < LATENCY_BUDGET_MS, f"{path}: {best:.1f}ms >= {LATENCY_BUDGET_MS}ms"
            timings[path.split("?")[0] + (" as_of" if "as_of" in path else "")] = max(timings.get(path.split("?")[0] + (" as_of" if "as_of" in path else ""), 0.0), best)
            return b

        for d in (0, 30, 90, 150):
            timed(f"/summary?as_of={d}")
            timed(f"/exposures?as_of={d}&limit=500")
            timed(f"/exposures?as_of={d}&limit=500&ecosystem=plain&deployment_id=dep-007")
            timed(f"/deployments/dep-007?as_of={d}")
        timed("/summary")
        timed("/exposures?limit=500")
        # last as_of before highest equals consistent counts; highest equals live
        hd = summ_now["day"]
        assert timed(f"/summary?as_of={hd}") == summ_now
        assert timed(f"/exposures?as_of={hd}&limit=500") == timed("/exposures?limit=500")
        # page through the live exposures with via: every row has a sorted unique via
        total = 0
        after = ""
        while True:
            b = timed(f"/exposures?limit=500&as_of={hd - 1}" + (f"&after={after}" if after else ""))
            for e in b["exposures"]:
                assert e["via"] == sorted(set(e["via"]))
            total += len(b["exposures"])
            if not b["has_more"]:
                break
            last = b["exposures"][-1]
            after = f"{last['deployment_id']}/{last['advisory_id']}"
        assert total == timed(f"/summary?as_of={hd - 1}")["open_exposures"]

        # ---- 50 in flight: reads (as_of) and idempotent writes together -------------
        errors: list[str] = []
        lat: list[float] = []
        lock = threading.Lock()
        base_day = hd
        results: dict[str, list[tuple[int, str]]] = {}

        def worker(i: int) -> None:
            cl = Client(env.port, timeout=10.0)
            try:
                for j in range(6):
                    t0 = time.perf_counter()
                    mode = (i + j) % 5
                    if mode == 0:
                        st, b = cl.request("GET", f"/exposures?limit=100&as_of={(i * 3 + j) % (base_day + 1)}", token="ops")
                        exp = {200}
                    elif mode == 1:
                        st, b = cl.request("GET", f"/summary?as_of={(i * 7 + j) % (base_day + 1)}", token="ops")
                        exp = {200}
                    elif mode == 2:
                        st, b = cl.request("GET", f"/deployments/dep-{(i * 5) % n_dep:03d}?as_of={(i + j) % (base_day + 1)}", token="ops")
                        exp = {200}
                    elif mode == 3:
                        key = f"conc-{i % 7}"  # shared keys across threads: all replays identical
                        st, b = cl.request("POST", "/releases", {"package": "conc-pkg", "version": f"9.{i % 7}.0", "day": base_day, "requires": []}, token="feed", idem_key=key)
                        exp = {201}
                        with lock:
                            results.setdefault(key, []).append((st, json.dumps(b, sort_keys=True)))
                    else:
                        dep = f"dep-{(i * 11 + j) % n_dep:03d}"
                        st, b = cl.request("POST", f"/deployments/{dep}/changes", {"day": base_day, "criticality": 1 + (i + j) % 5}, token="ops", idem_key=f"conc-chg-{i}-{j}")
                        exp = {200}
                    ms = (time.perf_counter() - t0) * 1000.0
                    with lock:
                        lat.append(ms)
                        if st not in exp:
                            errors.append(f"worker {i} mode {mode}: {st} {b}")
            finally:
                cl.close()

        threads = [threading.Thread(target=worker, args=(i,)) for i in range(50)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=60)
        assert not errors, errors[:5]
        assert len(lat) == 300
        for key, vals in results.items():
            assert len(set(vals)) == 1, f"idempotent replays differ for {key}: {set(vals)}"
        timings["50-in-flight max ms"] = max(lat)
        assert max(lat) < 2500.0, f"50-in-flight max {max(lat):.1f}ms"
        # final consistency: as_of(highest) == live after the mix
        hd2 = env.get("/summary")[1]["day"]
        assert env.get(f"/summary?as_of={hd2}")[1] == env.get("/summary")[1]
        assert env.exposures(f"as_of={hd2}&limit=500") == env.exposures("limit=500")
        # history survives SIGKILL at scale
        want = (env.get("/summary?as_of=100")[1], env.exposures("as_of=100&limit=500"), env.get("/deployments/dep-001?as_of=100")[1])
        env.kill_and_restart()
        got = (env.get("/summary?as_of=100")[1], env.exposures("as_of=100&limit=500"), env.get("/deployments/dep-001?as_of=100")[1])
        assert want == got
        return timings
    finally:
        env.close()


# --------------------------------------------------------------------------- main


def main() -> None:
    t0 = time.time()
    with tempfile.TemporaryDirectory() as tmp:
        d = lambda name: os.path.join(tmp, name)  # noqa: E731
        test_requires_matrix(d("a"))
        print("  A requires matrix ok", flush=True)
        test_via(d("b"))
        print("  B via ok", flush=True)
        test_as_of_story(d("c"))
        print("  C as_of story ok", flush=True)
        total = 0
        for seed in (1, 2, 3, 4):
            total += run_random_differential(d(f"r{seed}"), seed)
        print(f"  C2 differential vs oracle ok ({total} accepted events, 4 seeds)", flush=True)
        timings = test_max_scale_and_concurrency(d("s"))
        print("  D scale/concurrency ok", flush=True)
    summary = ", ".join(f"{k}={v:.1f}" for k, v in sorted(timings.items()))
    print(f"S3.1 CHECK PASSED in {time.time() - t0:.0f}s: requires matrix, via, as_of story, differential oracle, SIGKILL, 50-in-flight, max-scale ({summary})")


if __name__ == "__main__":
    main()

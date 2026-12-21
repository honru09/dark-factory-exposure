#!/usr/bin/env python3
"""Clean-state, offline verification suite for Stage 4, sub-stage S4.3.

Covers:
  A: Full Stage-4 v4 export -> reset -> import round-trip & SIGKILL durability:
     - Empty boot v4 round-trip
     - 4 ecosystems, requires, yanks, freezes, token rotation, plans, 409 conflicts
     - Amendments (same-day + multi-day, ranges + severity), withdrawals, late exploits (since)
     - Late scans (within 14d, opening/closing/splitting exposures, later-dated release via)
     - Overlapping acceptances (incl. until=MAX_INT64 & acceptance on later-withdrawn advisory)
     - Deterministic byte-identical re-export + SHA-256 checksum
     - Bit-exact parity across ALL (as_of, known) pairs (summary, ops/team exposures, deployments)
     - Verbatim §12 idempotency replay across rotated tokens + 409 idempotency_key_reuse
     - Identical continuation post-import (late scans, acceptances, amendments, plans)
     - MAX_INT64 day & dynamic fix_by round-trip; reset clears all three floors & day_rise
  B: Live stage-3/ -> stage-4/ upgrade (plus two-hop v2 -> v3 -> v4 floor preservation):
     - Empty post-boot Stage-3 export imports cleanly into Stage-4
     - Rich Stage-3 workload (4 ecosystems, requires, yanks, freezes, same-day multi-scans,
       exposure close+reopen, changes, token rotation, coordinated plans, 409 conflicts)
     - Preserves min_as_of_day (0 for pure v3; >0 for v2->v3->v4!), sets
       min_known_day = min_scan_day = imported_highest, next_seq = 0, day_rise = []
     - Exact floor & check-order precedence (401 > 403 > 404 > 422 > known < min_known_day;
       POST /scans day < min_scan_day -> 409 stale_time even within 14d!)
     - Verbatim byte-for-byte §12 replay of all pre-export Stage-3 responses
     - Seamless Stage-4 continuation (amend/withdraw imported advisories, late exploit since,
       acceptances, late scans >= imported_highest, bitemporal known, plans) & v4 re-export + SIGKILL
  C: Live stage-2/ -> stage-4/ and stage-1/ -> stage-4/ upgrades:
     - All three floors set to imported_highest, verbatim §12 replays, continuation & v4 re-export
  D: Exhaustive adversarial invalid/corrupt/tampered import matrix (422 validation_failed)
     across v4, v3, v2, v1 verifying atomic rollback (live DB completely untouched)
  E: Max-scale Stage-4 transfer latency (export < 1s, import < 10s) & bitemporal read parity

Run offline:
    PYTHONDONTWRITEBYTECODE=1 unshare -rn sh -c 'ip link set lo up && python3 -S stage-4/checks/check_s4_3.py'
"""

from __future__ import annotations

import copy
import hashlib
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

STAGE4_DIR = Path(__file__).resolve().parent.parent
REPO_ROOT = STAGE4_DIR.parent
STAGE3_DIR = REPO_ROOT / "stage-3"
STAGE2_DIR = REPO_ROOT / "stage-2"
STAGE1_DIR = REPO_ROOT / "stage-1"

ECOSYSTEMS = ("plain", "wren", "heron", "crane")
MAX_INT64 = (1 << 63) - 1


def find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def start_server(
    stage_dir: Path, port: int, data_dir: str
) -> subprocess.Popen[bytes]:
    env = os.environ.copy()
    env["PORT"] = str(port)
    env["HOST"] = "127.0.0.1"
    env["DATA_DIR"] = data_dir
    env["PYTHONPATH"] = str(stage_dir)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    proc = subprocess.Popen(
        [sys.executable, "-S", "-m", "exposure"],
        cwd=str(stage_dir),
        env=env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
    )
    deadline = time.monotonic() + 15.0
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            err = proc.stderr.read().decode("utf-8", "replace") if proc.stderr else ""
            raise RuntimeError(
                f"Server ({stage_dir.name}) exited early ({proc.returncode}): {err}"
            )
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
    raise RuntimeError(f"Server ({stage_dir.name}) did not become healthy within 15s")


def stop_server(proc: subprocess.Popen[bytes], sig: int = signal.SIGTERM) -> None:
    if proc.poll() is None:
        proc.send_signal(sig)
        try:
            proc.wait(timeout=5.0)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5.0)


class Client:
    def __init__(self, port: int, timeout: float = 30.0) -> None:
        self.port = port
        self.timeout = timeout
        self._conn = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
        self.last_ms = 0.0

    def close(self) -> None:
        self._conn.close()

    def request_raw(
        self,
        method: str,
        path: str,
        payload: Any = None,
        *,
        token: str | None = None,
        idem_key: str | None = None,
        raw_body: bytes | None = None,
    ) -> tuple[int, bytes]:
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
        return resp.status, data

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
        st, data = self.request_raw(
            method, path, payload, token=token, idem_key=idem_key, raw_body=raw_body
        )
        return st, (json.loads(data.decode("utf-8")) if data else None)


def assert_error(
    st: int, body: Any, expected_status: int, expected_code: str, ctx: str
) -> None:
    assert st == expected_status, f"{ctx}: expected {expected_status}, got {st} ({body})"
    assert isinstance(body, dict) and "error" in body, f"{ctx}: malformed error {body}"
    assert body["error"]["code"] == expected_code, (
        f"{ctx}: expected {expected_code!r}, got {body['error']['code']!r}"
    )


def canonical_json(obj: Any) -> str:
    return json.dumps(
        obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
    )


def resign(doc: dict[str, Any]) -> dict[str, Any]:
    out = copy.deepcopy(doc)
    out["checksum"] = hashlib.sha256(
        canonical_json(out["state"]).encode("utf-8")
    ).hexdigest()
    return out


def rng(i: str | None, f: str | None) -> dict[str, Any]:
    return {"introduced": i, "fixed": f}


def req(pkg: str, i: str | None = None, f: str | None = None) -> dict[str, Any]:
    return {"package": pkg, "range": rng(i, f)}


# --------------------------------------------------------------------------- A: Stage-4 v4 round-trip & SIGKILL


def test_v4_roundtrip_and_sigkill() -> tuple[dict[str, Any], dict[str, Any]]:
    """Full Stage-4 v4 export -> reset/import round-trip, bitemporal parity, SIGKILL, MAX_INT64."""
    with (
        tempfile.TemporaryDirectory(prefix="s43-v4a-") as da,
        tempfile.TemporaryDirectory(prefix="s43-v4b-") as db,
    ):
        pa, pb = find_free_port(), find_free_port()
        proca = start_server(STAGE4_DIR, pa, da)
        procb = start_server(STAGE4_DIR, pb, db)
        try:
            ca, cb = Client(pa), Client(pb)
            try:
                # 0. Empty boot export -> import round-trip
                st, empty_bytes = ca.request_raw("GET", "/_test/export")
                assert st == 200
                empty_doc = json.loads(empty_bytes)
                assert empty_doc["format"] == "exposure-stage4-export"
                assert empty_doc["schema_version"] == 4
                assert empty_doc["state"]["next_seq"] == 0
                assert empty_doc["state"]["day_rise"] == []
                assert empty_doc["state"]["acceptances"] == []
                assert empty_doc["state"]["advisory_revisions"] == []
                assert cb.request("POST", "/_test/import", raw_body=empty_bytes)[0] == 204
                assert cb.request_raw("GET", "/_test/export")[1] == empty_bytes

                # 1. Reset A and run rich Stage-4 workload across days 0..16
                reset_payload = {
                    "teams": [
                        {"team_id": "alpha", "token": "ta-1"},
                        {"team_id": "beta", "token": "tb-1"},
                    ],
                    "deployments": [
                        {"deployment_id": "d1", "team_id": "alpha", "criticality": 5, "windows": [0, 1, 2, 3, 4, 5, 6]},
                        {"deployment_id": "d2", "team_id": "beta", "criticality": 3, "windows": [0, 2, 4, 6]},
                        {"deployment_id": "d-empty", "team_id": "alpha", "criticality": 2, "windows": [0, 1, 2, 3, 4, 5, 6]},
                        {"deployment_id": "d-unscanned", "team_id": "beta", "criticality": 1, "windows": [0]},
                    ],
                    "feed_token": "f-1",
                    "scanner_token": "s-1",
                    "ops_token": "o-1",
                }
                assert ca.request("POST", "/_test/reset", reset_payload)[0] == 204

                recorded: list[tuple[str, str, Any, str, str, int, bytes]] = []

                def rec(method: str, path: str, body: Any, tok: str, ik: str, want: int) -> Any:
                    st_r, raw_r = ca.request_raw(method, path, body, token=tok, idem_key=ik)
                    assert st_r == want, f"v4 {method} {path} ({ik}): got {st_r} {raw_r!r}"
                    recorded.append((method, path, body, tok, ik, st_r, raw_r))
                    return json.loads(raw_r.decode("utf-8"))

                # Day 0: releases across 4 ecosystems with requires
                rec("POST", "/releases", {"ecosystem": "wren", "package": "libz", "version": "1.0.0", "day": 0}, "f-1", "r-w1", 201)
                rec("POST", "/releases", {"ecosystem": "wren", "package": "libz", "version": "1.2.0+b1", "day": 0}, "f-1", "r-w2", 201)
                rec("POST", "/releases", {"ecosystem": "wren", "package": "libz", "version": "2.0.0", "day": 0}, "f-1", "r-w3", 201)
                rec("POST", "/releases", {"ecosystem": "wren", "package": "app", "version": "1.0.0", "day": 0, "requires": [req("libz", None, "2.0.0")]}, "f-1", "r-app1", 201)
                rec("POST", "/releases", {"ecosystem": "heron", "package": "pylib", "version": "1.0", "day": 0}, "f-1", "r-h1", 201)
                rec("POST", "/releases", {"ecosystem": "heron", "package": "pylib", "version": "2.0", "day": 0}, "f-1", "r-h2", 201)
                rec("POST", "/releases", {"ecosystem": "crane", "package": "clib", "version": "1.0", "day": 0}, "f-1", "r-c1", 201)
                rec("POST", "/releases", {"ecosystem": "crane", "package": "clib", "version": "2.0", "day": 0}, "f-1", "r-c2", 201)
                rec("POST", "/releases", {"ecosystem": "plain", "package": "core", "version": "1.0.0", "day": 0}, "f-1", "r-p1", 201)
                rec("POST", "/releases", {"ecosystem": "plain", "package": "core", "version": "2.0.0", "day": 0}, "f-1", "r-p2", 201)

                # Day 2: advisories + initial scans
                rec("POST", "/advisories", {"advisory_id": "A-AMEND", "ecosystem": "wren", "package": "libz", "ranges": [rng(None, "1.2.0")], "severity": 50, "likelihood": 400, "day": 2}, "f-1", "a-1", 201)
                rec("POST", "/advisories", {"advisory_id": "A-WITHDRAW", "ecosystem": "heron", "package": "pylib", "ranges": [rng(None, "2.0.0")], "severity": 80, "likelihood": 300, "day": 2}, "f-1", "a-2", 201)
                rec("POST", "/advisories", {"advisory_id": "A-EXP", "ecosystem": "crane", "package": "clib", "ranges": [rng(None, "0:2.0-0")], "severity": 75, "likelihood": 600, "day": 2}, "f-1", "a-3", 201)
                rec("POST", "/advisories", {"advisory_id": "A-ACC", "ecosystem": "plain", "package": "core", "ranges": [rng(None, "2.0.0")], "severity": 95, "likelihood": 800, "day": 2}, "f-1", "a-4", 201)

                rec("POST", "/deployments/d1/scans", {"day": 2, "packages": [
                    {"ecosystem": "wren", "package": "libz", "version": "1.0.0"},
                    {"ecosystem": "wren", "package": "app", "version": "1.0.0"},
                    {"ecosystem": "heron", "package": "pylib", "version": "1.0.0"},
                    {"ecosystem": "crane", "package": "clib", "version": "0:1.0-0"},
                    {"ecosystem": "plain", "package": "core", "version": "1.0.0"},
                ]}, "s-1", "sc-d1-2", 200)
                rec("POST", "/deployments/d-empty/scans", {"day": 2, "packages": []}, "s-1", "sc-de-2", 200)

                # Day 5: overlapping acceptances on A-ACC (incl. MAX_INT64) + acceptance on A-WITHDRAW before withdrawal!
                rec("POST", "/acceptances", {"deployment_id": "d1", "advisory_id": "A-ACC", "until": 10, "day": 5}, "ta-1", "acc-1", 201)
                rec("POST", "/acceptances", {"deployment_id": "d1", "advisory_id": "A-ACC", "until": 14, "day": 5}, "o-1", "acc-2", 201)
                rec("POST", "/acceptances", {"deployment_id": "d1", "advisory_id": "A-WITHDRAW", "until": 30, "day": 5}, "ta-1", "acc-w", 201)
                rec("POST", "/acceptances", {"deployment_id": "d1", "advisory_id": "A-EXP", "until": MAX_INT64, "day": 5}, "o-1", "acc-max", 201)

                # Day 7: same-day double amendment (ranges then severity) on A-AMEND + freeze + yank
                rec("POST", "/advisories/A-AMEND/amendments", {"day": 7, "ranges": [rng(None, "2.0.0")]}, "f-1", "am-1", 200)
                rec("POST", "/advisories/A-AMEND/amendments", {"day": 7, "severity": 92}, "f-1", "am-2", 200)
                rec("POST", "/yanks", {"ecosystem": "wren", "package": "libz", "version": "2.0.0", "day": 7}, "f-1", "yk-1", 200)
                rec("POST", "/freezes", {"deployment_id": "d2", "from": 8, "until": 12, "day": 7}, "tb-1", "fr-1", 201)

                # Day 9: withdraw A-WITHDRAW + same-day double change on d1
                rec("POST", "/advisories/A-WITHDRAW/withdrawal", {"day": 9}, "f-1", "wd-1", 200)
                rec("POST", "/advisories/A-WITHDRAW/amendments", {"day": 9, "severity": 10}, "f-1", "wd-err", 409)
                rec("POST", "/deployments/d1/changes", {"day": 9, "criticality": 4}, "o-1", "ch-1", 200)
                rec("POST", "/deployments/d1/changes", {"day": 9, "criticality": 5, "windows": [0, 1, 2, 3, 4, 5, 6]}, "o-1", "ch-2", 200)

                # Day 11: token rotation + release of a later-dated wren gateway requiring libz
                rec("POST", "/tokens", {"day": 11, "role": "feed", "token": "f-2"}, "o-1", "rot-f", 200)
                rec("POST", "/tokens", {"day": 11, "team_id": "alpha", "token": "ta-2"}, "o-1", "rot-a", 200)
                rec("POST", "/releases", {"ecosystem": "wren", "package": "gw", "version": "1.0.0", "day": 11, "requires": [req("libz", None, "2.0.0")]}, "f-2", "r-gw1", 201)

                # Day 12: scan d2 with libz 1.2.0+b1 (exposed to amended A-AMEND) + plan on day 12
                rec("POST", "/deployments/d2/scans", {"day": 12, "packages": [
                    {"ecosystem": "wren", "package": "libz", "version": "1.2.0+b1"},
                ]}, "s-1", "sc-d2-12", 200)
                rec("POST", "/plans", {"day": 12, "slots": 3}, "o-1", "pl-12", 201)
                rec("POST", "/plans", {"day": 12, "slots": 3}, "o-1", "pl-12-dup", 409)

                # Day 15: late exploit with since=4 on A-EXP + late scans on d1 (day 4 & day 6 & day 10)
                # referencing later-dated gw 1.0.0 and splitting/closing/reopening exposures!
                rec("POST", "/advisories/A-EXP/exploited", {"day": 15, "since": 4}, "f-2", "ex-late", 200)
                rec("POST", "/deployments/d1/scans", {"day": 4, "packages": [
                    {"ecosystem": "wren", "package": "libz", "version": "1.2.0+b1"},
                    {"ecosystem": "wren", "package": "gw", "version": "1.0.0"},
                    {"ecosystem": "heron", "package": "pylib", "version": "1.0.0"},
                    {"ecosystem": "crane", "package": "clib", "version": "0:1.0-0"},
                    {"ecosystem": "plain", "package": "core", "version": "1.0.0"},
                ]}, "s-1", "sc-d1-late4", 200)
                rec("POST", "/deployments/d1/scans", {"day": 10, "packages": [
                    {"ecosystem": "wren", "package": "libz", "version": "1.0.0"},
                    {"ecosystem": "wren", "package": "app", "version": "1.0.0"},
                    {"ecosystem": "crane", "package": "clib", "version": "0:1.0-0"},
                    {"ecosystem": "plain", "package": "core", "version": "1.0.0"},
                ]}, "s-1", "sc-d1-late10", 200)
                # Late scan beyond 14d (day 0 when highest=15 -> 409 stale_time recorded)
                rec("POST", "/deployments/d1/scans", {"day": 0, "packages": []}, "s-1", "sc-d1-stale0", 409)
                # Acceptance on withdrawn advisory -> 409 not_exposed recorded
                rec("POST", "/acceptances", {"deployment_id": "d1", "advisory_id": "A-WITHDRAW", "until": 20, "day": 15}, "o-1", "acc-wd-409", 409)

                H = 15

                # Export twice -> byte-for-byte identical!
                st1, b_a1 = ca.request_raw("GET", "/_test/export")
                st2, b_a2 = ca.request_raw("GET", "/_test/export")
                assert st1 == 200 and st2 == 200 and b_a1 == b_a2
                doc_a = json.loads(b_a1)
                assert doc_a["format"] == "exposure-stage4-export"
                assert doc_a["schema_version"] == 4
                assert doc_a["state"]["highest_accepted_day"] == H
                assert doc_a["state"]["min_as_of_day"] == 0
                assert doc_a["state"]["min_known_day"] == 0
                assert doc_a["state"]["min_scan_day"] == 0
                assert doc_a["state"]["next_seq"] > 0
                assert len(doc_a["state"]["day_rise"]) >= 6
                assert len(doc_a["state"]["acceptances"]) == 4
                assert len(doc_a["state"]["advisory_revisions"]) == 7  # 4 pub + 2 amend + 1 withdraw

                # Capture full live + ALL (as_of, known) matrix from A!
                live_a = {
                    "summary": ca.request("GET", "/summary", token="o-1")[1],
                    "exp_ops": ca.request("GET", "/exposures", token="o-1")[1],
                    "exp_alpha": ca.request("GET", "/exposures", token="ta-2")[1],
                    "exp_beta": ca.request("GET", "/exposures", token="tb-1")[1],
                    "advs": {
                        aid: ca.request("GET", f"/advisories/{aid}", token="o-1")[1]
                        for aid in ("A-AMEND", "A-WITHDRAW", "A-EXP", "A-ACC")
                    },
                }
                check_days = [0, 2, 4, 5, 7, 9, 10, 11, 12, 14, 15]
                bitemp_a: dict[tuple[int, int | None], Any] = {}
                dep_a: dict[int, Any] = {}
                for d in check_days:
                    dep_a[d] = [
                        ca.request("GET", f"/deployments/{did}?as_of={d}", token="o-1")[1]
                        for did in ("d1", "d2", "d-empty", "d-unscanned")
                    ]
                    bitemp_a[(d, None)] = (
                        ca.request("GET", f"/summary?as_of={d}", token="o-1")[1],
                        ca.request("GET", f"/exposures?as_of={d}", token="o-1")[1],
                        ca.request("GET", f"/exposures?as_of={d}", token="ta-2")[1],
                    )
                    for k in check_days:
                        if k < d:
                            continue
                        bitemp_a[(d, k)] = (
                            ca.request("GET", f"/summary?as_of={d}&known={k}", token="o-1")[1],
                            ca.request("GET", f"/exposures?as_of={d}&known={k}", token="o-1")[1],
                            ca.request("GET", f"/exposures?as_of={d}&known={k}", token="ta-2")[1],
                        )

                # Verify A's own bitemporal known actually distinguishes before vs after late scan/exploit!
                assert bitemp_a[(4, 4)] != bitemp_a[(4, 15)], "expected late scan/exploit to change (4,4) vs (4,15)"

                # 2. Import v4 into fresh server B, then SIGKILL and restart B!
                assert cb.request("POST", "/_test/import", raw_body=b_a1)[0] == 204
                cb.close()
                stop_server(procb, sig=signal.SIGKILL)
                procb = start_server(STAGE4_DIR, pb, db)
                cb = Client(pb)

                # Byte-for-byte identical re-export after SIGKILL!
                st_b, b_b = cb.request_raw("GET", "/_test/export")
                assert st_b == 200 and b_b == b_a1, "v4 re-export after SIGKILL not byte-identical"

                # Verify live parity on B
                live_b = {
                    "summary": cb.request("GET", "/summary", token="o-1")[1],
                    "exp_ops": cb.request("GET", "/exposures", token="o-1")[1],
                    "exp_alpha": cb.request("GET", "/exposures", token="ta-2")[1],
                    "exp_beta": cb.request("GET", "/exposures", token="tb-1")[1],
                    "advs": {
                        aid: cb.request("GET", f"/advisories/{aid}", token="o-1")[1]
                        for aid in ("A-AMEND", "A-WITHDRAW", "A-EXP", "A-ACC")
                    },
                }
                assert live_b == live_a, "live state mismatch after v4 import"

                # Verify ALL (as_of, known) pairs + deployment as_of parity on B!
                for d in check_days:
                    got_dep = [
                        cb.request("GET", f"/deployments/{did}?as_of={d}", token="o-1")[1]
                        for did in ("d1", "d2", "d-empty", "d-unscanned")
                    ]
                    assert got_dep == dep_a[d], f"deployment as_of={d} mismatch"
                    got_asof = (
                        cb.request("GET", f"/summary?as_of={d}", token="o-1")[1],
                        cb.request("GET", f"/exposures?as_of={d}", token="o-1")[1],
                        cb.request("GET", f"/exposures?as_of={d}", token="ta-2")[1],
                    )
                    assert got_asof == bitemp_a[(d, None)], f"as_of={d} mismatch"
                    for k in check_days:
                        if k < d:
                            continue
                        got_k = (
                            cb.request("GET", f"/summary?as_of={d}&known={k}", token="o-1")[1],
                            cb.request("GET", f"/exposures?as_of={d}&known={k}", token="o-1")[1],
                            cb.request("GET", f"/exposures?as_of={d}&known={k}", token="ta-2")[1],
                        )
                        assert got_k == bitemp_a[(d, k)], f"(as_of={d}, known={k}) mismatch"

                # Verify verbatim §12 idempotency replay on B (including rotated tokens & 409s)!
                tok_map = {"f-1": "f-2", "ta-1": "ta-2"}
                for method, path, body, tok, ik, want_st, want_raw in recorded:
                    cur_tok = tok_map.get(tok, tok)
                    st_r, raw_r = cb.request_raw(method, path, body, token=cur_tok, idem_key=ik)
                    assert st_r == want_st and raw_r == want_raw, f"replay {ik} mismatch"
                st_reuse, b_reuse = cb.request(
                    "POST", "/acceptances",
                    {"deployment_id": "d1", "advisory_id": "A-ACC", "until": 99, "day": 5},
                    token="ta-2", idem_key="acc-1",
                )
                assert_error(st_reuse, b_reuse, 409, "idempotency_key_reuse", "v4 key reuse")
                # Old rotated tokens still rejected
                assert_error(*cb.request("GET", "/exposures", token="ta-1"), 401, "unauthenticated", "old ta-1")

                # 3. Continue identically on BOTH A and B (late scan, acceptance, amendment, plan) -> identical!
                for cli in (ca, cb):
                    assert cli.request("POST", "/advisories/A-AMEND/amendments", {"day": 16, "severity": 40}, token="f-2", idem_key="cont-am16")[0] == 200
                    assert cli.request("POST", "/deployments/d2/scans", {"day": 8, "packages": [{"ecosystem": "wren", "package": "libz", "version": "1.0.0"}]}, token="s-1", idem_key="cont-ls8")[0] == 200
                    assert cli.request("POST", "/acceptances", {"deployment_id": "d2", "advisory_id": "A-AMEND", "until": 20, "day": 16}, token="tb-1", idem_key="cont-acc16")[0] == 201
                    assert cli.request("POST", "/plans", {"day": 16, "slots": 2}, token="o-1", idem_key="cont-pl16")[0] == 201
                assert ca.request_raw("GET", "/_test/export")[1] == cb.request_raw("GET", "/_test/export")[1]
                for d_chk in (4, 8, 12, 15, 16):
                    assert ca.request("GET", f"/summary?as_of={d_chk}&known=15", token="o-1")[1] == (
                        cb.request("GET", f"/summary?as_of={d_chk}&known=15", token="o-1")[1]
                    ) if d_chk <= 15 else True
                    assert ca.request("GET", f"/summary?as_of={d_chk}&known=16", token="o-1")[1] == (
                        cb.request("GET", f"/summary?as_of={d_chk}&known=16", token="o-1")[1]
                    )

                # 4. Exact MAX_INT64 day + dynamic fix_by > MAX_INT64 round-trip in v4!
                assert ca.request(
                    "POST", "/advisories",
                    {"advisory_id": "A-MAX", "ecosystem": "plain", "package": "core", "ranges": [rng(None, None)], "severity": 10, "likelihood": 0, "day": MAX_INT64},
                    token="f-2", idem_key="a-max",
                )[0] == 201
                st_m, max_bytes = ca.request_raw("GET", "/_test/export")
                assert st_m == 200
                assert cb.request("POST", "/_test/import", raw_body=max_bytes)[0] == 204
                assert cb.request_raw("GET", "/_test/export")[1] == max_bytes
                st_e, max_exps = cb.request("GET", "/exposures?deployment_id=d1", token="o-1")
                assert st_e == 200
                amax = [e for e in max_exps["exposures"] if e["advisory_id"] == "A-MAX"][0]
                assert amax["fix_by"] == MAX_INT64 + 180 and amax["overdue"] is False

                # 5. Reset clears all three floors (min_as_of_day, min_known_day, min_scan_day) & day_rise!
                d_floored = copy.deepcopy(doc_a)
                d_floored["state"]["min_as_of_day"] = H
                d_floored["state"]["min_known_day"] = H
                d_floored["state"]["min_scan_day"] = H
                d_floored["state"]["day_rise"] = []
                assert cb.request("POST", "/_test/import", resign(d_floored))[0] == 204
                assert_error(*cb.request("GET", "/summary?as_of=0", token="o-1"), 422, "validation_failed", "min_as_of=H")
                assert_error(*cb.request("GET", f"/summary?as_of={H}&known={H - 1}", token="o-1"), 422, "validation_failed", "min_known=H")
                assert_error(
                    *cb.request("POST", "/deployments/d1/scans", {"day": H - 1, "packages": []}, token="s-1", idem_key="fl-scan"),
                    409, "stale_time", "min_scan=H",
                )
                assert cb.request("POST", "/_test/reset", reset_payload)[0] == 204
                assert cb.request("GET", "/summary?as_of=0&known=0", token="o-1")[0] == 200
                st_r, post_reset = cb.request("GET", "/_test/export")
                assert st_r == 200
                assert post_reset["state"]["min_as_of_day"] == 0
                assert post_reset["state"]["min_known_day"] == 0
                assert post_reset["state"]["min_scan_day"] == 0
                assert post_reset["state"]["next_seq"] == 0
                assert post_reset["state"]["day_rise"] == []

                return doc_a, empty_doc
            finally:
                ca.close()
                cb.close()
        finally:
            stop_server(proca)
            stop_server(procb)


# --------------------------------------------------------------------------- B: Live Stage-3 -> Stage-4 upgrade


def test_live_stage3_to_stage4_upgrade() -> dict[str, Any]:
    """Boot real untouched stage-3/, run rich workload, export v3, import into stage-4/."""
    assert (STAGE3_DIR / "exposure" / "__main__.py").exists(), f"missing {STAGE3_DIR}"
    with (
        tempfile.TemporaryDirectory(prefix="s43-s3-") as d3,
        tempfile.TemporaryDirectory(prefix="s43-s4a-") as d4a,
        tempfile.TemporaryDirectory(prefix="s43-s4b-") as d4b,
    ):
        p3, p4a, p4b = find_free_port(), find_free_port(), find_free_port()
        proc3 = start_server(STAGE3_DIR, p3, d3)
        proc4a = start_server(STAGE4_DIR, p4a, d4a)
        proc4b = start_server(STAGE4_DIR, p4b, d4b)
        try:
            c3, c4a, c4b = Client(p3), Client(p4a), Client(p4b)
            try:
                # 0. Empty post-boot Stage-3 export imports cleanly into Stage-4
                st, empty_v3 = c3.request_raw("GET", "/_test/export")
                assert st == 200
                ev3 = json.loads(empty_v3)
                assert ev3["format"] == "exposure-stage3-export" and ev3["schema_version"] == 3
                assert c4a.request("POST", "/_test/import", raw_body=empty_v3)[0] == 204

                # 1. Populate real Stage-3 across days 0..18
                assert c3.request(
                    "POST", "/_test/reset",
                    {
                        "teams": [
                            {"team_id": "alpha", "token": "t3-alpha-1"},
                            {"team_id": "beta", "token": "t3-beta-1"},
                        ],
                        "deployments": [
                            {"deployment_id": "d1", "team_id": "alpha", "criticality": 5, "windows": [0, 1, 2, 3, 4, 5, 6]},
                            {"deployment_id": "d2", "team_id": "beta", "criticality": 3, "windows": [0, 2, 4, 6]},
                            {"deployment_id": "d-empty", "team_id": "alpha", "criticality": 2, "windows": [0, 1, 2, 3, 4, 5, 6]},
                            {"deployment_id": "d-unscanned", "team_id": "beta", "criticality": 1, "windows": [0]},
                        ],
                        "feed_token": "f3-1",
                        "scanner_token": "s3-1",
                        "ops_token": "o3-1",
                    },
                )[0] == 204

                recorded: list[tuple[str, str, Any, str, str, int, bytes]] = []

                def rec(method: str, path: str, body: Any, tok: str, ik: str, want: int) -> Any:
                    st_r, raw_r = c3.request_raw(method, path, body, token=tok, idem_key=ik)
                    assert st_r == want, f"S3 {method} {path} ({ik}): got {st_r} {raw_r!r}"
                    recorded.append((method, path, body, tok, ik, st_r, raw_r))
                    return json.loads(raw_r.decode("utf-8"))

                # Day 0..1: 4 ecosystems + requires
                rec("POST", "/releases", {"ecosystem": "wren", "package": "libz", "version": "1.0.0", "day": 0}, "f3-1", "s3-rw1", 201)
                rec("POST", "/releases", {"ecosystem": "wren", "package": "libz", "version": "1.1.0+b1", "day": 0}, "f3-1", "s3-rw2", 201)
                rec("POST", "/releases", {"ecosystem": "wren", "package": "libz", "version": "2.0.0", "day": 0}, "f3-1", "s3-rw3", 201)
                rec("POST", "/releases", {"ecosystem": "wren", "package": "api", "version": "1.0.0", "day": 0, "requires": [req("libz", None, "1.1.0")]}, "f3-1", "s3-rapi1", 201)
                rec("POST", "/releases", {"ecosystem": "wren", "package": "api", "version": "2.0.0", "day": 0, "requires": [req("libz", "1.1.0", None)]}, "f3-1", "s3-rapi2", 201)
                rec("POST", "/releases", {"ecosystem": "heron", "package": "pypkg", "version": "1.0", "day": 1}, "f3-1", "s3-rh1", 201)
                rec("POST", "/releases", {"ecosystem": "heron", "package": "pypkg", "version": "2.0", "day": 1}, "f3-1", "s3-rh2", 201)
                rec("POST", "/releases", {"ecosystem": "crane", "package": "debpkg", "version": "1.0", "day": 1}, "f3-1", "s3-rc1", 201)
                rec("POST", "/releases", {"ecosystem": "crane", "package": "debpkg", "version": "2.0", "day": 1}, "f3-1", "s3-rc2", 201)
                rec("POST", "/releases", {"ecosystem": "plain", "package": "core", "version": "1.0.0", "day": 1}, "f3-1", "s3-rp1", 201)
                rec("POST", "/releases", {"ecosystem": "plain", "package": "core", "version": "2.0.0", "day": 1}, "f3-1", "s3-rp2", 201)

                # Day 3: advisories (Stage-3 responses have NO amended_day/withdrawn_day!)
                adv_w = rec("POST", "/advisories", {"advisory_id": "A3-W", "ecosystem": "wren", "package": "libz", "ranges": [rng(None, "1.1.0")], "severity": 92, "likelihood": 500, "day": 3}, "f3-1", "s3-aw", 201)
                assert "amended_day" not in adv_w["advisory"] and "withdrawn_day" not in adv_w["advisory"]
                rec("POST", "/advisories", {"advisory_id": "A3-H", "ecosystem": "heron", "package": "pypkg", "ranges": [rng(None, "2.0.0")], "severity": 75, "likelihood": 200, "day": 3}, "f3-1", "s3-ah", 201)
                rec("POST", "/advisories", {"advisory_id": "A3-C", "ecosystem": "crane", "package": "debpkg", "ranges": [rng(None, "0:2.0-0")], "severity": 50, "likelihood": 100, "day": 3}, "f3-1", "s3-ac", 201)
                rec("POST", "/advisories", {"advisory_id": "A3-P", "ecosystem": "plain", "package": "core", "ranges": [rng(None, "2.0.0")], "severity": 80, "likelihood": 300, "day": 3}, "f3-1", "s3-ap", 201)

                # Day 5: scans (incl. empty scan on d-empty)
                rec("POST", "/deployments/d1/scans", {"day": 5, "packages": [
                    {"ecosystem": "wren", "package": "libz", "version": "1.0.0"},
                    {"ecosystem": "wren", "package": "api", "version": "1.0.0"},
                    {"ecosystem": "heron", "package": "pypkg", "version": "1.0.0"},
                    {"ecosystem": "crane", "package": "debpkg", "version": "0:1.0-0"},
                    {"ecosystem": "plain", "package": "core", "version": "1.0.0"},
                ]}, "s3-1", "s3-sc-d1-5", 200)
                rec("POST", "/deployments/d2/scans", {"day": 5, "packages": [
                    {"ecosystem": "wren", "package": "libz", "version": "1.0.0"},
                ]}, "s3-1", "s3-sc-d2-5", 200)
                rec("POST", "/deployments/d-empty/scans", {"day": 5, "packages": []}, "s3-1", "s3-sc-de-5", 200)

                # Day 8: same-day close & reopen of A3-W on d2 + same-day double change on d1
                rec("POST", "/deployments/d2/scans", {"day": 8, "packages": [{"ecosystem": "wren", "package": "libz", "version": "1.1.0+b1"}]}, "s3-1", "s3-sc-d2-8a", 200)
                rec("POST", "/deployments/d2/scans", {"day": 8, "packages": [{"ecosystem": "wren", "package": "libz", "version": "1.0.0"}]}, "s3-1", "s3-sc-d2-8b", 200)
                rec("POST", "/deployments/d1/changes", {"day": 8, "criticality": 3}, "o3-1", "s3-ch-8a", 200)
                rec("POST", "/deployments/d1/changes", {"day": 8, "criticality": 4, "windows": [0, 1, 2, 3, 4, 5, 6]}, "o3-1", "s3-ch-8b", 200)

                # Day 10: exploit A3-W, yank libz 2.0.0, freeze d2 15..20, rotate tokens
                rec("POST", "/advisories/A3-W/exploited", {"day": 10}, "f3-1", "s3-exp-w", 200)
                rec("POST", "/yanks", {"ecosystem": "wren", "package": "libz", "version": "2.0.0", "day": 10}, "f3-1", "s3-yk-w", 200)
                rec("POST", "/freezes", {"deployment_id": "d2", "from": 15, "until": 20, "day": 10}, "t3-beta-1", "s3-fr-d2", 201)
                rec("POST", "/tokens", {"day": 12, "role": "feed", "token": "f3-2"}, "o3-1", "s3-rot-f", 200)
                rec("POST", "/tokens", {"day": 12, "team_id": "alpha", "token": "t3-alpha-2"}, "o3-1", "s3-rot-a", 200)

                # Day 18 (H=18): coordinated plan + recorded 409 conflicts
                rec("POST", "/plans", {"day": 18, "slots": 3}, "o3-1", "s3-pl-18", 201)
                rec("POST", "/plans", {"day": 18, "slots": 3}, "o3-1", "s3-pl-18-dup", 409)
                rec("POST", "/deployments/d1/changes", {"day": 10, "criticality": 2}, "o3-1", "s3-stale", 409)

                H = 18
                # Capture all Stage-3 as_of snapshots across days 0..18
                s3_snaps: dict[int, tuple[Any, Any, list[Any]]] = {}
                for d in (0, 3, 5, 8, 10, 12, 18):
                    s3_snaps[d] = (
                        c3.request("GET", f"/summary?as_of={d}", token="o3-1")[1],
                        c3.request("GET", f"/exposures?as_of={d}", token="o3-1")[1],
                        [
                            c3.request("GET", f"/deployments/{did}?as_of={d}", token="o3-1")[1]
                            for did in ("d1", "d2", "d-empty", "d-unscanned")
                        ],
                    )

                st_e, v3_bytes = c3.request_raw("GET", "/_test/export")
                assert st_e == 200
                v3_doc = json.loads(v3_bytes)
                assert v3_doc["format"] == "exposure-stage3-export" and v3_doc["schema_version"] == 3
                assert v3_doc["state"]["highest_accepted_day"] == H
                assert v3_doc["state"]["min_as_of_day"] == 0

                # 2. Import v3 into Stage-4 A (204)
                assert c4a.request("POST", "/_test/import", raw_body=v3_bytes)[0] == 204

                # Verify Stage-4 export metadata right after v3 import
                st_x, v4_after = c4a.request("GET", "/_test/export")
                assert st_x == 200
                assert v4_after["format"] == "exposure-stage4-export" and v4_after["schema_version"] == 4
                assert v4_after["state"]["highest_accepted_day"] == H
                assert v4_after["state"]["min_as_of_day"] == 0
                assert v4_after["state"]["min_known_day"] == H
                assert v4_after["state"]["min_scan_day"] == H
                assert v4_after["state"]["next_seq"] == 0
                assert v4_after["state"]["day_rise"] == []
                assert v4_after["state"]["acceptances"] == []
                assert len(v4_after["state"]["advisory_revisions"]) == 4
                assert all(r["kind"] == "publish" and r["seq"] == 0 for r in v4_after["state"]["advisory_revisions"])

                # 3. Verify as_of parity across 0..H (with accepted_until: null added on exposures!)
                for d in (0, 3, 5, 8, 10, 12, 18):
                    s3_sum, s3_exp, s3_deps = s3_snaps[d]
                    s4_sum = c4a.request("GET", f"/summary?as_of={d}", token="o3-1")[1]
                    s4_exp = c4a.request("GET", f"/exposures?as_of={d}", token="o3-1")[1]
                    s4_deps = [
                        c4a.request("GET", f"/deployments/{did}?as_of={d}", token="o3-1")[1]
                        for did in ("d1", "d2", "d-empty", "d-unscanned")
                    ]
                    assert s4_sum == s3_sum, f"v3->v4 summary as_of={d}: {s4_sum} != {s3_sum}"
                    assert s4_deps == s3_deps, f"v3->v4 deps as_of={d} mismatch"
                    assert len(s4_exp["exposures"]) == len(s3_exp["exposures"])
                    for e4, e3 in zip(s4_exp["exposures"], s3_exp["exposures"]):
                        assert e4["accepted_until"] is None
                        e4_no_acc = {k: v for k, v in e4.items() if k != "accepted_until"}
                        assert e4_no_acc == e3, (e4_no_acc, e3)
                    # known == H works for every as_of <= H!
                    assert c4a.request("GET", f"/summary?as_of={d}&known={H}", token="o3-1")[1] == s3_sum

                # Advisories show amended_day=None, withdrawn_day=None
                st_a, a3w = c4a.request("GET", "/advisories/A3-W", token="o3-1")
                assert st_a == 200 and a3w["advisory"]["amended_day"] is None and a3w["advisory"]["withdrawn_day"] is None

                # 4. Verify floor enforcement & precedence!
                # known < H (even when as_of <= known < H!) -> 422 validation_failed
                for bad_k in (0, 5, 10, H - 1, H + 1):
                    st_k, b_k = c4a.request("GET", f"/summary?as_of=0&known={bad_k}", token="o3-1")
                    assert_error(st_k, b_k, 422, "validation_failed", f"summary known={bad_k}")
                    st_k, b_k = c4a.request("GET", f"/exposures?as_of=5&known={bad_k}", token="o3-1")
                    assert_error(st_k, b_k, 422, "validation_failed", f"exposures known={bad_k}")
                # Precedence: 401 > 403 > 404 > as_of 422 > known < min_known_day 422
                assert_error(*c4a.request("GET", "/summary?as_of=5&known=10", token="bad"), 401, "unauthenticated", "401 > known floor")
                assert_error(*c4a.request("GET", "/summary?as_of=5&known=10", token="t3-alpha-2"), 403, "forbidden", "403 > known floor")
                assert_error(*c4a.request("GET", "/exposures?deployment_id=ghost&as_of=5&known=10", token="o3-1"), 404, "not_found", "404 > known floor")

                # POST /scans with day < imported_highest (17 < 18, even though 18-14=4 <= 17!) -> 409 stale_time
                for bad_sday in (4, 10, 17):
                    st_s, b_s = c4a.request(
                        "POST", "/deployments/d1/scans",
                        {"day": bad_sday, "packages": []},
                        token="s3-1", idem_key=f"s4-scan-floor-{bad_sday}",
                    )
                    assert_error(st_s, b_s, 409, "stale_time", f"scan day={bad_sday} < min_scan_day={H}")

                # 5. Verbatim byte-for-byte §12 replay of EVERY pre-export Stage-3 response!
                tok_map = {"f3-1": "f3-2", "t3-alpha-1": "t3-alpha-2"}
                for method, path, body, tok, ik, want_st, want_raw in recorded:
                    cur_tok = tok_map.get(tok, tok)
                    st_r, raw_r = c4a.request_raw(method, path, body, token=cur_tok, idem_key=ik)
                    assert st_r == want_st, f"v3 replay {ik}: {st_r} != {want_st}"
                    assert raw_r == want_raw, f"v3 replay {ik}: {raw_r!r} != {want_raw!r}"
                # Key reuse with different body -> 409
                assert_error(
                    *c4a.request("POST", "/advisories/A3-W/exploited", {"day": 10, "since": 10}, token="f3-2", idem_key="s3-exp-w"),
                    409, "idempotency_key_reuse", "v3 key reuse",
                )

                # 6. Two-hop v2 -> v3 -> v4 test: verify v3 with min_as_of_day = 5 preserves min_as_of_day = 5!
                v3_with_floor = copy.deepcopy(v3_doc)
                v3_with_floor["state"]["min_as_of_day"] = 5
                assert c4b.request("POST", "/_test/import", resign(v3_with_floor))[0] == 204
                assert_error(*c4b.request("GET", "/summary?as_of=4", token="o3-1"), 422, "validation_failed", "2hop as_of=4 < 5")
                assert_error(*c4b.request("GET", "/deployments/d1?as_of=4", token="o3-1"), 422, "validation_failed", "2hop dep as_of=4 < 5")
                assert c4b.request("GET", "/summary?as_of=5", token="o3-1")[0] == 200
                assert_error(*c4b.request("GET", "/summary?as_of=5&known=17", token="o3-1"), 422, "validation_failed", "2hop known=17 < 18")
                assert c4b.request("GET", "/summary?as_of=5&known=18", token="o3-1")[0] == 200
                assert_error(
                    *c4b.request("POST", "/deployments/d1/scans", {"day": 17, "packages": []}, token="s3-1", idem_key="2hop-sc17"),
                    409, "stale_time", "2hop scan 17 < 18",
                )

                # 7. Continue quarter seamlessly on Stage-4 A (days 18..25)!
                # Same-day 18 scan succeeds (day == min_scan_day)
                assert c4a.request("POST", "/deployments/d-empty/scans", {"day": 18, "packages": [{"ecosystem": "plain", "package": "core", "version": "1.0.0"}]}, token="s3-1", idem_key="s4-sc-de-18")[0] == 200
                # Day 20: amend A3-H severity 75 -> 95 (changes dynamic fix_by on day 20, NOT on as_of=10!)
                assert c4a.request("POST", "/advisories/A3-H/amendments", {"day": 20, "severity": 95}, token="f3-2", idem_key="s4-am-h")[0] == 200
                # Day 20: withdraw A3-C (still open on as_of=18, closed on day 20!)
                assert c4a.request("POST", "/advisories/A3-C/withdrawal", {"day": 20}, token="f3-2", idem_key="s4-wd-c")[0] == 200
                # Day 22: late exploit on A3-P with since=10!
                assert c4a.request("POST", "/advisories/A3-P/exploited", {"day": 22, "since": 10}, token="f3-2", idem_key="s4-ex-p")[0] == 200
                # Day 22: accept A3-W on d1 until 30
                assert c4a.request("POST", "/acceptances", {"deployment_id": "d1", "advisory_id": "A3-W", "until": 30, "day": 22}, token="t3-alpha-2", idem_key="s4-acc-w")[0] == 201
                # Day 25: advance highest to 25 with a plan, then test late scans!
                assert c4a.request("POST", "/plans", {"day": 25, "slots": 3}, token="o3-1", idem_key="s4-pl-25")[0] == 201
                # Late scan at day 17 -> 409 stale_time (17 < min_scan_day=18 even though 25-14=11 <= 17!)
                assert_error(
                    *c4a.request("POST", "/deployments/d-empty/scans", {"day": 17, "packages": []}, token="s3-1", idem_key="s4-ls-17"),
                    409, "stale_time", "late scan 17 < min_scan_day=18 when highest=25",
                )
                # Late scan at day 19 (>= max(25-14, 18) = 18) succeeds and closes A3-P on d-empty from day 19!
                assert c4a.request(
                    "POST", "/deployments/d-empty/scans",
                    {"day": 19, "packages": [{"ecosystem": "plain", "package": "core", "version": "2.0.0"}]},
                    token="s3-1", idem_key="s4-ls-19",
                )[0] == 200

                # Check bitemporal known=18 vs known=25 on as_of=10 and as_of=19!
                # On as_of=10, known=18: A3-P was NOT yet known exploited; on known=25 it IS!
                e_10_k18 = [e for e in c4a.request("GET", "/exposures?deployment_id=d1&as_of=10&known=18", token="o3-1")[1]["exposures"] if e["advisory_id"] == "A3-P"][0]
                e_10_k25 = [e for e in c4a.request("GET", "/exposures?deployment_id=d1&as_of=10&known=25", token="o3-1")[1]["exposures"] if e["advisory_id"] == "A3-P"][0]
                assert e_10_k18["exploited"] is False and e_10_k25["exploited"] is True
                # On as_of=19, known=19: d-empty still ran core 1.0.0 (exposed to A3-P); on known=25 late scan closed it!
                e_19_k19 = c4a.request("GET", "/exposures?deployment_id=d-empty&as_of=19&known=19", token="o3-1")[1]["exposures"]
                e_19_k25 = c4a.request("GET", "/exposures?deployment_id=d-empty&as_of=19&known=25", token="o3-1")[1]["exposures"]
                assert len(e_19_k19) == 1 and len(e_19_k25) == 0
                # On as_of=10, A3-H still has original severity=75 (SLA 30 -> fix_by=35); live has severity=95 (SLA 7 -> fix_by=12)
                eh_10 = [e for e in c4a.request("GET", "/exposures?deployment_id=d1&as_of=10", token="o3-1")[1]["exposures"] if e["advisory_id"] == "A3-H"][0]
                eh_live = [e for e in c4a.request("GET", "/exposures?deployment_id=d1", token="o3-1")[1]["exposures"] if e["advisory_id"] == "A3-H"][0]
                assert eh_10["fix_by"] == 5 + 30 and eh_live["fix_by"] == 5 + 7

                # 8. Re-export upgraded Stage-4 A as v4 -> import into B + SIGKILL -> byte-identical!
                st_v4, v4_bytes = c4a.request_raw("GET", "/_test/export")
                assert st_v4 == 200
                assert c4b.request("POST", "/_test/import", raw_body=v4_bytes)[0] == 204
                c4b.close()
                stop_server(proc4b, sig=signal.SIGKILL)
                proc4b = start_server(STAGE4_DIR, p4b, d4b)
                c4b = Client(p4b)
                assert c4b.request_raw("GET", "/_test/export")[1] == v4_bytes
                # Pre-upgrade Stage-3 idempotency keys STILL replay verbatim on B after v3 -> v4 -> v4 + SIGKILL!
                for method, path, body, tok, ik, want_st, want_raw in recorded:
                    cur_tok = tok_map.get(tok, tok)
                    st_r, raw_r = c4b.request_raw(method, path, body, token=cur_tok, idem_key=ik)
                    assert st_r == want_st and raw_r == want_raw, f"post-SIGKILL v3 replay {ik} mismatch"

                return v3_doc
            finally:
                c3.close()
                c4a.close()
                c4b.close()
        finally:
            stop_server(proc3)
            stop_server(proc4a)
            stop_server(proc4b)


# --------------------------------------------------------------------------- C: Live Stage-2 & Stage-1 -> Stage-4 upgrades


def test_live_stage2_and_stage1_to_stage4_upgrades() -> tuple[dict[str, Any], dict[str, Any]]:
    """Boot real untouched stage-2/ and stage-1/, export live v2 & v1, import into stage-4/."""
    assert (STAGE2_DIR / "exposure" / "__main__.py").exists(), f"missing {STAGE2_DIR}"
    assert (STAGE1_DIR / "exposure" / "__main__.py").exists(), f"missing {STAGE1_DIR}"
    with (
        tempfile.TemporaryDirectory(prefix="s43-s2-") as d2,
        tempfile.TemporaryDirectory(prefix="s43-s1-") as d1,
        tempfile.TemporaryDirectory(prefix="s43-s4-") as d4,
    ):
        p2, p1, p4 = find_free_port(), find_free_port(), find_free_port()
        proc2 = start_server(STAGE2_DIR, p2, d2)
        proc1 = start_server(STAGE1_DIR, p1, d1)
        proc4 = start_server(STAGE4_DIR, p4, d4)
        try:
            c2, c1, c4 = Client(p2), Client(p1), Client(p4)
            try:
                # ---- Part C1: Stage-2 -> Stage-4 ----
                assert c2.request(
                    "POST", "/_test/reset",
                    {
                        "teams": [{"team_id": "t1", "token": "t2-1"}],
                        "deployments": [
                            {"deployment_id": "d1", "team_id": "t1", "criticality": 4, "windows": [0, 1, 2, 3, 4, 5, 6]},
                            {"deployment_id": "d-un", "team_id": "t1", "criticality": 1, "windows": [0]},
                        ],
                        "feed_token": "f2-1",
                        "scanner_token": "s2-1",
                        "ops_token": "o2-1",
                    },
                )[0] == 204

                rec2: list[tuple[str, str, Any, str, str, int, bytes]] = []

                def r2(m: str, p: str, b: Any, t: str, ik: str, w: int) -> None:
                    st_r, raw_r = c2.request_raw(m, p, b, token=t, idem_key=ik)
                    assert st_r == w, f"S2 {m} {p}: {st_r} {raw_r!r}"
                    rec2.append((m, p, b, t, ik, st_r, raw_r))

                r2("POST", "/releases", {"ecosystem": "wren", "package": "libz", "version": "1.0.0", "day": 1}, "f2-1", "s2-r1", 201)
                r2("POST", "/releases", {"ecosystem": "wren", "package": "libz", "version": "2.0.0", "day": 1}, "f2-1", "s2-r2", 201)
                r2("POST", "/advisories", {"advisory_id": "A2", "ecosystem": "wren", "package": "libz", "ranges": [rng(None, "2.0.0")], "severity": 80, "likelihood": 500, "day": 2}, "f2-1", "s2-a1", 201)
                r2("POST", "/deployments/d1/scans", {"day": 4, "packages": [{"ecosystem": "wren", "package": "libz", "version": "1.0.0"}]}, "s2-1", "s2-sc1", 200)
                r2("POST", "/yanks", {"ecosystem": "wren", "package": "libz", "version": "2.0.0", "day": 5}, "f2-1", "s2-yk1", 200)
                r2("POST", "/freezes", {"deployment_id": "d1", "from": 10, "until": 12, "day": 6}, "t2-1", "s2-fr1", 201)
                r2("POST", "/tokens", {"day": 7, "role": "feed", "token": "f2-2"}, "o2-1", "s2-rot", 200)
                r2("POST", "/plans", {"day": 10, "slots": 1}, "o2-1", "s2-pl10", 201)
                r2("POST", "/plans", {"day": 10, "slots": 1}, "o2-1", "s2-pl10-dup", 409)

                H2 = 10
                s2_sum = c2.request("GET", "/summary", token="o2-1")[1]
                st2, v2_bytes = c2.request_raw("GET", "/_test/export")
                assert st2 == 200
                v2_doc = json.loads(v2_bytes)
                assert v2_doc["format"] == "exposure-stage2-export" and v2_doc["schema_version"] == 2

                assert c4.request("POST", "/_test/import", raw_body=v2_bytes)[0] == 204
                v4_from_v2 = c4.request("GET", "/_test/export")[1]
                assert v4_from_v2["state"]["min_as_of_day"] == H2
                assert v4_from_v2["state"]["min_known_day"] == H2
                assert v4_from_v2["state"]["min_scan_day"] == H2
                assert v4_from_v2["state"]["next_seq"] == 0
                assert v4_from_v2["state"]["day_rise"] == []
                assert v4_from_v2["state"]["acceptances"] == []

                # All three floors enforced!
                assert_error(*c4.request("GET", f"/summary?as_of={H2 - 1}", token="o2-1"), 422, "validation_failed", "v2 as_of < H2")
                assert_error(*c4.request("GET", f"/deployments/d1?as_of={H2 - 1}", token="o2-1"), 422, "validation_failed", "v2 dep as_of < H2")
                assert_error(*c4.request("GET", f"/summary?as_of={H2}&known={H2 - 1}", token="o2-1"), 422, "validation_failed", "v2 known < H2")
                assert_error(
                    *c4.request("POST", "/deployments/d1/scans", {"day": H2 - 1, "packages": []}, token="s2-1", idem_key="v2-sc-floor"),
                    409, "stale_time", "v2 scan < H2",
                )
                assert c4.request("GET", f"/summary?as_of={H2}&known={H2}", token="o2-1")[1] == s2_sum
                # Verbatim §12 replays
                for m, p, b, t, ik, w, raw_r in rec2:
                    ct = "f2-2" if t == "f2-1" else t
                    st_g, raw_g = c4.request_raw(m, p, b, token=ct, idem_key=ik)
                    assert st_g == w and raw_g == raw_r, f"v2 replay {ik} mismatch"
                # Continue in Stage-4 (amendment + acceptance + v4 re-export)
                assert c4.request("POST", "/advisories/A2/amendments", {"day": 11, "severity": 95}, token="f2-2", idem_key="v2-cont-am")[0] == 200
                assert c4.request("POST", "/acceptances", {"deployment_id": "d1", "advisory_id": "A2", "until": 20, "day": 11}, token="t2-1", idem_key="v2-cont-acc")[0] == 201
                st_r2, b_v4_2 = c4.request_raw("GET", "/_test/export")
                assert st_r2 == 200 and c4.request("POST", "/_test/import", raw_body=b_v4_2)[0] == 204

                # ---- Part C2: Stage-1 -> Stage-4 ----
                assert c1.request(
                    "POST", "/_test/reset",
                    {
                        "teams": [{"team_id": "t1", "token": "t1-1"}],
                        "deployments": [
                            {"deployment_id": "d1", "team_id": "t1", "criticality": 5, "windows": [0, 1, 2, 3, 4, 5, 6]},
                        ],
                        "feed_token": "f1-1",
                        "scanner_token": "s1-1",
                        "ops_token": "o1-1",
                    },
                )[0] == 204

                rec1: list[tuple[str, str, Any, str, str, int, bytes]] = []

                def r1(m: str, p: str, b: Any, t: str, ik: str, w: int) -> None:
                    st_r, raw_r = c1.request_raw(m, p, b, token=t, idem_key=ik)
                    assert st_r == w, f"S1 {m} {p}: {st_r} {raw_r!r}"
                    rec1.append((m, p, b, t, ik, st_r, raw_r))

                r1("POST", "/releases", {"package": "core", "version": "1.0.0", "day": 0}, "f1-1", "s1-r1", 201)
                r1("POST", "/releases", {"package": "core", "version": "2.0.0", "day": 0}, "f1-1", "s1-r2", 201)
                r1("POST", "/advisories", {"advisory_id": "A1", "package": "core", "ranges": [rng(None, "2.0.0")], "severity": 90, "likelihood": 600, "day": 2}, "f1-1", "s1-a1", 201)
                r1("POST", "/deployments/d1/scans", {"day": 4, "packages": [{"package": "core", "version": "1.0.0"}]}, "s1-1", "s1-sc1", 200)
                r1("POST", "/advisories/A1/exploited", {"day": 6}, "f1-1", "s1-ex1", 200)
                r1("POST", "/deployments/d1/changes", {"day": 8, "criticality": 3}, "o1-1", "s1-ch1", 200)
                r1("POST", "/tokens", {"day": 9, "team_id": "t1", "token": "t1-2"}, "o1-1", "s1-rot", 200)
                r1("POST", "/plans", {"day": 12, "slots": 1}, "o1-1", "s1-pl12", 201)
                r1("POST", "/deployments/d1/changes", {"day": 5, "criticality": 2}, "o1-1", "s1-stale", 409)

                H1 = 12
                s1_sum = c1.request("GET", "/summary", token="o1-1")[1]
                st1, v1_bytes = c1.request_raw("GET", "/_test/export")
                assert st1 == 200
                v1_doc = json.loads(v1_bytes)
                assert v1_doc["format"] == "exposure-stage1-export" and v1_doc["schema_version"] == 1

                assert c4.request("POST", "/_test/import", raw_body=v1_bytes)[0] == 204
                v4_from_v1 = c4.request("GET", "/_test/export")[1]
                assert v4_from_v1["state"]["min_as_of_day"] == H1
                assert v4_from_v1["state"]["min_known_day"] == H1
                assert v4_from_v1["state"]["min_scan_day"] == H1
                assert v4_from_v1["state"]["freezes"] == []
                assert v4_from_v1["state"]["acceptances"] == []
                assert all(r["ecosystem"] == "plain" and r["requires"] == [] for r in v4_from_v1["state"]["releases"])

                # All three floors enforced!
                assert_error(*c4.request("GET", f"/summary?as_of={H1 - 1}", token="o1-1"), 422, "validation_failed", "v1 as_of < H1")
                assert_error(*c4.request("GET", f"/summary?as_of={H1}&known={H1 - 1}", token="o1-1"), 422, "validation_failed", "v1 known < H1")
                assert_error(
                    *c4.request("POST", "/deployments/d1/scans", {"day": H1 - 1, "packages": []}, token="s1-1", idem_key="v1-sc-floor"),
                    409, "stale_time", "v1 scan < H1",
                )
                assert c4.request("GET", f"/summary?as_of={H1}&known={H1}", token="o1-1")[1] == s1_sum
                # Verbatim §12 replays (Stage-1 responses lacked ecosystem/requires!)
                for m, p, b, t, ik, w, raw_r in rec1:
                    ct = "t1-2" if t == "t1-1" else t
                    st_g, raw_g = c4.request_raw(m, p, b, token=ct, idem_key=ik)
                    assert st_g == w and raw_g == raw_r, f"v1 replay {ik} mismatch"
                # Continue in Stage-4 (withdraw imported advisory + v4 re-export)
                assert c4.request("POST", "/advisories/A1/withdrawal", {"day": 13}, token="f1-1", idem_key="v1-cont-wd")[0] == 200
                assert c4.request("GET", "/summary", token="o1-1")[1]["open_exposures"] == 0
                st_r1, b_v4_1 = c4.request_raw("GET", "/_test/export")
                assert st_r1 == 200 and c4.request("POST", "/_test/import", raw_body=b_v4_1)[0] == 204

                return v2_doc, v1_doc
            finally:
                c2.close()
                c1.close()
                c4.close()
        finally:
            stop_server(proc2)
            stop_server(proc1)
            stop_server(proc4)


def test_prehistory_opened_day_late_scan_regression() -> None:
    """Regression for pre-history seq=0 opened_day (< last_scan_day) across late scans & known reads:
    1) Live stage-2/ -> stage-4/ (opened_day=2, last_scan_day=8, H=12; late scan day 12 close & reopen)
    2) Live 2-hop stage-2/ -> stage-3/ -> stage-4/ (opened_day=4, last_scan_day=8, H2=10, H3=12;
       late scan day 12 1.0.0->1.5.0 still vulnerable, then 2.0.0 close) + v4 round-trip.
    """
    with (
        tempfile.TemporaryDirectory(prefix="s43-reg-s2-") as d2,
        tempfile.TemporaryDirectory(prefix="s43-reg-s3-") as d3,
        tempfile.TemporaryDirectory(prefix="s43-reg-s4a-") as d4a,
        tempfile.TemporaryDirectory(prefix="s43-reg-s4b-") as d4b,
    ):
        p2, p3, p4a, p4b = (
            find_free_port(),
            find_free_port(),
            find_free_port(),
            find_free_port(),
        )
        proc2 = start_server(STAGE2_DIR, p2, d2)
        proc3 = start_server(STAGE3_DIR, p3, d3)
        proc4a = start_server(STAGE4_DIR, p4a, d4a)
        proc4b = start_server(STAGE4_DIR, p4b, d4b)
        try:
            c2, c3, c4a, c4b = Client(p2), Client(p3), Client(p4a), Client(p4b)
            try:
                reset_body = {
                    "teams": [{"team_id": "t1", "token": "t-1"}],
                    "deployments": [
                        {"deployment_id": "d1", "team_id": "t1", "criticality": 5, "windows": [0, 1, 2, 3, 4, 5, 6]},
                    ],
                    "feed_token": "f-1",
                    "scanner_token": "s-1",
                    "ops_token": "o-1",
                }

                # --- Part 1: Live stage-2/ -> stage-4/ ---
                assert c2.request("POST", "/_test/reset", reset_body)[0] == 204
                assert c2.request("POST", "/releases", {"ecosystem": "wren", "package": "libz", "version": "1.0.0", "day": 1}, token="f-1", idem_key="r1")[0] == 201
                assert c2.request("POST", "/releases", {"ecosystem": "wren", "package": "libz", "version": "2.0.0", "day": 1}, token="f-1", idem_key="r2")[0] == 201
                assert c2.request("POST", "/releases", {"ecosystem": "wren", "package": "other", "version": "1.0.0", "day": 1}, token="f-1", idem_key="r3")[0] == 201
                assert c2.request("POST", "/advisories", {"advisory_id": "A1", "ecosystem": "wren", "package": "libz", "ranges": [rng(None, "2.0.0")], "severity": 95, "likelihood": 500, "day": 2}, token="f-1", idem_key="a1")[0] == 201
                # Scan day 2 opens A1 (opened_day=2, fix_by=9); rescan day 8 keeps libz 1.0.0 (last_scan_day=8)
                assert c2.request("POST", "/deployments/d1/scans", {"day": 2, "packages": [{"ecosystem": "wren", "package": "libz", "version": "1.0.0"}]}, token="s-1", idem_key="sc2")[0] == 200
                assert c2.request("POST", "/deployments/d1/scans", {"day": 8, "packages": [{"ecosystem": "wren", "package": "libz", "version": "1.0.0"}, {"ecosystem": "wren", "package": "other", "version": "1.0.0"}]}, token="s-1", idem_key="sc8")[0] == 200
                assert c2.request("POST", "/plans", {"day": 12, "slots": 0}, token="o-1", idem_key="pl12")[0] == 201

                st, v2_bytes = c2.request_raw("GET", "/_test/export")
                assert st == 200
                assert c4a.request("POST", "/_test/import", raw_body=v2_bytes)[0] == 204

                # Pre-late-scan baseline at (as_of=12, known=12): overdue=1, risk=5*95*5=2375
                s_pre = c4a.request("GET", "/summary?as_of=12&known=12", token="o-1")[1]
                assert s_pre == {"day": 12, "open_exposures": 1, "overdue": 1, "exploited_open": 0, "risk": 2375}, s_pre
                e_pre = c4a.request("GET", "/exposures?as_of=12&known=12", token="o-1")[1]["exposures"]
                assert len(e_pre) == 1 and e_pre[0]["opened_day"] == 2 and e_pre[0]["fix_by"] == 9 and e_pre[0]["overdue"] is True

                # Advance to day 15, then send late scan on day 12 closing libz -> 2.0.0
                assert c4a.request("POST", "/plans", {"day": 15, "slots": 0}, token="o-1", idem_key="pl15")[0] == 201
                assert c4a.request("POST", "/deployments/d1/scans", {"day": 12, "packages": [{"ecosystem": "wren", "package": "libz", "version": "2.0.0"}, {"ecosystem": "wren", "package": "other", "version": "1.0.0"}]}, token="s-1", idem_key="ls12-close")[0] == 200

                # (as_of=12, known=12) MUST STILL match pre-late-scan (opened_day=2, overdue=1, risk=2375)!
                s_k12 = c4a.request("GET", "/summary?as_of=12&known=12", token="o-1")[1]
                assert s_k12 == s_pre, f"v2->v4 known=12 drifted: {s_k12} != {s_pre}"
                e_k12 = c4a.request("GET", "/exposures?as_of=12&known=12", token="o-1")[1]["exposures"]
                assert len(e_k12) == 1 and e_k12[0]["opened_day"] == 2 and e_k12[0]["fix_by"] == 9 and e_k12[0]["overdue"] is True
                # (as_of=12, known=15) sees the late scan closure
                assert c4a.request("GET", "/summary?as_of=12&known=15", token="o-1")[1]["open_exposures"] == 0

                # Second late scan on day 12 reopening libz -> 1.0.0: live opened_day=12, known=12 STILL opened_day=2!
                assert c4a.request("POST", "/deployments/d1/scans", {"day": 12, "packages": [{"ecosystem": "wren", "package": "libz", "version": "1.0.0"}, {"ecosystem": "wren", "package": "other", "version": "1.0.0"}]}, token="s-1", idem_key="ls12-reopen")[0] == 200
                e_live = c4a.request("GET", "/exposures", token="o-1")[1]["exposures"]
                assert len(e_live) == 1 and e_live[0]["opened_day"] == 12 and e_live[0]["fix_by"] == 19
                e_k12_2 = c4a.request("GET", "/exposures?as_of=12&known=12", token="o-1")[1]["exposures"]
                assert len(e_k12_2) == 1 and e_k12_2[0]["opened_day"] == 2 and e_k12_2[0]["fix_by"] == 9
                assert c4a.request("GET", "/summary?as_of=12&known=12", token="o-1")[1] == s_pre

                # --- Part 2: Live 2-hop stage-2/ -> stage-3/ -> stage-4/ ---
                assert c2.request("POST", "/_test/reset", reset_body)[0] == 204
                assert c2.request("POST", "/releases", {"ecosystem": "wren", "package": "libz", "version": "1.0.0", "day": 1}, token="f-1", idem_key="h2-r1")[0] == 201
                assert c2.request("POST", "/releases", {"ecosystem": "wren", "package": "libz", "version": "2.0.0", "day": 1}, token="f-1", idem_key="h2-r2")[0] == 201
                assert c2.request("POST", "/releases", {"ecosystem": "wren", "package": "other", "version": "1.0.0", "day": 1}, token="f-1", idem_key="h2-r3")[0] == 201
                assert c2.request("POST", "/advisories", {"advisory_id": "A1", "ecosystem": "wren", "package": "libz", "ranges": [rng(None, "2.0.0")], "severity": 95, "likelihood": 500, "day": 4}, token="f-1", idem_key="h2-a1")[0] == 201
                # Scan day 4 opens A1 (opened_day=4, fix_by=11); rescan day 8 keeps libz 1.0.0 (last_scan_day=8)
                assert c2.request("POST", "/deployments/d1/scans", {"day": 4, "packages": [{"ecosystem": "wren", "package": "libz", "version": "1.0.0"}]}, token="s-1", idem_key="h2-sc4")[0] == 200
                assert c2.request("POST", "/deployments/d1/scans", {"day": 8, "packages": [{"ecosystem": "wren", "package": "libz", "version": "1.0.0"}, {"ecosystem": "wren", "package": "other", "version": "1.0.0"}]}, token="s-1", idem_key="h2-sc8")[0] == 200
                assert c2.request("POST", "/plans", {"day": 10, "slots": 0}, token="o-1", idem_key="h2-pl10")[0] == 201
                st, v2_hop = c2.request_raw("GET", "/_test/export")
                assert st == 200

                # Import live v2 into real stage-3/ (min_as_of_day=10), continue to H=12, export live v3!
                assert c3.request("POST", "/_test/import", raw_body=v2_hop)[0] == 204
                assert c3.request("POST", "/releases", {"ecosystem": "wren", "package": "libz", "version": "1.5.0", "day": 11}, token="f-1", idem_key="h3-r15")[0] == 201
                assert c3.request("POST", "/plans", {"day": 12, "slots": 0}, token="o-1", idem_key="h3-pl12")[0] == 201
                st, v3_hop = c3.request_raw("GET", "/_test/export")
                assert st == 200
                v3_hop_obj = json.loads(v3_hop)
                assert v3_hop_obj["state"]["min_as_of_day"] == 10 and v3_hop_obj["state"]["highest_accepted_day"] == 12

                # Import live v3 into stage-4/ A!
                assert c4a.request("POST", "/_test/import", raw_body=v3_hop)[0] == 204
                v4_meta = c4a.request("GET", "/_test/export")[1]["state"]
                assert v4_meta["min_as_of_day"] == 10 and v4_meta["min_known_day"] == 12 and v4_meta["min_scan_day"] == 12

                # Advance to day 15, then late scan on day 12 switching libz 1.0.0 -> 1.5.0 (STILL vulnerable!)
                assert c4a.request("POST", "/plans", {"day": 15, "slots": 0}, token="o-1", idem_key="h4-pl15")[0] == 201
                assert c4a.request("POST", "/deployments/d1/scans", {"day": 12, "packages": [{"ecosystem": "wren", "package": "libz", "version": "1.5.0"}, {"ecosystem": "wren", "package": "other", "version": "1.0.0"}]}, token="s-1", idem_key="h4-ls12-15")[0] == 200

                # Live AND (12,12) AND (12,15) AND (10,12) MUST ALL keep opened_day=4, fix_by=11!
                e_h4_live = c4a.request("GET", "/exposures", token="o-1")[1]["exposures"]
                assert len(e_h4_live) == 1 and e_h4_live[0]["version"] == "1.5.0" and e_h4_live[0]["opened_day"] == 4 and e_h4_live[0]["fix_by"] == 11, e_h4_live
                e_h4_12_12 = c4a.request("GET", "/exposures?as_of=12&known=12", token="o-1")[1]["exposures"]
                assert len(e_h4_12_12) == 1 and e_h4_12_12[0]["version"] == "1.0.0" and e_h4_12_12[0]["opened_day"] == 4 and e_h4_12_12[0]["fix_by"] == 11, e_h4_12_12
                e_h4_12_15 = c4a.request("GET", "/exposures?as_of=12&known=15", token="o-1")[1]["exposures"]
                assert len(e_h4_12_15) == 1 and e_h4_12_15[0]["version"] == "1.5.0" and e_h4_12_15[0]["opened_day"] == 4 and e_h4_12_15[0]["fix_by"] == 11, e_h4_12_15
                e_h4_10_12 = c4a.request("GET", "/exposures?as_of=10&known=12", token="o-1")[1]["exposures"]
                assert len(e_h4_10_12) == 1 and e_h4_10_12[0]["opened_day"] == 4 and e_h4_10_12[0]["fix_by"] == 11, e_h4_10_12
                assert c4a.request("GET", "/summary?as_of=12&known=12", token="o-1")[1] == {"day": 12, "open_exposures": 1, "overdue": 1, "exploited_open": 0, "risk": 2375}
                assert c4a.request("GET", "/summary?as_of=12&known=15", token="o-1")[1] == {"day": 12, "open_exposures": 1, "overdue": 1, "exploited_open": 0, "risk": 2375}

                # Now close A1 via late scan on day 12 (libz -> 2.0.0); known=12 STILL keeps opened_day=4, risk=2375!
                assert c4a.request("POST", "/deployments/d1/scans", {"day": 12, "packages": [{"ecosystem": "wren", "package": "libz", "version": "2.0.0"}, {"ecosystem": "wren", "package": "other", "version": "1.0.0"}]}, token="s-1", idem_key="h4-ls12-20")[0] == 200
                assert c4a.request("GET", "/summary?as_of=12&known=12", token="o-1")[1] == {"day": 12, "open_exposures": 1, "overdue": 1, "exploited_open": 0, "risk": 2375}
                assert c4a.request("GET", "/summary?as_of=12&known=15", token="o-1")[1]["open_exposures"] == 0

                # Export v4 -> import into fresh stage-4/ B -> byte-identical & identical bitemporal reads!
                st_ex, b_hop_v4 = c4a.request_raw("GET", "/_test/export")
                assert st_ex == 200
                assert c4b.request("POST", "/_test/import", raw_body=b_hop_v4)[0] == 204
                assert c4b.request_raw("GET", "/_test/export")[1] == b_hop_v4
                assert c4b.request("GET", "/summary?as_of=12&known=12", token="o-1")[1] == {"day": 12, "open_exposures": 1, "overdue": 1, "exploited_open": 0, "risk": 2375}
                assert c4b.request("GET", "/summary?as_of=12&known=15", token="o-1")[1]["open_exposures"] == 0
            finally:
                c2.close()
                c3.close()
                c4a.close()
                c4b.close()
        finally:
            stop_server(proc2)
            stop_server(proc3)
            stop_server(proc4a)
            stop_server(proc4b)


# --------------------------------------------------------------------------- D: Exhaustive adversarial negative matrix + atomic rollback


def test_negative_import_matrix_and_rollback(
    doc_v4: dict[str, Any],
    empty_v4: dict[str, Any],
    doc_v3: dict[str, Any],
    doc_v2: dict[str, Any],
    doc_v1: dict[str, Any],
) -> int:
    """Verify 50+ corrupt/tampered v4/v3/v2/v1 imports return 422 and leave DB byte-identical."""
    with tempfile.TemporaryDirectory(prefix="s43-neg-") as ddir:
        port = find_free_port()
        proc = start_server(STAGE4_DIR, port, ddir)
        try:
            c = Client(port)
            try:
                # Seed live server with valid v4 snapshot
                assert c.request("POST", "/_test/import", doc_v4)[0] == 204
                st0, baseline_bytes = c.request_raw("GET", "/_test/export")
                assert st0 == 200

                # 1. Raw malformed bodies
                raw_bad = [
                    ("empty", b""),
                    ("bad-json", b"{not valid"),
                    ("array", b"[]"),
                    ("nan", b'{"format":"exposure-stage4-export","schema_version":4,"checksum":"' + b"0" * 64 + b'","state":{"x":NaN}}'),
                ]
                for lbl, rb in raw_bad:
                    st, err = c.request("POST", "/_test/import", raw_body=rb)
                    assert_error(st, err, 422, "validation_failed", f"raw {lbl}")

                bad_docs: list[tuple[str, dict[str, Any]]] = []

                # 2. Envelope & checksum mismatches
                d = copy.deepcopy(doc_v4); d["schema_version"] = 3; bad_docs.append(("v4-fmt-v3-ver", d))
                d = copy.deepcopy(doc_v4); d["format"] = "exposure-stage3-export"; bad_docs.append(("v3-fmt-v4-ver", d))
                d = copy.deepcopy(doc_v4); d["format"] = "exposure-stage5-export"; d["schema_version"] = 5; bad_docs.append(("v5-unsupported", d))
                d = copy.deepcopy(doc_v4); d["schema_version"] = True; bad_docs.append(("bool-ver", d))
                d = copy.deepcopy(doc_v4); d["checksum"] = "a" * 64; bad_docs.append(("v4-bad-checksum", d))
                d = copy.deepcopy(doc_v4); d["checksum"] = "not-hex"; bad_docs.append(("v4-bad-checksum-fmt", d))
                d = copy.deepcopy(doc_v4); d["extra"] = 1; bad_docs.append(("extra-env-key", d))

                # 3. Meta, floors, next_seq, day_rise
                H = doc_v4["state"]["highest_accepted_day"]
                d = copy.deepcopy(doc_v4); d["state"]["min_as_of_day"] = H + 1; bad_docs.append(("min-asof-gt-H", resign(d)))
                d = copy.deepcopy(doc_v4); d["state"]["min_known_day"] = H + 1; bad_docs.append(("min-known-gt-H", resign(d)))
                d = copy.deepcopy(doc_v4); d["state"]["min_scan_day"] = H + 1; bad_docs.append(("min-scan-gt-H", resign(d)))
                d = copy.deepcopy(doc_v4); d["state"]["min_known_day"] = -1; bad_docs.append(("min-known-neg", resign(d)))
                d = copy.deepcopy(doc_v4); d["state"]["min_scan_day"] = True; bad_docs.append(("min-scan-bool", resign(d)))
                d = copy.deepcopy(doc_v4); d["state"]["next_seq"] = doc_v4["state"]["next_seq"] - 1; bad_docs.append(("next-seq-too-small", resign(d)))
                d = copy.deepcopy(doc_v4); d["state"]["day_rise"] = []; bad_docs.append(("day-rise-empty-with-H>min_known", resign(d)))
                d = copy.deepcopy(doc_v4); d["state"]["day_rise"][-1]["new_day"] = H - 1; bad_docs.append(("day-rise-final-ne-H", resign(d)))
                d = copy.deepcopy(doc_v4); d["state"]["day_rise"][1]["seq"] = d["state"]["day_rise"][0]["seq"]; bad_docs.append(("day-rise-dup-seq", resign(d)))
                d = copy.deepcopy(doc_v4); d["state"]["day_rise"][1]["new_day"] = d["state"]["day_rise"][0]["new_day"]; bad_docs.append(("day-rise-dup-day", resign(d)))
                d = copy.deepcopy(doc_v4); d["state"]["day_rise"][0]["seq"] = 0; bad_docs.append(("day-rise-seq-zero", resign(d)))
                d = copy.deepcopy(doc_v4); d["state"]["min_known_day"] = d["state"]["day_rise"][0]["new_day"]; bad_docs.append(("day-rise-le-min-known", resign(d)))

                # 4. Releases (yanked_seq mismatch)
                d = copy.deepcopy(doc_v4)
                for r in d["state"]["releases"]:
                    if r["yanked_day"] is not None:
                        r["yanked_seq"] = None
                        break
                bad_docs.append(("rel-yank-missing-seq", resign(d)))
                d = copy.deepcopy(doc_v4)
                for r in d["state"]["releases"]:
                    if r["yanked_day"] is None:
                        r["yanked_seq"] = 1
                        break
                bad_docs.append(("rel-yank-seq-without-day", resign(d)))
                d = copy.deepcopy(doc_v4)
                for r in d["state"]["releases"]:
                    if r["yanked_day"] is not None:
                        r["yanked_seq"] = 0
                        r["seq"] = 2
                        break
                bad_docs.append(("rel-yank-seq-lt-seq", resign(d)))

                # 5. Advisories & advisory_revisions
                d = copy.deepcopy(doc_v4)
                for a in d["state"]["advisories"]:
                    if a["advisory_id"] == "A-EXP":
                        a["exploited_seq"] = None
                bad_docs.append(("adv-exp-missing-seq", resign(d)))
                d = copy.deepcopy(doc_v4)
                for a in d["state"]["advisories"]:
                    if a["advisory_id"] == "A-EXP":
                        a["exploited_req_day"] = a["exploited_day"] - 1
                bad_docs.append(("adv-exp-req-lt-exp-day", resign(d)))
                d = copy.deepcopy(doc_v4)
                for a in d["state"]["advisories"]:
                    if a["advisory_id"] == "A-EXP":
                        a["exploited_day"] = a["published_day"] - 1
                bad_docs.append(("adv-exp-before-pub", resign(d)))
                d = copy.deepcopy(doc_v4)
                for a in d["state"]["advisories"]:
                    if a["advisory_id"] == "A-AMEND":
                        a["amended_day"] = None
                bad_docs.append(("adv-amended-day-mismatch", resign(d)))
                d = copy.deepcopy(doc_v4)
                for a in d["state"]["advisories"]:
                    if a["advisory_id"] == "A-WITHDRAW":
                        a["withdrawn_day"] = None
                bad_docs.append(("adv-withdrawn-day-mismatch", resign(d)))
                d = copy.deepcopy(doc_v4)
                d["state"]["advisory_revisions"] = [r for r in d["state"]["advisory_revisions"] if not (r["advisory_id"] == "A-AMEND" and r["kind"] == "publish")]
                bad_docs.append(("rev-missing-publish", resign(d)))
                d = copy.deepcopy(doc_v4)
                d["state"]["advisory_revisions"].append({"advisory_id": "A-WITHDRAW", "kind": "amend", "day": 10, "seq": d["state"]["next_seq"], "ranges": [rng(None, "2.0.0")], "severity": 10})
                bad_docs.append(("rev-after-withdraw", resign(d)))
                d = copy.deepcopy(doc_v4)
                for r in d["state"]["advisory_revisions"]:
                    if r["advisory_id"] == "A-WITHDRAW" and r["kind"] == "withdraw":
                        r["severity"] = 1
                bad_docs.append(("rev-withdraw-mutates-sev", resign(d)))
                d = copy.deepcopy(doc_v4)
                for r in d["state"]["advisory_revisions"]:
                    if r["advisory_id"] == "A-AMEND" and r["kind"] == "amend":
                        r["severity"] = 11
                bad_docs.append(("rev-final-mismatch", resign(d)))
                d = copy.deepcopy(doc_v4)
                # Swap two amendments of A-AMEND so seq decreases
                a_idxs = [i for i, r in enumerate(d["state"]["advisory_revisions"]) if r["advisory_id"] == "A-AMEND" and r["kind"] == "amend"]
                d["state"]["advisory_revisions"][a_idxs[0]], d["state"]["advisory_revisions"][a_idxs[1]] = (
                    d["state"]["advisory_revisions"][a_idxs[1]],
                    d["state"]["advisory_revisions"][a_idxs[0]],
                )
                bad_docs.append(("rev-out-of-order-seq", resign(d)))

                # 6. Exposures & exposure_log
                d = copy.deepcopy(doc_v4); d["state"]["exposures"][0]["fix_by"] = 99; bad_docs.append(("exp-v4-extra-fixby", resign(d)))
                d = copy.deepcopy(doc_v4); d["state"]["exposures"].pop(); bad_docs.append(("exp-rule2-missing", resign(d)))
                d = copy.deepcopy(doc_v4)
                d["state"]["exposures"].append({"deployment_id": "d1", "advisory_id": "A-WITHDRAW", "ecosystem": "heron", "package": "pylib", "opened_day": 2, "opened_seq": 1})
                bad_docs.append(("exp-withdrawn-adv", resign(d)))
                d = copy.deepcopy(doc_v4)
                for row in d["state"]["exposure_log"]:
                    if row["closed_day"] is None:
                        row["opened_seq"] = row["opened_seq"] + 1 if row["opened_seq"] < d["state"]["next_seq"] else 0
                        break
                bad_docs.append(("el-open-seq-mismatch", resign(d)))
                d = copy.deepcopy(doc_v4)
                for row in d["state"]["exposure_log"]:
                    if row["closed_day"] is not None:
                        row["closed_seq"] = None
                        break
                bad_docs.append(("el-closed-missing-seq", resign(d)))
                d = copy.deepcopy(doc_v4)
                for row in d["state"]["exposure_log"]:
                    if row["advisory_id"] == "A-WITHDRAW":
                        row["closed_day"] = 12
                        break
                bad_docs.append(("el-closed-after-withdraw", resign(d)))

                # 7. Acceptances
                d = copy.deepcopy(doc_v4); d["state"]["acceptances"][0]["until"] = d["state"]["acceptances"][0]["from"] - 1; bad_docs.append(("acc-until-lt-from", resign(d)))
                d = copy.deepcopy(doc_v4); d["state"]["acceptances"][0]["from"] = H + 1; d["state"]["acceptances"][0]["until"] = H + 1; bad_docs.append(("acc-from-gt-H", resign(d)))
                d = copy.deepcopy(doc_v4); d["state"]["acceptances"][0]["from"] = 0; bad_docs.append(("acc-from-lt-pub", resign(d)))
                d = copy.deepcopy(doc_v4); d["state"]["acceptances"][0]["seq"] = 0; bad_docs.append(("acc-seq-zero", resign(d)))
                d = copy.deepcopy(doc_v4); d["state"]["acceptances"][0]["deployment_id"] = "ghost"; bad_docs.append(("acc-unknown-dep", resign(d)))
                d = copy.deepcopy(doc_v4); d["state"]["acceptances"][0]["advisory_id"] = "ghost"; bad_docs.append(("acc-unknown-adv", resign(d)))
                d = copy.deepcopy(doc_v4)
                for ac in d["state"]["acceptances"]:
                    if ac["advisory_id"] == "A-WITHDRAW":
                        ac["from"] = 10
                bad_docs.append(("acc-after-withdraw", resign(d)))

                # 8. deployment_scans (release accepted after scan seq!)
                d = copy.deepcopy(doc_v4)
                for sc in d["state"]["deployment_scans"]:
                    if sc["deployment_id"] == "d1" and sc["day"] == 4:
                        sc["seq"] = 1  # earlier than gw 1.0.0 release seq!
                        break
                bad_docs.append(("scan-rel-seq-gt-scan-seq", resign(d)))

                # 9. Empty boot non-empty Stage-4 fields
                e1 = copy.deepcopy(empty_v4); e1["state"]["next_seq"] = 1; bad_docs.append(("empty-boot-next-seq", resign(e1)))
                e2 = copy.deepcopy(empty_v4); e2["state"]["min_scan_day"] = 1; e2["state"]["highest_accepted_day"] = 1; e2["state"]["min_known_day"] = 1; bad_docs.append(("empty-boot-floors", resign(e2)))

                # 10. Tampered v3, v2, v1 docs
                b3 = copy.deepcopy(doc_v3); b3["checksum"] = "0" * 64; bad_docs.append(("v3-bad-checksum", b3))
                b3b = copy.deepcopy(doc_v3); b3b["state"]["exposures"][0]["fix_by"] += 1; bad_docs.append(("v3-bad-fixby", resign(b3b)))
                b2 = copy.deepcopy(doc_v2); b2["checksum"] = "0" * 64; bad_docs.append(("v2-bad-checksum", b2))
                b2b = copy.deepcopy(doc_v2); b2b["state"]["exposures"] = []; bad_docs.append(("v2-rule2-mismatch", resign(b2b)))
                b1 = copy.deepcopy(doc_v1); b1["checksum"] = "0" * 64; bad_docs.append(("v1-bad-checksum", b1))
                b1b = copy.deepcopy(doc_v1); b1b["state"]["exposures"][0]["fix_by"] += 1; bad_docs.append(("v1-bad-fixby", resign(b1b)))

                for lbl, bdoc in bad_docs:
                    st, err = c.request("POST", "/_test/import", bdoc)
                    assert_error(st, err, 422, "validation_failed", f"bad doc ({lbl})")

                # Atomic rollback check: live DB must be 100% byte-identical after all rejected imports!
                st_end, after_bytes = c.request_raw("GET", "/_test/export")
                assert st_end == 200 and after_bytes == baseline_bytes, "DB mutated after failed imports!"
                return len(raw_bad) + len(bad_docs)
            finally:
                c.close()
        finally:
            stop_server(proc)


# --------------------------------------------------------------------------- E: Max-scale Stage-4 transfer latency


def test_max_scale_stage4_transfer() -> dict[str, float]:
    """Max-scale Stage-4 (300 deps, 3,000 releases, 600 advisories w/ amendments/withdrawals/
    late exploits, multi-day & late scans, acceptances): export < 1s, import < 10s."""
    rnd = random.Random(403)
    with (
        tempfile.TemporaryDirectory(prefix="s43-maxa-") as da,
        tempfile.TemporaryDirectory(prefix="s43-maxb-") as db,
    ):
        pa, pb = find_free_port(), find_free_port()
        proca = start_server(STAGE4_DIR, pa, da)
        procb = start_server(STAGE4_DIR, pb, db)
        try:
            ca, cb = Client(pa, timeout=60.0), Client(pb, timeout=60.0)
            try:
                teams = [{"team_id": f"t{i:02d}", "token": f"tok-{i:02d}"} for i in range(20)]
                deps = [
                    {
                        "deployment_id": f"dep-{i:03d}",
                        "team_id": f"t{i % 20:02d}",
                        "criticality": 1 + (i % 5),
                        "windows": [i % 7, (i + 3) % 7],
                    }
                    for i in range(300)
                ]
                reset_body = {
                    "teams": teams,
                    "deployments": deps,
                    "feed_token": "f",
                    "scanner_token": "s",
                    "ops_token": "o",
                }
                assert ca.request("POST", "/_test/reset", reset_body)[0] == 204

                eco_pkgs = {
                    eco: [f"pkg-{ei}-{pi:02d}" for pi in range(25)]
                    for ei, eco in enumerate(ECOSYSTEMS)
                }
                ver_fn = {
                    "plain": lambda v: f"1.{v}.0",
                    "wren": lambda v: f"1.{v}.0+b{v % 3}",
                    "heron": lambda v: f"1.{v}",
                    "crane": lambda v: f"1.{v}-1",
                }

                k = 0
                for eco, plist in eco_pkgs.items():
                    for pi, p in enumerate(plist):
                        for v in range(30):
                            k += 1
                            reqs: list[dict[str, Any]] = []
                            if pi >= 5 and v % 2 == 0:
                                q = plist[pi - 1]
                                reqs.append(req(q, ver_fn[eco](max(0, v - 5)), ver_fn[eco](min(29, v + 5)) if v < 24 else None))
                            assert ca.request(
                                "POST", "/releases",
                                {"ecosystem": eco, "package": p, "version": ver_fn[eco](v), "day": 0, "requires": reqs},
                                token="f", idem_key=f"r-{k}",
                            )[0] == 201

                all_ep = [(eco, p) for eco, plist in eco_pkgs.items() for p in plist]
                for ai in range(600):
                    eco, p = all_ep[ai % len(all_ep)]
                    lo = rnd.randrange(0, 10)
                    hi = lo + rnd.randrange(3, 12)
                    assert ca.request(
                        "POST", "/advisories",
                        {
                            "advisory_id": f"ADV-{ai:04d}",
                            "ecosystem": eco,
                            "package": p,
                            "ranges": [rng(ver_fn[eco](lo), ver_fn[eco](hi))],
                            "severity": rnd.choice([30, 60, 80, 95]),
                            "likelihood": rnd.randint(0, 1000),
                            "day": 1,
                        },
                        token="f", idem_key=f"a-{ai}",
                    )[0] == 201

                # Day 2 scans (300 deps x 30 pkgs)
                dep_chosen: dict[str, list[tuple[str, str]]] = {}
                for di, d in enumerate(deps):
                    chosen = rnd.sample(all_ep, 30)
                    dep_chosen[d["deployment_id"]] = chosen
                    assert ca.request(
                        "POST", f"/deployments/{d['deployment_id']}/scans",
                        {"day": 2, "packages": [{"ecosystem": e, "package": p, "version": ver_fn[e](rnd.randint(2, 7))} for e, p in chosen]},
                        token="s", idem_key=f"sc2-{di}",
                    )[0] == 200

                # Day 4: 40 amendments, 20 withdrawals, 30 late exploits, 60 acceptances
                for ai in range(40):
                    assert ca.request(
                        "POST", f"/advisories/ADV-{ai:04d}/amendments",
                        {"day": 4, "severity": 92},
                        token="f", idem_key=f"am4-{ai}",
                    )[0] == 200
                for ai in range(40, 60):
                    assert ca.request(
                        "POST", f"/advisories/ADV-{ai:04d}/withdrawal",
                        {"day": 4},
                        token="f", idem_key=f"wd4-{ai}",
                    )[0] == 200
                for ai in range(60, 90):
                    assert ca.request(
                        "POST", f"/advisories/ADV-{ai:04d}/exploited",
                        {"day": 4, "since": 2},
                        token="f", idem_key=f"ex4-{ai}",
                    )[0] == 200

                st_e, cur_exps = ca.request("GET", "/exposures?limit=60", token="o")
                assert st_e == 200
                for idx, ex in enumerate(cur_exps["exposures"]):
                    assert ca.request(
                        "POST", "/acceptances",
                        {"deployment_id": ex["deployment_id"], "advisory_id": ex["advisory_id"], "until": 20, "day": 5},
                        token="o", idem_key=f"ac5-{idx}",
                    )[0] == 201

                # Day 6: 30 late scans at day 3!
                for di in range(30):
                    dep_id = f"dep-{di:03d}"
                    chosen = dep_chosen[dep_id]
                    assert ca.request(
                        "POST", f"/deployments/{dep_id}/scans",
                        {"day": 3, "packages": [{"ecosystem": e, "package": p, "version": ver_fn[e](rnd.randint(15, 25))} for e, p in chosen]},
                        token="s", idem_key=f"ls3-{di}",
                    )[0] == 200

                # Measure export (< 1s)
                st, exp_bytes = ca.request_raw("GET", "/_test/export")
                export_ms = ca.last_ms
                assert st == 200
                assert export_ms < 1000.0, f"max-scale export took {export_ms:.1f}ms >= 1000ms"

                # Measure import (< 10s)
                st, _ = cb.request("POST", "/_test/import", raw_body=exp_bytes)
                import_ms = cb.last_ms
                assert st == 204
                assert import_ms < 10000.0, f"max-scale import took {import_ms:.1f}ms >= 10000ms"

                # Verify bitemporal summary parity across (as_of, known)
                for d_chk, k_chk in ((2, 2), (2, 5), (3, 3), (3, 5), (4, 5), (5, 5)):
                    assert ca.request("GET", f"/summary?as_of={d_chk}&known={k_chk}", token="o")[1] == (
                        cb.request("GET", f"/summary?as_of={d_chk}&known={k_chk}", token="o")[1]
                    )

                # Measure reset (< 10s)
                st, _ = cb.request("POST", "/_test/reset", reset_body)
                reset_ms = cb.last_ms
                assert st == 204
                assert reset_ms < 10000.0, f"max-scale reset took {reset_ms:.1f}ms >= 10000ms"

                return {
                    "export_ms": export_ms,
                    "import_ms": import_ms,
                    "reset_ms": reset_ms,
                    "bytes": float(len(exp_bytes)),
                }
            finally:
                ca.close()
                cb.close()
        finally:
            stop_server(proca)
            stop_server(procb)


def main() -> None:
    t0 = time.time()
    print("Running Stage 4 S4.3 clean-state offline check suite...", flush=True)
    doc_v4, empty_v4 = test_v4_roundtrip_and_sigkill()
    print("  [PASS] A: Stage-4 v4 round-trip, bitemporal parity, SIGKILL, MAX_INT64 & reset", flush=True)
    doc_v3 = test_live_stage3_to_stage4_upgrade()
    print("  [PASS] B: Live stage-3/ -> stage-4/ upgrade, 2-hop floors, verbatim replays & continuation", flush=True)
    doc_v2, doc_v1 = test_live_stage2_and_stage1_to_stage4_upgrades()
    print("  [PASS] C1: Live stage-2/ & stage-1/ -> stage-4/ upgrades & floor enforcement", flush=True)
    test_prehistory_opened_day_late_scan_regression()
    print("  [PASS] C2: Pre-history opened_day preserved across late scans & known on v2->v4 and live 2-hop v2->v3->v4", flush=True)
    n_neg = test_negative_import_matrix_and_rollback(doc_v4, empty_v4, doc_v3, doc_v2, doc_v1)
    print(f"  [PASS] D: {n_neg}-case negative/corrupt import matrix across v4/v3/v2/v1 + atomic rollback", flush=True)
    m = test_max_scale_stage4_transfer()
    print(
        f"  [PASS] E: Max-scale Stage-4 transfer (export={m['export_ms']:.1f}ms, "
        f"import={m['import_ms']:.1f}ms, reset={m['reset_ms']:.1f}ms, {int(m['bytes'])}B)",
        flush=True,
    )
    print(f"ALL S4.3 CHECKS PASSED in {time.time() - t0:.1f}s!", flush=True)


if __name__ == "__main__":
    main()

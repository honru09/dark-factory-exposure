#!/usr/bin/env python3
"""Clean-state, offline verification suite for Stage 3, sub-stage S3.3.

Covers:
  A: Live Stage-2 -> Stage-3 upgrade (4 ecosystems, yanks, freezes, scans incl. unscanned &
     empty-scan deployments, changes, token rotation, shared-slot plans, 409 conflicts,
     min_as_of_day == H enforcement & check-order precedence, verbatim §12 replays, same-day
     and multi-day Stage-3 continuation with requires/via/coordinated plans/as_of, v3 re-export
     -> fresh Stage-3 import + SIGKILL persistence).
  B: Live Stage-1 -> Stage-3 upgrade (plain mapping, requires == [], freezes == [],
     min_as_of_day == H, verbatim Stage-1 §12 replays, Stage-3 continuation).
  C: Stage-3 v3 round-trip (requires, via, same-day multi-scans, same-day open+close+reopen in
     exposure_log, same-day multi-changes, yanks, freezes, coordinated plans, MAX_INT64 day &
     fix_by, empty boot round-trip, reset clears min_as_of_day, byte-identical re-export,
     SIGKILL durability, exhaustive negative/corrupt 422 import matrix leaving live state
     untouched, and max-scale Stage-3 export < 1 s / import < 10 s / reset < 10 s).

Run from `stage-3/`:  python3 -S checks/check_s3_3.py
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

STAGE3_DIR = Path(__file__).resolve().parent.parent
REPO_ROOT = STAGE3_DIR.parent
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


# --------------------------------------------------------------------------- A: Live Stage-2 -> Stage-3 upgrade


def test_live_stage2_to_stage3_upgrade() -> None:
    """Boot real stage-2/, run multi-day 4-eco workload, export live v2, import into stage-3/."""
    assert (STAGE2_DIR / "exposure" / "__main__.py").exists(), f"missing {STAGE2_DIR}"
    with (
        tempfile.TemporaryDirectory(prefix="s33-s2-") as d2,
        tempfile.TemporaryDirectory(prefix="s33-s3a-") as d3a,
        tempfile.TemporaryDirectory(prefix="s33-s3b-") as d3b,
    ):
        p2, p3a, p3b = find_free_port(), find_free_port(), find_free_port()
        proc2 = start_server(STAGE2_DIR, p2, d2)
        proc3a = start_server(STAGE3_DIR, p3a, d3a)
        proc3b = start_server(STAGE3_DIR, p3b, d3b)
        try:
            c2, c3a, c3b = Client(p2), Client(p3a), Client(p3b)
            try:
                # 0. Empty post-boot Stage-2 export imports cleanly into Stage-3
                st, empty_v2 = c2.request_raw("GET", "/_test/export")
                assert st == 200
                ev2 = json.loads(empty_v2)
                assert ev2["format"] == "exposure-stage2-export" and ev2["schema_version"] == 2
                st, _ = c3a.request("POST", "/_test/import", raw_body=empty_v2)
                assert st == 204

                # 1. Populate real Stage-2 across days 0..7 with all Stage-2 features
                st, _ = c2.request(
                    "POST",
                    "/_test/reset",
                    {
                        "teams": [
                            {"team_id": "alpha", "token": "t-alpha-1"},
                            {"team_id": "beta", "token": "t-beta-1"},
                        ],
                        "deployments": [
                            {"deployment_id": "d1", "team_id": "alpha", "criticality": 5, "windows": [0, 1, 2, 3, 4, 5, 6]},
                            {"deployment_id": "d2", "team_id": "beta", "criticality": 3, "windows": [0, 2, 4]},
                            {"deployment_id": "d-empty", "team_id": "alpha", "criticality": 2, "windows": [0, 1, 2, 3, 4, 5, 6]},
                            {"deployment_id": "d-unscanned", "team_id": "beta", "criticality": 1, "windows": [0]},
                        ],
                        "feed_token": "feed-1",
                        "scanner_token": "scan-1",
                        "ops_token": "ops-1",
                    },
                )
                assert st == 204

                recorded: list[tuple[str, str, Any, str, str, int, bytes]] = []

                def rec(method: str, path: str, body: Any, tok: str, ik: str, want: int) -> Any:
                    st_r, raw_r = c2.request_raw(method, path, body, token=tok, idem_key=ik)
                    assert st_r == want, f"S2 {method} {path} ({ik}): got {st_r} {raw_r!r}"
                    recorded.append((method, path, body, tok, ik, st_r, raw_r))
                    return json.loads(raw_r.decode("utf-8"))

                # Day 0..2: releases across all 4 ecosystems (including canonical equivalents)
                rel_w = rec("POST", "/releases", {"ecosystem": "wren", "package": "libz", "version": "1.0.0", "day": 0}, "feed-1", "s2-rel-w1", 201)
                assert "requires" not in rel_w["release"]  # Stage-2 response has NO requires!
                rec("POST", "/releases", {"ecosystem": "wren", "package": "libz", "version": "1.1.0+b1", "day": 0}, "feed-1", "s2-rel-w2", 201)
                rec("POST", "/releases", {"ecosystem": "wren", "package": "libz", "version": "2.0.0", "day": 0}, "feed-1", "s2-rel-w3", 201)
                rec("POST", "/releases", {"ecosystem": "heron", "package": "pypkg", "version": "1.0", "day": 1}, "feed-1", "s2-rel-h1", 201)
                rec("POST", "/releases", {"ecosystem": "heron", "package": "pypkg", "version": "2.0", "day": 1}, "feed-1", "s2-rel-h2", 201)
                rec("POST", "/releases", {"ecosystem": "crane", "package": "debpkg", "version": "1.0", "day": 1}, "feed-1", "s2-rel-c1", 201)
                rec("POST", "/releases", {"ecosystem": "crane", "package": "debpkg", "version": "2.0", "day": 1}, "feed-1", "s2-rel-c2", 201)
                rec("POST", "/releases", {"ecosystem": "plain", "package": "core", "version": "1.0.0", "day": 1}, "feed-1", "s2-rel-p1", 201)
                rec("POST", "/releases", {"ecosystem": "plain", "package": "core", "version": "2.0.0", "day": 1}, "feed-1", "s2-rel-p2", 201)

                # Advisories & exploited
                rec("POST", "/advisories", {"advisory_id": "A-W", "ecosystem": "wren", "package": "libz", "ranges": [rng(None, "1.1.0")], "severity": 92, "likelihood": 500, "day": 2}, "feed-1", "s2-adv-w", 201)
                rec("POST", "/advisories", {"advisory_id": "A-H", "ecosystem": "heron", "package": "pypkg", "ranges": [rng(None, "2.0.0")], "severity": 75, "likelihood": 200, "day": 2}, "feed-1", "s2-adv-h", 201)
                rec("POST", "/advisories", {"advisory_id": "A-C", "ecosystem": "crane", "package": "debpkg", "ranges": [rng(None, "0:2.0-0")], "severity": 50, "likelihood": 100, "day": 2}, "feed-1", "s2-adv-c", 201)
                rec("POST", "/advisories", {"advisory_id": "A-P", "ecosystem": "plain", "package": "core", "ranges": [rng(None, "2.0.0")], "severity": 80, "likelihood": 300, "day": 2}, "feed-1", "s2-adv-p", 201)
                rec("POST", "/advisories/A-W/exploited", {"day": 3}, "feed-1", "s2-exp-w", 200)

                # Scans (using equivalent version text for heron/crane; plus empty scan on d-empty)
                rec("POST", "/deployments/d1/scans", {"day": 3, "packages": [
                    {"ecosystem": "wren", "package": "libz", "version": "1.0.0"},
                    {"ecosystem": "heron", "package": "pypkg", "version": "1.0.0"},
                    {"ecosystem": "crane", "package": "debpkg", "version": "0:1.0-0"},
                    {"ecosystem": "plain", "package": "core", "version": "1.0.0"},
                ]}, "scan-1", "s2-scan-d1", 200)
                rec("POST", "/deployments/d2/scans", {"day": 4, "packages": [
                    {"ecosystem": "wren", "package": "libz", "version": "1.0.0"},
                ]}, "scan-1", "s2-scan-d2", 200)
                rec("POST", "/deployments/d-empty/scans", {"day": 4, "packages": []}, "scan-1", "s2-scan-empty", 200)

                # Yank (both target & running), Freeze, Deployment change, Token rotation
                rec("POST", "/yanks", {"ecosystem": "wren", "package": "libz", "version": "2.0.0", "day": 4}, "feed-1", "s2-yank-w", 200)
                rec("POST", "/yanks", {"ecosystem": "heron", "package": "pypkg", "version": "1.0.0", "day": 4}, "feed-1", "s2-yank-h", 200)
                rec("POST", "/freezes", {"deployment_id": "d2", "from": 5, "until": 8, "day": 5}, "t-beta-1", "s2-frz-d2", 201)
                rec("POST", "/deployments/d1/changes", {"day": 5, "criticality": 4, "windows": [0, 1, 2, 3, 4, 5, 6]}, "ops-1", "s2-chg-d1", 200)
                rec("POST", "/tokens", {"day": 6, "role": "feed", "token": "feed-2"}, "ops-1", "s2-rot-feed", 200)
                rec("POST", "/tokens", {"day": 6, "team_id": "alpha", "token": "t-alpha-2"}, "ops-1", "s2-rot-alpha", 200)

                # Plan on day 7 (highest accepted day H = 7) + recorded 409 conflicts
                rec("POST", "/plans", {"day": 7, "slots": 2}, "ops-1", "s2-plan-7", 201)
                rec("POST", "/plans", {"day": 7, "slots": 2}, "ops-1", "s2-plan-7-dup", 409)
                rec("POST", "/releases", {"ecosystem": "wren", "package": "libz", "version": "1.0.0+other", "day": 7}, "feed-2", "s2-rel-dup", 409)
                rec("POST", "/yanks", {"ecosystem": "wren", "package": "libz", "version": "2.0.0", "day": 7}, "feed-2", "s2-yank-dup", 409)
                rec("POST", "/deployments/d1/changes", {"day": 5, "criticality": 2}, "ops-1", "s2-stale", 409)

                H = 7
                st, s2_sum = c2.request("GET", "/summary", token="ops-1")
                assert st == 200 and s2_sum["day"] == H
                st, s2_exp = c2.request("GET", "/exposures", token="ops-1")
                assert st == 200
                st, s2_d1 = c2.request("GET", "/deployments/d1", token="ops-1")
                st_e, s2_de = c2.request("GET", "/deployments/d-empty", token="ops-1")
                st_u, s2_du = c2.request("GET", "/deployments/d-unscanned", token="ops-1")
                assert st == 200 and st_e == 200 and st_u == 200

                st, exp_v2_bytes = c2.request_raw("GET", "/_test/export")
                assert st == 200
                exp_v2_obj = json.loads(exp_v2_bytes)
                assert exp_v2_obj["format"] == "exposure-stage2-export"
                assert exp_v2_obj["schema_version"] == 2
                assert exp_v2_obj["state"]["highest_accepted_day"] == H

                # 2. Import live Stage-2 export into fresh Stage-3 instance A
                st, _ = c3a.request("POST", "/_test/import", raw_body=exp_v2_bytes)
                assert st == 204

                # 3. Verify min_as_of_day == H and exact check-order precedence!
                for bad_d in (0, 1, H - 1, H + 1):
                    st, b = c3a.request("GET", f"/summary?as_of={bad_d}", token="ops-1")
                    assert_error(st, b, 422, "validation_failed", f"/summary?as_of={bad_d}")
                    st, b = c3a.request("GET", f"/exposures?as_of={bad_d}", token="ops-1")
                    assert_error(st, b, 422, "validation_failed", f"/exposures?as_of={bad_d}")
                    st, b = c3a.request("GET", f"/deployments/d1?as_of={bad_d}", token="ops-1")
                    assert_error(st, b, 422, "validation_failed", f"/deployments/d1?as_of={bad_d}")

                # Precedence: 401 > 403 > 404 > limit/after/eco 422 > as_of < min_as_of_day 422
                st, b = c3a.request("GET", "/summary?as_of=0", token="bad-tok")
                assert_error(st, b, 401, "unauthenticated", "401 before as_of<min")
                st, b = c3a.request("GET", "/summary?as_of=0", token="t-alpha-2")
                assert_error(st, b, 403, "forbidden", "403 before as_of<min")
                st, b = c3a.request("GET", "/exposures?as_of=0", token="feed-2")
                assert_error(st, b, 403, "forbidden", "403 feed /exposures before as_of<min")
                st, b = c3a.request("GET", "/deployments/d1?as_of=0", token="scan-1")
                assert_error(st, b, 403, "forbidden", "403 scanner /deployments before as_of<min")
                st, b = c3a.request("GET", "/deployments/ghost?as_of=0", token="ops-1")
                assert_error(st, b, 404, "not_found", "404 unknown dep before as_of<min")
                st, b = c3a.request("GET", "/deployments/d2?as_of=0", token="t-alpha-2")
                assert_error(st, b, 404, "not_found", "404 cross-team dep before as_of<min")
                st, b = c3a.request("GET", "/exposures?deployment_id=ghost&as_of=0", token="ops-1")
                assert_error(st, b, 404, "not_found", "404 /exposures dep before as_of<min")
                st, b = c3a.request("GET", "/exposures?deployment_id=ghost&limit=999&as_of=0", token="ops-1")
                assert_error(st, b, 422, "validation_failed", "limit 422 before 404/as_of")
                st, b = c3a.request("GET", "/exposures?deployment_id=ghost&ecosystem=bogus&as_of=0", token="ops-1")
                assert_error(st, b, 422, "validation_failed", "ecosystem 422 before 404/as_of")

                # as_of == H succeeds and matches Stage-2 fleet (+ via == [pkg], last_scan_day preserved)
                st, s3_sum_h = c3a.request("GET", f"/summary?as_of={H}", token="ops-1")
                assert st == 200 and s3_sum_h == s2_sum, (s3_sum_h, s2_sum)
                st, s3_exp_h = c3a.request("GET", f"/exposures?as_of={H}", token="ops-1")
                assert st == 200 and len(s3_exp_h["exposures"]) == len(s2_exp["exposures"])
                for e3, e2 in zip(s3_exp_h["exposures"], s2_exp["exposures"]):
                    assert e3["via"] == [e3["package"]], e3
                    e3_no_via = {k: v for k, v in e3.items() if k != "via"}
                    assert e3_no_via == e2, (e3_no_via, e2)
                st, s3_d1 = c3a.request("GET", f"/deployments/d1?as_of={H}", token="ops-1")
                assert st == 200 and s3_d1 == s2_d1["deployment"] or s3_d1["deployment"] == s2_d1["deployment"]
                assert s3_d1["deployment"]["last_scan_day"] == 3
                st, s3_de = c3a.request("GET", f"/deployments/d-empty?as_of={H}", token="ops-1")
                assert st == 200 and s3_de["deployment"]["last_scan_day"] == 4 and s3_de["deployment"]["packages"] == []
                st, s3_du = c3a.request("GET", f"/deployments/d-unscanned?as_of={H}", token="ops-1")
                assert st == 200 and s3_du["deployment"]["last_scan_day"] is None and s3_du["deployment"]["packages"] == []

                # Verify v3 export shows requires == [] on all imported releases and min_as_of_day == H
                st, v3_after_import = c3a.request("GET", "/_test/export")
                assert st == 200 and v3_after_import["format"] == "exposure-stage3-export"
                assert v3_after_import["schema_version"] == 3
                assert v3_after_import["state"]["min_as_of_day"] == H
                assert all(r["requires"] == [] for r in v3_after_import["state"]["releases"])

                # 4. Verify verbatim §12 replays (byte-for-byte!) + rotated tokens + stale_time
                def verify_verbatim_s2(cli: Client, ctx: str) -> None:
                    tok_map = {"feed-1": "feed-2", "t-alpha-1": "t-alpha-2"}
                    for method, path, body, tok, ik, want_st, want_bytes in recorded:
                        cur_tok = tok_map.get(tok, tok)
                        st_r, raw_r = cli.request_raw(method, path, body, token=cur_tok, idem_key=ik)
                        assert st_r == want_st, f"{ctx} replay {ik}: {st_r} != {want_st}"
                        assert raw_r == want_bytes, f"{ctx} replay {ik}: {raw_r!r} != {want_bytes!r}"
                    # Reusing a pre-export key with a different body -> 409 idempotency_key_reuse
                    st_x, bx = cli.request(
                        "POST",
                        "/releases",
                        {"ecosystem": "wren", "package": "libz", "version": "1.0.0", "day": 0, "requires": []},
                        token="feed-2",
                        idem_key="s2-rel-w1",
                    )
                    assert_error(st_x, bx, 409, "idempotency_key_reuse", f"{ctx} key reuse")

                verify_verbatim_s2(c3a, "post-v2-import")
                # Old tokens rejected; stale_time rejected
                st, b = c3a.request("GET", "/exposures", token="t-alpha-1")
                assert_error(st, b, 401, "unauthenticated", "old alpha token")
                st, b = c3a.request("POST", "/releases", {"package": "z", "version": "1.0.0", "day": 6}, token="feed-2", idem_key="s3-stale-6")
                assert_error(st, b, 409, "stale_time", "stale day 6 after import H=7")

                # 5. Continue quarter on Stage-3 on SAME DAY H=7 and days 8..10 with requires, via, plans, as_of!
                # Same-day H=7: update d1 criticality 4 -> 5, publish wren api with requires on libz, scan d1
                st, r_api1 = c3a.request(
                    "POST", "/releases",
                    {"ecosystem": "wren", "package": "api", "version": "1.0.0", "day": 7, "requires": [req("libz", None, "1.1.0")]},
                    token="feed-2", idem_key="s3-api-1",
                )
                assert st == 201 and len(r_api1["release"]["requires"]) == 1
                st, r_api2 = c3a.request(
                    "POST", "/releases",
                    {"ecosystem": "wren", "package": "api", "version": "2.0.0", "day": 7, "requires": [req("libz", "1.1.0", None)]},
                    token="feed-2", idem_key="s3-api-2",
                )
                assert st == 201
                st, _ = c3a.request("POST", "/deployments/d1/changes", {"day": 7, "criticality": 5}, token="ops-1", idem_key="s3-chg-d1-7")
                assert st == 200
                st, _ = c3a.request(
                    "POST", "/deployments/d1/scans",
                    {"day": 7, "packages": [
                        {"ecosystem": "wren", "package": "libz", "version": "1.0.0"},
                        {"ecosystem": "wren", "package": "api", "version": "1.0.0"},
                        {"ecosystem": "heron", "package": "pypkg", "version": "1.0.0"},
                        {"ecosystem": "crane", "package": "debpkg", "version": "0:1.0-0"},
                        {"ecosystem": "plain", "package": "core", "version": "1.0.0"},
                    ]},
                    token="scan-1", idem_key="s3-scan-d1-7",
                )
                assert st == 200

                # Snapshot end-of-day 7
                st, snap_sum_7 = c3a.request("GET", "/summary", token="ops-1")
                st, snap_exp_7 = c3a.request("GET", "/exposures", token="ops-1")
                st, snap_d1_7 = c3a.request("GET", "/deployments/d1", token="ops-1")
                assert snap_d1_7["deployment"]["criticality"] == 5 and snap_d1_7["deployment"]["last_scan_day"] == 7
                libz_e7 = [e for e in snap_exp_7["exposures"] if e["deployment_id"] == "d1" and e["package"] == "libz"][0]
                assert libz_e7["via"] == ["api"], libz_e7

                # Day 8: dependency-aware coordinated plan (d2 frozen through day 8; d1 needs {api->2.0.0, libz->1.1.0+b1}!)
                st, p8 = c3a.request("POST", "/plans", {"day": 8, "slots": 2}, token="ops-1", idem_key="s3-plan-8")
                assert st == 201
                assert p8["plan"]["upgrades"] == [
                    {"deployment_id": "d1", "ecosystem": "wren", "package": "api", "version": "2.0.0"},
                    {"deployment_id": "d1", "ecosystem": "wren", "package": "libz", "version": "1.1.0+b1"},
                ], p8
                # Apply day-8 upgrade to d1 via scan on day 8
                st, _ = c3a.request(
                    "POST", "/deployments/d1/scans",
                    {"day": 8, "packages": [
                        {"ecosystem": "wren", "package": "libz", "version": "1.1.0+b1"},
                        {"ecosystem": "wren", "package": "api", "version": "2.0.0"},
                        {"ecosystem": "heron", "package": "pypkg", "version": "1.0.0"},
                        {"ecosystem": "crane", "package": "debpkg", "version": "0:1.0-0"},
                        {"ecosystem": "plain", "package": "core", "version": "1.0.0"},
                    ]},
                    token="scan-1", idem_key="s3-scan-d1-8",
                )
                assert st == 200
                st, snap_sum_8 = c3a.request("GET", "/summary", token="ops-1")
                st, snap_exp_8 = c3a.request("GET", "/exposures", token="ops-1")
                st, snap_d1_8 = c3a.request("GET", "/deployments/d1", token="ops-1")

                # Day 10: d2 unfrozen (freeze ended day 8), scan closes d2 libz
                st, _ = c3a.request(
                    "POST", "/deployments/d2/scans",
                    {"day": 10, "packages": [{"ecosystem": "wren", "package": "libz", "version": "1.1.0+b1"}]},
                    token="scan-1", idem_key="s3-scan-d2-10",
                )
                assert st == 200
                st, snap_sum_10 = c3a.request("GET", "/summary", token="ops-1")
                st, snap_exp_10 = c3a.request("GET", "/exposures", token="ops-1")

                # Verify as_of works across 7, 8, 9, 10 while 0..6 remain 422!
                for bad_d in (0, 6, 11):
                    st, b = c3a.request("GET", f"/summary?as_of={bad_d}", token="ops-1")
                    assert_error(st, b, 422, "validation_failed", f"cont /summary?as_of={bad_d}")
                assert c3a.request("GET", "/summary?as_of=7", token="ops-1")[1] == snap_sum_7
                assert c3a.request("GET", "/exposures?as_of=7", token="ops-1")[1] == snap_exp_7
                assert c3a.request("GET", "/deployments/d1?as_of=7", token="ops-1")[1] == snap_d1_7
                assert c3a.request("GET", "/summary?as_of=8", token="ops-1")[1] == snap_sum_8
                assert c3a.request("GET", "/exposures?as_of=8", token="ops-1")[1] == snap_exp_8
                assert c3a.request("GET", "/deployments/d1?as_of=8", token="ops-1")[1] == snap_d1_8
                assert c3a.request("GET", "/summary?as_of=10", token="ops-1")[1] == snap_sum_10
                assert c3a.request("GET", "/exposures?as_of=10", token="ops-1")[1] == snap_exp_10

                # 6. Re-export v3 -> import into fresh Stage-3 B -> SIGKILL -> restart -> verify ALL!
                st, v3_bytes_1 = c3a.request_raw("GET", "/_test/export")
                st2, v3_bytes_2 = c3a.request_raw("GET", "/_test/export")
                assert st == 200 and st2 == 200 and v3_bytes_1 == v3_bytes_2

                st, _ = c3b.request("POST", "/_test/import", raw_body=v3_bytes_1)
                assert st == 204
                c3b.close()
                stop_server(proc3b, sig=signal.SIGKILL)
                proc3b = start_server(STAGE3_DIR, p3b, d3b)
                c3b = Client(p3b)

                st, v3_bytes_b = c3b.request_raw("GET", "/_test/export")
                assert st == 200 and v3_bytes_b == v3_bytes_1
                st, b = c3b.request("GET", "/summary?as_of=6", token="ops-1")
                assert_error(st, b, 422, "validation_failed", "min_as_of_day survives v3+SIGKILL")
                assert c3b.request("GET", "/summary?as_of=7", token="ops-1")[1] == snap_sum_7
                assert c3b.request("GET", "/exposures?as_of=7", token="ops-1")[1] == snap_exp_7
                assert c3b.request("GET", "/deployments/d1?as_of=7", token="ops-1")[1] == snap_d1_7
                assert c3b.request("GET", "/summary?as_of=8", token="ops-1")[1] == snap_sum_8
                assert c3b.request("GET", "/summary?as_of=10", token="ops-1")[1] == snap_sum_10
                verify_verbatim_s2(c3b, "after-v3-reexport-sigkill")
            finally:
                c2.close()
                c3a.close()
                c3b.close()
        finally:
            stop_server(proc2)
            stop_server(proc3a)
            stop_server(proc3b)


# --------------------------------------------------------------------------- B: Live Stage-1 -> Stage-3 upgrade


def test_live_stage1_to_stage3_upgrade() -> None:
    """Boot real stage-1/, export live v1, import into stage-3/, verify plain/requires/min_as_of_day/replays."""
    assert (STAGE1_DIR / "exposure" / "__main__.py").exists(), f"missing {STAGE1_DIR}"
    with (
        tempfile.TemporaryDirectory(prefix="s33-s1-") as d1,
        tempfile.TemporaryDirectory(prefix="s33-s3-") as d3,
    ):
        p1, p3 = find_free_port(), find_free_port()
        proc1 = start_server(STAGE1_DIR, p1, d1)
        proc3 = start_server(STAGE3_DIR, p3, d3)
        try:
            c1, c3 = Client(p1), Client(p3)
            try:
                st, _ = c1.request(
                    "POST",
                    "/_test/reset",
                    {
                        "teams": [{"team_id": "t1", "token": "t1-old"}],
                        "deployments": [
                            {"deployment_id": "dep1", "team_id": "t1", "criticality": 4, "windows": [0, 1, 2, 3, 4, 5, 6]},
                            {"deployment_id": "dep2", "team_id": "t1", "criticality": 2, "windows": [0]},
                        ],
                        "feed_token": "f1",
                        "scanner_token": "s1",
                        "ops_token": "o1",
                    },
                )
                assert st == 204

                s1_rec: list[tuple[str, str, Any, str, str, int, bytes]] = []

                def rec1(method: str, path: str, body: Any, tok: str, ik: str, want: int) -> Any:
                    st_r, raw_r = c1.request_raw(method, path, body, token=tok, idem_key=ik)
                    assert st_r == want, f"S1 {method} {path}: {st_r} {raw_r!r}"
                    s1_rec.append((method, path, body, tok, ik, st_r, raw_r))
                    return json.loads(raw_r.decode("utf-8"))

                r1 = rec1("POST", "/releases", {"package": "libz", "version": "1.0.0", "day": 0}, "f1", "k-r1", 201)
                assert "ecosystem" not in r1["release"] and "requires" not in r1["release"]
                rec1("POST", "/releases", {"package": "libz", "version": "1.2.0", "day": 1}, "f1", "k-r2", 201)
                rec1("POST", "/advisories", {"advisory_id": "ADV1", "package": "libz", "ranges": [rng(None, "1.2.0")], "severity": 85, "likelihood": 200, "day": 2}, "f1", "k-a1", 201)
                rec1("POST", "/deployments/dep1/scans", {"day": 3, "packages": [{"package": "libz", "version": "1.0.0"}]}, "s1", "k-s1", 200)
                rec1("POST", "/advisories/ADV1/exploited", {"day": 4}, "f1", "k-e1", 200)
                rec1("POST", "/tokens", {"day": 5, "team_id": "t1", "token": "t1-new"}, "o1", "k-t1", 200)
                rec1("POST", "/plans", {"day": 5, "slots": 1}, "o1", "k-p5", 201)
                rec1("POST", "/plans", {"day": 5, "slots": 1}, "o1", "k-p5-dup", 409)

                st, s1_sum = c1.request("GET", "/summary", token="o1")
                assert st == 200 and s1_sum["day"] == 5
                st, v1_bytes = c1.request_raw("GET", "/_test/export")
                assert st == 200
                v1_obj = json.loads(v1_bytes)
                assert v1_obj["format"] == "exposure-stage1-export" and v1_obj["schema_version"] == 1

                # Import live Stage-1 into Stage-3
                st, _ = c3.request("POST", "/_test/import", raw_body=v1_bytes)
                assert st == 204

                # min_as_of_day == 5 enforced
                for bad_d in (0, 4, 6):
                    st, b = c3.request("GET", f"/summary?as_of={bad_d}", token="o1")
                    assert_error(st, b, 422, "validation_failed", f"S1->S3 /summary?as_of={bad_d}")
                assert c3.request("GET", "/summary?as_of=5", token="o1")[1] == s1_sum
                st, exps = c3.request("GET", "/exposures?as_of=5", token="t1-new")
                assert st == 200 and len(exps["exposures"]) == 1
                assert exps["exposures"][0]["ecosystem"] == "plain"
                assert exps["exposures"][0]["via"] == ["libz"]

                # Verbatim Stage-1 replays (no ecosystem, no requires!)
                for method, path, body, tok, ik, want_st, want_bytes in s1_rec:
                    st_r, raw_r = c3.request_raw(method, path, body, token=tok, idem_key=ik)
                    assert st_r == want_st and raw_r == want_bytes, f"S1 replay {ik} mismatch"

                # Export v3 confirms plain + requires=[] + freezes=[] + min_as_of_day=5
                st, v3 = c3.request("GET", "/_test/export")
                assert st == 200 and v3["state"]["min_as_of_day"] == 5
                assert v3["state"]["freezes"] == []
                assert all(r["ecosystem"] == "plain" and r["requires"] == [] for r in v3["state"]["releases"])

                # Continue with Stage-3 requires + wren + coordinated plan on day 6
                st, _ = c3.request("POST", "/releases", {"ecosystem": "plain", "package": "app", "version": "1.0.0", "day": 6, "requires": [req("libz", None, "1.2.0")]}, token="f1", idem_key="s3-a1")
                assert st == 201
                st, _ = c3.request("POST", "/releases", {"ecosystem": "plain", "package": "app", "version": "2.0.0", "day": 6, "requires": [req("libz", "1.2.0", None)]}, token="f1", idem_key="s3-a2")
                assert st == 201
                st, _ = c3.request("POST", "/deployments/dep1/scans", {"day": 6, "packages": [{"package": "libz", "version": "1.0.0"}, {"package": "app", "version": "1.0.0"}]}, token="s1", idem_key="s3-sc6")
                assert st == 200
                st, p6 = c3.request("POST", "/plans", {"day": 6, "slots": 2}, token="o1", idem_key="s3-p6")
                assert st == 201 and p6["plan"]["upgrades"] == [
                    {"deployment_id": "dep1", "ecosystem": "plain", "package": "app", "version": "2.0.0"},
                    {"deployment_id": "dep1", "ecosystem": "plain", "package": "libz", "version": "1.2.0"},
                ]
                st, e6 = c3.request("GET", "/exposures?as_of=6", token="o1")
                assert st == 200 and e6["exposures"][0]["via"] == ["app"]
                st, e5 = c3.request("GET", "/exposures?as_of=5", token="o1")
                assert st == 200 and e5["exposures"][0]["via"] == ["libz"]
            finally:
                c1.close()
                c3.close()
        finally:
            stop_server(proc1)
            stop_server(proc3)


# --------------------------------------------------------------------------- C: Stage-3 v3 round-trip, negative matrix, MAX_INT64


def test_stage3_v3_roundtrip_and_negative_matrix() -> None:
    """Full v3 round-trip (same-day multi-scans/changes/reopen, SIGKILL, MAX_INT64, reset) + negative 422 matrix."""
    with (
        tempfile.TemporaryDirectory(prefix="s33-v3a-") as da,
        tempfile.TemporaryDirectory(prefix="s33-v3b-") as db,
    ):
        pa, pb = find_free_port(), find_free_port()
        proca = start_server(STAGE3_DIR, pa, da)
        procb = start_server(STAGE3_DIR, pb, db)
        try:
            ca, cb = Client(pa), Client(pb)
            try:
                # 0. Empty post-boot v3 round-trip
                st, empty_b = ca.request_raw("GET", "/_test/export")
                assert st == 200
                empty_obj = json.loads(empty_b)
                assert empty_obj["format"] == "exposure-stage3-export"
                assert empty_obj["schema_version"] == 3
                assert empty_obj["state"]["min_as_of_day"] == 0
                assert empty_obj["state"]["deployment_history"] == []
                assert empty_obj["state"]["deployment_scans"] == []
                assert empty_obj["state"]["exposure_log"] == []
                assert cb.request("POST", "/_test/import", raw_body=empty_b)[0] == 204
                assert cb.request_raw("GET", "/_test/export")[1] == empty_b

                # 1. Build rich multi-day Stage-3 history on A (days 0..4)
                st, _ = ca.request(
                    "POST",
                    "/_test/reset",
                    {
                        "teams": [{"team_id": "t1", "token": "t1"}],
                        "deployments": [
                            {"deployment_id": "d1", "team_id": "t1", "criticality": 2, "windows": [0, 1, 2, 3, 4, 5, 6]},
                            {"deployment_id": "d-none", "team_id": "t1", "criticality": 1, "windows": [0]},
                        ],
                        "feed_token": "f",
                        "scanner_token": "s",
                        "ops_token": "o",
                    },
                )
                assert st == 204

                # Releases with requires (chain + canonical wren/crane)
                assert ca.request("POST", "/releases", {"ecosystem": "wren", "package": "lib", "version": "1.0.0", "day": 0}, token="f", idem_key="r1")[0] == 201
                assert ca.request("POST", "/releases", {"ecosystem": "wren", "package": "lib", "version": "2.0.0+rel", "day": 0}, token="f", idem_key="r2")[0] == 201
                assert ca.request("POST", "/releases", {"ecosystem": "wren", "package": "app", "version": "1.0.0", "day": 0, "requires": [req("lib", None, "2.0.0")]}, token="f", idem_key="r3")[0] == 201
                assert ca.request("POST", "/releases", {"ecosystem": "wren", "package": "app", "version": "2.0.0", "day": 0, "requires": [req("lib", "2.0.0", None)]}, token="f", idem_key="r4")[0] == 201
                assert ca.request("POST", "/advisories", {"advisory_id": "A1", "ecosystem": "wren", "package": "lib", "ranges": [rng(None, "2.0.0")], "severity": 90, "likelihood": 500, "day": 1}, token="f", idem_key="a1")[0] == 201

                # Day 1: scan opens A1
                assert ca.request("POST", "/deployments/d1/scans", {"day": 1, "packages": [{"ecosystem": "wren", "package": "lib", "version": "1.0.0"}, {"ecosystem": "wren", "package": "app", "version": "1.0.0"}]}, token="s", idem_key="sc1")[0] == 200
                # Day 2: TWO changes on same day + TWO scans on same day (close A1, then reopen A1!)
                assert ca.request("POST", "/deployments/d1/changes", {"day": 2, "criticality": 3}, token="o", idem_key="ch2a")[0] == 200
                assert ca.request("POST", "/deployments/d1/changes", {"day": 2, "criticality": 5, "windows": [0, 2, 4, 6]}, token="o", idem_key="ch2b")[0] == 200
                assert ca.request("POST", "/deployments/d1/scans", {"day": 2, "packages": [{"ecosystem": "wren", "package": "lib", "version": "2.0.0+rel"}, {"ecosystem": "wren", "package": "app", "version": "2.0.0"}]}, token="s", idem_key="sc2a")[0] == 200
                assert ca.request("POST", "/deployments/d1/scans", {"day": 2, "packages": [{"ecosystem": "wren", "package": "lib", "version": "1.0.0"}, {"ecosystem": "wren", "package": "app", "version": "1.0.0"}]}, token="s", idem_key="sc2b")[0] == 200
                # Day 3: exploit A1, yank nothing, add freeze for future, close A1 on day 4
                assert ca.request("POST", "/advisories/A1/exploited", {"day": 3}, token="f", idem_key="ex3")[0] == 200
                assert ca.request("POST", "/freezes", {"deployment_id": "d1", "from": 10, "until": 12, "day": 3}, token="o", idem_key="fr3")[0] == 201
                assert ca.request("POST", "/plans", {"day": 4, "slots": 2}, token="o", idem_key="pl4")[0] == 201
                # Leave A1 open on day 4 after plan; also capture every day 0..4 from A
                snaps_a = {}
                for d in range(5):
                    snaps_a[d] = (
                        ca.request("GET", f"/summary?as_of={d}", token="o")[1],
                        ca.request("GET", f"/exposures?as_of={d}", token="o")[1],
                        ca.request("GET", f"/deployments/d1?as_of={d}", token="o")[1],
                        ca.request("GET", f"/deployments/d-none?as_of={d}", token="o")[1],
                    )

                # Export twice -> byte-identical!
                st1, b_a1 = ca.request_raw("GET", "/_test/export")
                st2, b_a2 = ca.request_raw("GET", "/_test/export")
                assert st1 == 200 and st2 == 200 and b_a1 == b_a2
                doc_a = json.loads(b_a1)
                assert len(doc_a["state"]["exposure_log"]) == 2  # closed row + reopened open row!
                assert len(doc_a["state"]["deployment_scans"]) == 3
                assert len(doc_a["state"]["deployment_history"]) == 4  # 2 initial + 2 changes on day 2

                # Import into B + SIGKILL + restart -> byte-identical re-export + exact as_of 0..4!
                assert cb.request("POST", "/_test/import", raw_body=b_a1)[0] == 204
                cb.close()
                stop_server(procb, sig=signal.SIGKILL)
                procb = start_server(STAGE3_DIR, pb, db)
                cb = Client(pb)

                assert cb.request_raw("GET", "/_test/export")[1] == b_a1
                for d in range(5):
                    got_b = (
                        cb.request("GET", f"/summary?as_of={d}", token="o")[1],
                        cb.request("GET", f"/exposures?as_of={d}", token="o")[1],
                        cb.request("GET", f"/deployments/d1?as_of={d}", token="o")[1],
                        cb.request("GET", f"/deployments/d-none?as_of={d}", token="o")[1],
                    )
                    assert got_b == snaps_a[d], f"v3 round-trip as_of={d} mismatch"

                # 2. Exhaustive negative/corrupt import matrix against B (must leave B untouched!)
                raw_bad = [
                    ("empty", b""),
                    ("bad-json", b"{not json"),
                    ("array", b"[]"),
                    ("nan", b'{"format":"exposure-stage3-export","schema_version":3,"checksum":"' + b"0" * 64 + b'","state":{"x":NaN}}'),
                ]
                for lbl, rb in raw_bad:
                    st, err = cb.request("POST", "/_test/import", raw_body=rb)
                    assert_error(st, err, 422, "validation_failed", f"raw {lbl}")

                bad_docs: list[tuple[str, dict[str, Any]]] = []
                # Envelope & checksum errors
                d = copy.deepcopy(doc_a); d["schema_version"] = 2; bad_docs.append(("v3-fmt-v2-ver", d))
                d = copy.deepcopy(doc_a); d["format"] = "exposure-stage2-export"; bad_docs.append(("v2-fmt-v3-ver", d))
                d = copy.deepcopy(doc_a); d["format"] = "exposure-stage1-export"; bad_docs.append(("v1-fmt-v3-ver", d))
                d = copy.deepcopy(doc_a); d["schema_version"] = True; bad_docs.append(("bool-ver", d))
                d = copy.deepcopy(doc_a); d["checksum"] = "f" * 64; bad_docs.append(("bad-checksum", d))
                d = copy.deepcopy(doc_a); d["checksum"] = "not-hex"; bad_docs.append(("bad-checksum-fmt", d))
                d = copy.deepcopy(doc_a); d["extra"] = 1; bad_docs.append(("extra-env-key", d))

                # min_as_of_day errors
                d = copy.deepcopy(doc_a); d["state"]["min_as_of_day"] = -1; bad_docs.append(("min-neg", resign(d)))
                d = copy.deepcopy(doc_a); d["state"]["min_as_of_day"] = 5; bad_docs.append(("min-gt-highest", resign(d)))
                d = copy.deepcopy(doc_a); d["state"]["min_as_of_day"] = True; bad_docs.append(("min-bool", resign(d)))
                d = copy.deepcopy(doc_a); del d["state"]["min_as_of_day"]; bad_docs.append(("min-missing", resign(d)))

                # Release requires errors
                d = copy.deepcopy(doc_a); d["state"]["releases"][0]["requires"] = [req(d["state"]["releases"][0]["package"], None, None)]; bad_docs.append(("req-self", resign(d)))
                d = copy.deepcopy(doc_a); d["state"]["releases"][0]["requires"] = [req("other", None, None), req("other", "1.0.0", None)]; bad_docs.append(("req-dup", resign(d)))
                d = copy.deepcopy(doc_a); d["state"]["releases"][0]["requires"] = [{"package": "other", "ecosystem": "wren", "range": rng(None, None)}]; bad_docs.append(("req-extra-eco", resign(d)))
                d = copy.deepcopy(doc_a); d["state"]["releases"][0]["requires"] = [req("other", "2.0.0", "1.0.0")]; bad_docs.append(("req-inverted-range", resign(d)))
                d = copy.deepcopy(doc_a); del d["state"]["releases"][0]["requires"]; bad_docs.append(("req-missing-v3", resign(d)))

                # deployment_scans errors (forged canon_key, unreleased, dup, mismatch)
                d = copy.deepcopy(doc_a); d["state"]["deployment_scans"][0]["packages"][0]["canon_key"] = "forged"; bad_docs.append(("scan-forged-ck", resign(d)))
                d = copy.deepcopy(doc_a); d["state"]["deployment_scans"][0]["packages"].append({"ecosystem": "wren", "package": "ghost", "version": "1.0.0"}); bad_docs.append(("scan-unreleased", resign(d)))
                d = copy.deepcopy(doc_a); d["state"]["deployment_scans"][0]["packages"].append(copy.deepcopy(d["state"]["deployment_scans"][0]["packages"][0])); bad_docs.append(("scan-dup-pkg", resign(d)))
                d = copy.deepcopy(doc_a); d["state"]["deployment_scans"].append({"deployment_id": "d-none", "day": 1, "packages": []}); bad_docs.append(("scan-for-null-lsd", resign(d)))
                d = copy.deepcopy(doc_a); d["state"]["deployment_scans"][-1]["day"] = 1; bad_docs.append(("scan-latest-day-mismatch", resign(d)))
                d = copy.deepcopy(doc_a); d["state"]["deployment_scans"][-1]["packages"] = []; bad_docs.append(("scan-latest-pkgs-mismatch", resign(d)))
                d = copy.deepcopy(doc_a); d["state"]["deployment_scans"] = []; bad_docs.append(("scan-missing-for-scanned-dep", resign(d)))

                # deployment_history errors
                d = copy.deepcopy(doc_a); d["state"]["deployment_history"] = [h for h in d["state"]["deployment_history"] if h["deployment_id"] != "d-none"]; bad_docs.append(("dh-missing-dep", resign(d)))
                d = copy.deepcopy(doc_a); d["state"]["deployment_history"][0]["day"] = 1; bad_docs.append(("dh-min-gt-min_as_of", resign(d)))
                d = copy.deepcopy(doc_a); d["state"]["deployment_history"][-1]["criticality"] = 1; bad_docs.append(("dh-latest-mismatch", resign(d)))
                d = copy.deepcopy(doc_a); d["state"]["deployment_history"][0]["day"] = 99; bad_docs.append(("dh-day-gt-highest", resign(d)))

                # exposure_log errors
                d = copy.deepcopy(doc_a); d["state"]["exposure_log"][-1]["closed_day"] = 3; bad_docs.append(("el-open-mismatch", resign(d)))
                d = copy.deepcopy(doc_a); d["state"]["exposure_log"][0]["closed_day"] = None; bad_docs.append(("el-two-open", resign(d)))
                d = copy.deepcopy(doc_a); d["state"]["exposure_log"][0]["closed_day"] = 3; bad_docs.append(("el-overlap-reopen", resign(d)))
                d = copy.deepcopy(doc_a); d["state"]["exposure_log"][0]["fix_by"] += 1; bad_docs.append(("el-bad-fixby", resign(d)))
                d = copy.deepcopy(doc_a); d["state"]["exposure_log"][0]["closed_day"] = 0; bad_docs.append(("el-closed-lt-opened", resign(d)))

                # Empty-boot with non-empty min_as_of_day or history
                e_bad = copy.deepcopy(empty_obj); e_bad["state"]["highest_accepted_day"] = 1; e_bad["state"]["min_as_of_day"] = 1; bad_docs.append(("empty-boot-min-nonzero", resign(e_bad)))
                e_bad2 = copy.deepcopy(empty_obj); e_bad2["state"]["deployment_history"] = [{"deployment_id": "d1", "day": 0, "criticality": 1, "windows": [0]}]; bad_docs.append(("empty-boot-dh", resign(e_bad2)))

                for lbl, bdoc in bad_docs:
                    st, err = cb.request("POST", "/_test/import", bdoc)
                    assert_error(st, err, 422, "validation_failed", f"bad doc ({lbl})")

                # Verify B is completely untouched after all 36 rejected imports!
                assert cb.request_raw("GET", "/_test/export")[1] == b_a1

                # 3. Exact MAX_INT64 day + fix_by > MAX_INT64 round-trip in v3!
                assert ca.request(
                    "POST", "/advisories",
                    {"advisory_id": "A-MAX", "ecosystem": "wren", "package": "lib", "ranges": [rng(None, None)], "severity": 10, "likelihood": 0, "day": MAX_INT64},
                    token="f", idem_key="a-max",
                )[0] == 201
                st, max_b = ca.request_raw("GET", "/_test/export")
                assert st == 200
                max_obj = json.loads(max_b)
                max_log = [e for e in max_obj["state"]["exposure_log"] if e["advisory_id"] == "A-MAX"]
                assert len(max_log) == 1 and max_log[0]["fix_by"] == MAX_INT64 + 180
                assert cb.request("POST", "/_test/import", raw_body=max_b)[0] == 204
                assert cb.request_raw("GET", "/_test/export")[1] == max_b
                assert cb.request("GET", f"/summary?as_of={MAX_INT64}", token="o")[1]["day"] == MAX_INT64

                # 4. POST /_test/reset clears min_as_of_day back to 0!
                d_high_min = copy.deepcopy(doc_a)
                d_high_min["state"]["min_as_of_day"] = 4
                assert cb.request("POST", "/_test/import", resign(d_high_min))[0] == 204
                assert_error(*cb.request("GET", "/summary?as_of=0", token="o"), 422, "validation_failed", "min=4 before reset")
                assert cb.request("POST", "/_test/reset", {"teams": [], "deployments": [], "feed_token": "f", "scanner_token": "s", "ops_token": "o"})[0] == 204
                assert cb.request("GET", "/summary?as_of=0", token="o")[0] == 200
            finally:
                ca.close()
                cb.close()
        finally:
            stop_server(proca)
            stop_server(procb)


# --------------------------------------------------------------------------- C2: Max-scale Stage-3 timing


def test_max_scale_stage3_transfer() -> dict[str, float]:
    """Max-scale Stage-3 (300 deps, 3,000 releases with requires, 600 advisories, multi-day history):
    export < 1 s, import < 10 s, reset < 10 s."""
    rnd = random.Random(303)
    with (
        tempfile.TemporaryDirectory(prefix="s33-maxa-") as da,
        tempfile.TemporaryDirectory(prefix="s33-maxb-") as db,
    ):
        pa, pb = find_free_port(), find_free_port()
        proca = start_server(STAGE3_DIR, pa, da)
        procb = start_server(STAGE3_DIR, pb, db)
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
                            st, _ = ca.request(
                                "POST", "/releases",
                                {"ecosystem": eco, "package": p, "version": ver_fn[eco](v), "day": 0, "requires": reqs},
                                token="f", idem_key=f"r-{k}",
                            )
                            assert st == 201

                all_ep = [(eco, p) for eco, plist in eco_pkgs.items() for p in plist]
                for ai in range(600):
                    eco, p = all_ep[ai % len(all_ep)]
                    lo = rnd.randrange(0, 10)
                    hi = lo + rnd.randrange(3, 12)
                    st, _ = ca.request(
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
                    )
                    assert st == 201

                # Day 2 scans (300 deps × 30 pkgs)
                dep_chosen: dict[str, list[tuple[str, str]]] = {}
                for di, d in enumerate(deps):
                    chosen = rnd.sample(all_ep, 30)
                    dep_chosen[d["deployment_id"]] = chosen
                    st, _ = ca.request(
                        "POST", f"/deployments/{d['deployment_id']}/scans",
                        {"day": 2, "packages": [{"ecosystem": e, "package": p, "version": ver_fn[e](rnd.randint(2, 7))} for e, p in chosen]},
                        token="s", idem_key=f"sc2-{di}",
                    )
                    assert st == 200

                # Day 3 changes (60 deps) + Day 4 second scans (100 deps) -> multi-day history & closed exposures!
                for di in range(60):
                    st, _ = ca.request(
                        "POST", f"/deployments/dep-{di:03d}/changes",
                        {"day": 3, "criticality": 1 + ((di + 2) % 5)},
                        token="o", idem_key=f"ch3-{di}",
                    )
                    assert st == 200
                for di in range(100):
                    dep_id = f"dep-{di:03d}"
                    chosen = dep_chosen[dep_id]
                    st, _ = ca.request(
                        "POST", f"/deployments/{dep_id}/scans",
                        {"day": 4, "packages": [{"ecosystem": e, "package": p, "version": ver_fn[e](rnd.randint(15, 25))} for e, p in chosen]},
                        token="s", idem_key=f"sc4-{di}",
                    )
                    assert st == 200

                # Measure export (< 1 s)
                st, exp_bytes = ca.request_raw("GET", "/_test/export")
                export_ms = ca.last_ms
                assert st == 200
                assert export_ms < 1000.0, f"max-scale export took {export_ms:.1f}ms >= 1000ms"

                # Measure import (< 10 s)
                st, _ = cb.request("POST", "/_test/import", raw_body=exp_bytes)
                import_ms = cb.last_ms
                assert st == 204
                assert import_ms < 10000.0, f"max-scale import took {import_ms:.1f}ms >= 10000ms"

                # Verify imported summary matches on days 2, 3, 4
                for d_chk in (2, 3, 4):
                    assert ca.request("GET", f"/summary?as_of={d_chk}", token="o")[1] == cb.request("GET", f"/summary?as_of={d_chk}", token="o")[1]

                # Measure reset (< 10 s)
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
    test_live_stage2_to_stage3_upgrade()
    print("  A live Stage-2 -> Stage-3 upgrade, min_as_of_day & verbatim replays ok", flush=True)
    test_live_stage1_to_stage3_upgrade()
    print("  B live Stage-1 -> Stage-3 upgrade ok", flush=True)
    test_stage3_v3_roundtrip_and_negative_matrix()
    print("  C1 Stage-3 v3 round-trip, SIGKILL, MAX_INT64 & 38-case negative matrix ok", flush=True)
    m = test_max_scale_stage3_transfer()
    print(
        f"  C2 max-scale Stage-3 transfer ok (export={m['export_ms']:.1f}ms, "
        f"import={m['import_ms']:.1f}ms, reset={m['reset_ms']:.1f}ms, {int(m['bytes'])}B)",
        flush=True,
    )
    print(
        f"S3.3 CHECK PASSED in {time.time() - t0:.1f}s: "
        f"live Stage-2 & Stage-1 upgrades, min_as_of_day, verbatim replays, v3 round-trip, "
        f"38-case negative matrix, max-scale (export={m['export_ms']:.1f}ms, "
        f"import={m['import_ms']:.1f}ms, reset={m['reset_ms']:.1f}ms)"
    )


if __name__ == "__main__":
    main()

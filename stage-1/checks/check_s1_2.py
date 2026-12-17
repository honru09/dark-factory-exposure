#!/usr/bin/env python3
"""Clean-state verification suite for Stage 1, sub-stage S1.2."""

from __future__ import annotations

import http.client
import json
import os
import signal
import socket
import subprocess
import sys
import tempfile
import time
import urllib.parse
from pathlib import Path
from typing import Any

STAGE1_DIR = Path(__file__).resolve().parent.parent


def find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def raw_request(
    port: int,
    method: str,
    path: str,
    body: bytes | str | None = None,
    headers: dict[str, str] | list[tuple[str, str]] | None = None,
) -> tuple[int, bytes]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5.0)
    try:
        conn.putrequest(method, path)
        body_bytes = body.encode("utf-8") if isinstance(body, str) else body
        if headers is not None:
            items = headers.items() if isinstance(headers, dict) else headers
            for k, v in items:
                conn.putheader(k, v)
        if body_bytes is not None:
            conn.putheader("Content-Length", str(len(body_bytes)))
        conn.endheaders()
        if body_bytes is not None:
            conn.send(body_bytes)
        resp = conn.getresponse()
        data = resp.read()
        return resp.status, data
    finally:
        conn.close()


def json_request(
    port: int,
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
    status, data = raw_request(port, method, path, body=body, headers=headers)
    if not data:
        return status, None
    return status, json.loads(data.decode("utf-8"))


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
            st, _ = raw_request(port, "GET", "/health")
            if st == 200:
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


def assert_error(
    status: int, body: Any, expected_status: int, expected_code: str, ctx: str
) -> None:
    assert status == expected_status, (
        f"{ctx}: expected {expected_status}, got {status} ({body})"
    )
    assert isinstance(body, dict) and set(body.keys()) == {"error"}, (
        f"{ctx}: bad envelope {body}"
    )
    err = body["error"]
    assert isinstance(err, dict) and set(err.keys()) == {"code", "message"}, (
        f"{ctx}: bad error object {err}"
    )
    assert err["code"] == expected_code, (
        f"{ctx}: expected code {expected_code!r}, got {err['code']!r}"
    )
    assert isinstance(err["message"], str) and len(err["message"]) > 0


def reset_fixture(port: int) -> None:
    payload = {
        "teams": [
            {"team_id": "t1", "token": "t1-tok"},
            {"team_id": "t2", "token": "t2-tok"},
        ],
        "deployments": [
            {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [5, 1]},
            {"deployment_id": "d2", "team_id": "t1", "criticality": 2, "windows": [0]},
            {"deployment_id": "d3", "team_id": "t2", "criticality": 4, "windows": [6, 2]},
        ],
        "feed_token": "feed-tok",
        "scanner_token": "scan-tok",
        "ops_token": "ops-tok",
    }
    st, body = json_request(port, "POST", "/_test/reset", payload)
    assert st == 204 and body is None, f"reset failed: {st} {body}"


def publish_release(port: int, pkg: str, ver: str, day: int, key: str) -> None:
    st, body = json_request(
        port,
        "POST",
        "/releases",
        {"package": pkg, "version": ver, "day": day},
        token="feed-tok",
        idem_key=key,
    )
    assert st == 201, f"release {pkg} {ver} failed: {st} {body}"


def run_checks() -> None:
    with tempfile.TemporaryDirectory(prefix="exposure-s1-2-") as tmpdir:
        port = find_free_port()
        proc = start_server(port, tmpdir)
        try:
            reset_fixture(port)

            # 1. Initial GETs before any scans or advisories
            st, body = json_request(port, "GET", "/deployments/d1", token="t1-tok")
            assert st == 200 and body == {
                "deployment": {
                    "deployment_id": "d1",
                    "team_id": "t1",
                    "criticality": 3,
                    "windows": [1, 5],
                    "packages": [],
                    "last_scan_day": None,
                }
            }, f"initial GET deployment failed: {st} {body}"

            st, body = json_request(port, "GET", "/summary", token="ops-tok")
            assert st == 200 and body == {
                "day": 0,
                "open_exposures": 0,
                "overdue": 0,
                "exploited_open": 0,
                "risk": 0,
            }, f"initial summary failed: {st} {body}"

            st, body = json_request(port, "GET", "/exposures", token="ops-tok")
            assert st == 200 and body == {"exposures": [], "has_more": False}

            # 2. RBAC & strict §4 check order on path-ID routes
            # GET /deployments/{id}: feed/scanner -> 403 even on unknown id; team1 on t2's d3 -> 404 (not 403!)
            for tok in ("feed-tok", "scan-tok"):
                st, body = json_request(port, "GET", "/deployments/nope", token=tok)
                assert_error(st, body, 403, "forbidden", f"GET deployment forbidden for {tok}")
            st, body = json_request(port, "GET", "/deployments/d3", token="t1-tok")
            assert_error(st, body, 404, "not_found", "team1 reading team2 deployment must be 404")
            st, body = json_request(port, "GET", "/deployments/nope", token="ops-tok")
            assert_error(st, body, 404, "not_found", "ops unknown deployment")
            st, body = json_request(port, "GET", "/deployments/d3", token="ops-tok")
            assert st == 200 and body["deployment"]["deployment_id"] == "d3"

            # GET /advisories/{id}: only ops
            for tok in ("feed-tok", "scan-tok", "t1-tok"):
                st, body = json_request(port, "GET", "/advisories/nope", token=tok)
                assert_error(st, body, 403, "forbidden", f"GET advisory forbidden for {tok}")
            st, body = json_request(port, "GET", "/advisories/nope", token="ops-tok")
            assert_error(st, body, 404, "not_found", "ops unknown advisory")

            # GET /summary: only ops
            for tok in ("feed-tok", "scan-tok", "t1-tok"):
                st, body = json_request(port, "GET", "/summary", token=tok)
                assert_error(st, body, 403, "forbidden", f"GET summary forbidden for {tok}")

            # GET /exposures: only team, ops
            for tok in ("feed-tok", "scan-tok"):
                st, body = json_request(port, "GET", "/exposures?limit=0", token=tok)
                assert_error(st, body, 403, "forbidden", f"GET exposures forbidden for {tok}")

            # Path 404 MUST precede body/key 422 on mutating path-ID routes
            # (and 401/403 must precede path 404!)
            for path, ok_tok, bad_tok in [
                ("/advisories/missing-adv/exploited", "feed-tok", "ops-tok"),
                ("/deployments/missing-dep/scans", "scan-tok", "ops-tok"),
                ("/deployments/missing-dep/changes", "ops-tok", "feed-tok"),
            ]:
                st_r, data_r = raw_request(port, "POST", path, body=b"{bad")
                assert_error(st_r, json.loads(data_r), 401, "unauthenticated", f"step 1 on {path}")

                st_r, data_r = raw_request(
                    port, "POST", path, body=b"{bad", headers={"Authorization": f"Bearer {bad_tok}"}
                )
                assert_error(st_r, json.loads(data_r), 403, "forbidden", f"step 2 on {path}")

                st_r, data_r = raw_request(
                    port, "POST", path, body=b"{bad", headers={"Authorization": f"Bearer {ok_tok}"}
                )
                assert_error(st_r, json.loads(data_r), 404, "not_found", f"step 3 beats step 4 on {path}")

            # 3. Publish releases & test POST /advisories validation + numeric ranges
            for idx, (pkg, ver) in enumerate([
                ("libz", "1.0.0"),
                ("libz", "1.8.9"),
                ("libz", "1.9.0"),
                ("libz", "1.9.9"),
                ("libz", "1.10.0"),
                ("libz", "2.0.0"),
                ("libz", "2.2.0"),
                ("openssl", "0.0.0"),
                ("openssl", "1.0.0"),
                ("openssl", "2.0.0"),
                ("openssl", "3.0.0"),
                ("openssl", "4.0.0"),
                ("alpha", "1.0.0"),
            ]):
                publish_release(port, pkg, ver, day=1, key=f"r-{idx}")

            # Advisory for an UNRELEASED package is allowed (§7)
            st, body = json_request(
                port,
                "POST",
                "/advisories",
                {
                    "advisory_id": "A-UNREL",
                    "package": "future-pkg",
                    "ranges": [{"introduced": None, "fixed": None}],
                    "severity": 0,
                    "likelihood": 0,
                    "day": 1,
                },
                token="feed-tok",
                idem_key="adv-unrel",
            )
            assert st == 201 and body == {
                "advisory": {
                    "advisory_id": "A-UNREL",
                    "package": "future-pkg",
                    "ranges": [{"introduced": None, "fixed": None}],
                    "severity": 0,
                    "likelihood": 0,
                    "published_day": 1,
                    "exploited_day": None,
                }
            }, f"unreleased pkg advisory failed: {st} {body}"

            # Duplicate advisory_id -> 409 already_exists, does NOT advance day, replayed on retry
            st, body = json_request(
                port,
                "POST",
                "/advisories",
                {
                    "advisory_id": "A-UNREL",
                    "package": "libz",
                    "ranges": [{"introduced": None, "fixed": None}],
                    "severity": 50,
                    "likelihood": 50,
                    "day": 99,
                },
                token="feed-tok",
                idem_key="adv-dup-1",
            )
            assert_error(st, body, 409, "already_exists", "duplicate advisory_id")
            st, body = json_request(
                port,
                "POST",
                "/advisories",
                {
                    "advisory_id": "A-UNREL",
                    "package": "libz",
                    "ranges": [{"introduced": None, "fixed": None}],
                    "severity": 50,
                    "likelihood": 50,
                    "day": 99,
                },
                token="feed-tok",
                idem_key="adv-dup-1",
            )
            assert_error(st, body, 409, "already_exists", "replay duplicate advisory_id")

            # Cross-path idempotency reuse (feed reusing "adv-unrel" on /releases) -> 409 idempotency_key_reuse
            st, body = json_request(
                port,
                "POST",
                "/releases",
                {"package": "libz", "version": "9.9.9", "day": 1},
                token="feed-tok",
                idem_key="adv-unrel",
            )
            assert_error(st, body, 409, "idempotency_key_reuse", "cross-path feed key reuse")

            # Invalid advisory bodies -> 422
            base_adv = {
                "advisory_id": "A-BAD",
                "package": "libz",
                "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}],
                "severity": 50,
                "likelihood": 500,
                "day": 2,
            }
            for label, bad_adv in [
                ("empty ranges", {**base_adv, "ranges": []}),
                ("11 ranges", {**base_adv, "ranges": [{"introduced": None, "fixed": None}] * 11}),
                ("missing fixed key", {**base_adv, "ranges": [{"introduced": "1.0.0"}]}),
                ("missing introduced key", {**base_adv, "ranges": [{"fixed": "1.2.0"}]}),
                ("extra range key", {**base_adv, "ranges": [{"introduced": None, "fixed": None, "x": 1}]}),
                ("introduced == fixed", {**base_adv, "ranges": [{"introduced": "1.2.0", "fixed": "1.2.0"}]}),
                ("introduced > fixed numeric", {**base_adv, "ranges": [{"introduced": "1.10.0", "fixed": "1.9.0"}]}),
                ("severity -1", {**base_adv, "severity": -1}),
                ("severity 101", {**base_adv, "severity": 101}),
                ("severity bool", {**base_adv, "severity": True}),
                ("likelihood -1", {**base_adv, "likelihood": -1}),
                ("likelihood 1001", {**base_adv, "likelihood": 1001}),
                ("extra top key", {**base_adv, "extra": 1}),
            ]:
                st, body = json_request(
                    port, "POST", "/advisories", bad_adv, token="feed-tok", idem_key="bad-adv"
                )
                assert_error(st, body, 422, "validation_failed", f"invalid advisory ({label})")

            # 4. Scan validation + unknown_release + ordering of packages
            # Duplicate package in scan -> 422 (beats unknown_release!)
            st, body = json_request(
                port,
                "POST",
                "/deployments/d1/scans",
                {
                    "day": 2,
                    "packages": [
                        {"package": "libz", "version": "9.9.9"},
                        {"package": "libz", "version": "1.0.0"},
                    ],
                },
                token="scan-tok",
                idem_key="scan-dup-pkg",
            )
            assert_error(st, body, 422, "validation_failed", "duplicate package in scan")

            # Unreleased version -> 409 unknown_release (does NOT advance day or mutate packages)
            st, body = json_request(
                port,
                "POST",
                "/deployments/d1/scans",
                {"day": 88, "packages": [{"package": "libz", "version": "9.9.9"}]},
                token="scan-tok",
                idem_key="scan-unrel",
            )
            assert_error(st, body, 409, "unknown_release", "unreleased version in scan")

            # Replay unknown_release
            st, body = json_request(
                port,
                "POST",
                "/deployments/d1/scans",
                {"day": 88, "packages": [{"package": "libz", "version": "9.9.9"}]},
                token="scan-tok",
                idem_key="scan-unrel",
            )
            assert_error(st, body, 409, "unknown_release", "replay unknown_release")

            # Verify d1 was untouched and day did not jump to 88
            st, body = json_request(port, "GET", "/deployments/d1", token="ops-tok")
            assert st == 200 and body["deployment"]["last_scan_day"] is None and body["deployment"]["packages"] == []

            # Scan d1 on day 2 with unsorted packages -> response packages sorted ascending by package
            st, body = json_request(
                port,
                "POST",
                "/deployments/d1/scans",
                {
                    "day": 2,
                    "packages": [
                        {"package": "openssl", "version": "0.0.0"},
                        {"package": "libz", "version": "1.9.0"},
                        {"package": "alpha", "version": "1.0.0"},
                    ],
                },
                token="scan-tok",
                idem_key="scan-d1-day2",
            )
            assert st == 200 and body["deployment"] == {
                "deployment_id": "d1",
                "team_id": "t1",
                "criticality": 3,
                "windows": [1, 5],
                "packages": [
                    {"package": "alpha", "version": "1.0.0"},
                    {"package": "libz", "version": "1.9.0"},
                    {"package": "openssl", "version": "0.0.0"},
                ],
                "last_scan_day": 2,
            }, f"scan d1 day 2 failed: {st} {body}"

            # Cross-path idempotency reuse: scanner reusing "scan-d1-day2" on d2 -> 409 idempotency_key_reuse
            st, body = json_request(
                port,
                "POST",
                "/deployments/d2/scans",
                {"day": 2, "packages": []},
                token="scan-tok",
                idem_key="scan-d1-day2",
            )
            assert_error(st, body, 409, "idempotency_key_reuse", "cross-deployment scanner key reuse")

            # Scan d2 on day 2 with libz 1.10.0 (boundary fixed!) and openssl 3.0.0 (boundary introduced!)
            st, body = json_request(
                port,
                "POST",
                "/deployments/d2/scans",
                {
                    "day": 2,
                    "packages": [
                        {"package": "libz", "version": "1.10.0"},
                        {"package": "openssl", "version": "3.0.0"},
                    ],
                },
                token="scan-tok",
                idem_key="scan-d2-day2",
            )
            assert st == 200

            # Scan d3 (team t2) on day 2 with libz 1.9.9 and openssl 2.0.0
            st, body = json_request(
                port,
                "POST",
                "/deployments/d3/scans",
                {
                    "day": 2,
                    "packages": [
                        {"package": "libz", "version": "1.9.9"},
                        {"package": "openssl", "version": "2.0.0"},
                    ],
                },
                token="scan-tok",
                idem_key="scan-d3-day2",
            )
            assert st == 200

            # 5. Publish advisories covering all 4 SLA tiers & numeric/null range boundaries
            # A1 (sev 90 -> +7): libz [1.9.0, 1.10.0) U [2.0.0, 2.2.0) -> matches d1 (1.9.0) & d3 (1.9.9), NOT d2 (1.10.0)!
            # A2 (sev 89 -> +30): openssl [null, 2.0.0) -> matches d1 (0.0.0), NOT d3 (2.0.0), NOT d2 (3.0.0)!
            # A3 (sev 40 -> +90): openssl [3.0.0, null) -> matches d2 (3.0.0), NOT d1 (0.0.0), NOT d3 (2.0.0)!
            # A4 (sev 39 -> +180): alpha [null, null) -> matches d1 (1.0.0)!
            # A5 (sev 0 -> +180): alpha [1.0.0, 2.0.0) -> matches d1 (1.0.0), 0 risk weight!
            # A6 (sev 70 -> +30): libz [1.8.9, 1.9.0) -> matches nobody currently!
            # A7 (sev 69 -> +90): libz [1.9.0, 1.10.0) -> matches d1 & d3 (checks 69 boundary)!
            for adv in [
                {
                    "advisory_id": "A1",
                    "package": "libz",
                    "ranges": [
                        {"introduced": "1.9.0", "fixed": "1.10.0"},
                        {"introduced": "2.0.0", "fixed": "2.2.0"},
                    ],
                    "severity": 90,
                    "likelihood": 100,
                    "day": 3,
                },
                {
                    "advisory_id": "A2",
                    "package": "openssl",
                    "ranges": [{"introduced": None, "fixed": "2.0.0"}],
                    "severity": 89,
                    "likelihood": 200,
                    "day": 3,
                },
                {
                    "advisory_id": "A3",
                    "package": "openssl",
                    "ranges": [{"introduced": "3.0.0", "fixed": None}],
                    "severity": 40,
                    "likelihood": 300,
                    "day": 3,
                },
                {
                    "advisory_id": "A4",
                    "package": "alpha",
                    "ranges": [{"introduced": None, "fixed": None}],
                    "severity": 39,
                    "likelihood": 400,
                    "day": 3,
                },
                {
                    "advisory_id": "A5",
                    "package": "alpha",
                    "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}],
                    "severity": 0,
                    "likelihood": 500,
                    "day": 3,
                },
                {
                    "advisory_id": "A6",
                    "package": "libz",
                    "ranges": [{"introduced": "1.8.9", "fixed": "1.9.0"}],
                    "severity": 70,
                    "likelihood": 50,
                    "day": 3,
                },
                {
                    "advisory_id": "A7",
                    "package": "libz",
                    "ranges": [{"introduced": "1.9.0", "fixed": "1.10.0"}],
                    "severity": 69,
                    "likelihood": 50,
                    "day": 3,
                },
            ]:
                st, body = json_request(
                    port,
                    "POST",
                    "/advisories",
                    adv,
                    token="feed-tok",
                    idem_key=f"pub-{adv['advisory_id']}",
                )
                assert st == 201, f"publish {adv['advisory_id']} failed: {st} {body}"

            # Verify GET /advisories/A1
            st, body = json_request(port, "GET", "/advisories/A1", token="ops-tok")
            assert st == 200 and body["advisory"]["published_day"] == 3 and body["advisory"]["exploited_day"] is None

            # Verify exact exposures opened on day 3 & all SLA tiers
            st, body = json_request(port, "GET", "/exposures", token="ops-tok")
            assert st == 200 and body["has_more"] is False
            exps = {(e["deployment_id"], e["advisory_id"]): e for e in body["exposures"]}
            expected_keys = {
                ("d1", "A1"),
                ("d1", "A2"),
                ("d1", "A4"),
                ("d1", "A5"),
                ("d1", "A7"),
                ("d2", "A3"),
                ("d3", "A1"),
                ("d3", "A7"),
            }
            assert set(exps.keys()) == expected_keys, f"unexpected exposures: {set(exps.keys())}"
            assert exps[("d1", "A1")]["fix_by"] == 3 + 7    # sev 90 -> +7
            assert exps[("d1", "A2")]["fix_by"] == 3 + 30   # sev 89 -> +30
            assert exps[("d2", "A3")]["fix_by"] == 3 + 90   # sev 40 -> +90
            assert exps[("d1", "A4")]["fix_by"] == 3 + 180  # sev 39 -> +180
            assert exps[("d1", "A5")]["fix_by"] == 3 + 180  # sev 0  -> +180
            assert exps[("d1", "A7")]["fix_by"] == 3 + 90   # sev 69 -> +90

            # Also verify sev=70 (+30) and sev=100 (+7) via scan opening
            st, body = json_request(
                port,
                "POST",
                "/advisories",
                {
                    "advisory_id": "A8",
                    "package": "libz",
                    "ranges": [{"introduced": "1.8.9", "fixed": "1.9.0"}],
                    "severity": 100,
                    "likelihood": 1000,
                    "day": 4,
                },
                token="feed-tok",
                idem_key="pub-A8",
            )
            assert st == 201

            # 6. Exposure lifecycle: stay open (immutable opened_day/fix_by), close, reopen
            # Scan d1 on day 5: move libz 1.9.0 -> 2.0.0 (still matches A1's 2nd range! closes A7!),
            # keep alpha 1.0.0, drop openssl (closes A2!)
            st, body = json_request(
                port,
                "POST",
                "/deployments/d1/scans",
                {
                    "day": 5,
                    "packages": [
                        {"package": "libz", "version": "2.0.0"},
                        {"package": "alpha", "version": "1.0.0"},
                    ],
                },
                token="scan-tok",
                idem_key="scan-d1-day5",
            )
            assert st == 200

            st, body = json_request(port, "GET", "/exposures?deployment_id=d1", token="t1-tok")
            assert st == 200
            d1_exps = {e["advisory_id"]: e for e in body["exposures"]}
            assert set(d1_exps.keys()) == {"A1", "A4", "A5"}, f"unexpected d1 exposures: {d1_exps}"
            # A1 stayed open across range 1 -> range 2 jump: opened_day=3, fix_by=10 UNCHANGED, version updated to 2.0.0!
            assert d1_exps["A1"]["opened_day"] == 3
            assert d1_exps["A1"]["fix_by"] == 10
            assert d1_exps["A1"]["version"] == "2.0.0"

            # Scan d1 on day 6 with empty packages -> closes all d1 exposures
            st, body = json_request(
                port,
                "POST",
                "/deployments/d1/scans",
                {"day": 6, "packages": []},
                token="scan-tok",
                idem_key="scan-d1-day6",
            )
            assert st == 200 and body["deployment"]["packages"] == [] and body["deployment"]["last_scan_day"] == 6
            st, body = json_request(port, "GET", "/exposures?deployment_id=d1", token="t1-tok")
            assert st == 200 and body["exposures"] == []

            # Scan d1 on day 7 with libz 1.8.9 (opens A6 sev=70 -> +30 and A8 sev=100 -> +7) & alpha 1.0.0 (REOPENS A4 & A5!)
            st, body = json_request(
                port,
                "POST",
                "/deployments/d1/scans",
                {
                    "day": 7,
                    "packages": [
                        {"package": "libz", "version": "1.8.9"},
                        {"package": "alpha", "version": "1.0.0"},
                    ],
                },
                token="scan-tok",
                idem_key="scan-d1-day7",
            )
            assert st == 200
            st, body = json_request(port, "GET", "/exposures?deployment_id=d1", token="t1-tok")
            d1_exps = {e["advisory_id"]: e for e in body["exposures"]}
            assert set(d1_exps.keys()) == {"A4", "A5", "A6", "A8"}
            # A4 & A5 were closed on day 6 and reopened on day 7 -> NEW opened_day=7, NEW fix_by=187!
            assert d1_exps["A4"]["opened_day"] == 7 and d1_exps["A4"]["fix_by"] == 187
            assert d1_exps["A5"]["opened_day"] == 7 and d1_exps["A5"]["fix_by"] == 187
            assert d1_exps["A6"]["opened_day"] == 7 and d1_exps["A6"]["fix_by"] == 37  # sev 70 -> +30
            assert d1_exps["A8"]["opened_day"] == 7 and d1_exps["A8"]["fix_by"] == 14  # sev 100 -> +7

            # 7. POST /deployments/{id}/changes validation + criticality/windows updates without moving fix_by
            for label, bad_chg in [
                ("neither crit nor win", {"day": 7}),
                ("null criticality", {"day": 7, "criticality": None}),
                ("null windows", {"day": 7, "windows": None}),
                ("extra key", {"day": 7, "criticality": 5, "foo": 1}),
                ("bad criticality", {"day": 7, "criticality": 0}),
                ("bad windows", {"day": 7, "windows": []}),
            ]:
                st, body = json_request(
                    port,
                    "POST",
                    "/deployments/d1/changes",
                    bad_chg,
                    token="ops-tok",
                    idem_key="bad-chg",
                )
                assert_error(st, body, 422, "validation_failed", f"changes ({label})")

            # Change d1 criticality 3 -> 5 only on day 8
            st, body = json_request(
                port,
                "POST",
                "/deployments/d1/changes",
                {"day": 8, "criticality": 5},
                token="ops-tok",
                idem_key="chg-d1-crit",
            )
            assert st == 200 and body["deployment"]["criticality"] == 5 and body["deployment"]["windows"] == [1, 5]

            # Change d1 windows only (unsorted [4, 0, 2] -> sorted [0, 2, 4]) on day 8
            st, body = json_request(
                port,
                "POST",
                "/deployments/d1/changes",
                {"day": 8, "windows": [4, 0, 2]},
                token="ops-tok",
                idem_key="chg-d1-win",
            )
            assert st == 200 and body["deployment"]["criticality"] == 5 and body["deployment"]["windows"] == [0, 2, 4]

            # Verify d1 open exposures' fix_by did NOT move!
            st, body = json_request(port, "GET", "/exposures?deployment_id=d1", token="t1-tok")
            d1_exps = {e["advisory_id"]: e for e in body["exposures"]}
            assert d1_exps["A8"]["fix_by"] == 14 and d1_exps["A6"]["fix_by"] == 37

            # 8. Risk & multipliers (1x, 5x, 10x, 50x) + strict d > fix_by + exploited endpoint
            # Currently open exposures as of day 8:
            #   d1 (crit=5): A4(sev=39, fix_by=187), A5(sev=0, fix_by=187), A6(sev=70, fix_by=37), A8(sev=100, fix_by=14)
            #   d2 (crit=2): A3(sev=40, fix_by=93)
            #   d3 (crit=4): A1(sev=90, fix_by=10), A7(sev=69, fix_by=93)
            # Total open = 7, overdue = 0, exploited_open = 0
            expected_risk_day8 = (
                5 * 39 + 5 * 0 + 5 * 70 + 5 * 100
                + 2 * 40
                + 4 * 90 + 4 * 69
            )
            st, body = json_request(port, "GET", "/summary", token="ops-tok")
            assert st == 200 and body == {
                "day": 8,
                "open_exposures": 7,
                "overdue": 0,
                "exploited_open": 0,
                "risk": expected_risk_day8,
            }, f"summary day 8 mismatch: {st} {body} (expected risk {expected_risk_day8})"

            # Flag A1 exploited on day 10 (exact fix_by of d3/A1! Must NOT be overdue yet -> 10x, NOT 50x!)
            st, body = json_request(
                port,
                "POST",
                "/advisories/A1/exploited",
                {"day": 10},
                token="feed-tok",
                idem_key="exp-A1",
            )
            assert st == 200 and body["advisory"]["exploited_day"] == 10

            # Stale day on already-exploited A1 -> 409 stale_time (step 6 beats step 7!)
            st, body = json_request(
                port,
                "POST",
                "/advisories/A1/exploited",
                {"day": 9},
                token="feed-tok",
                idem_key="exp-A1-stale",
            )
            assert_error(st, body, 409, "stale_time", "stale beats already_exploited")

            # Current day on already-exploited A1 -> 409 already_exploited (does NOT advance day to 50)
            st, body = json_request(
                port,
                "POST",
                "/advisories/A1/exploited",
                {"day": 50},
                token="feed-tok",
                idem_key="exp-A1-dup",
            )
            assert_error(st, body, 409, "already_exploited", "already_exploited")

            # Replay already_exploited
            st, body = json_request(
                port,
                "POST",
                "/advisories/A1/exploited",
                {"day": 50},
                token="feed-tok",
                idem_key="exp-A1-dup",
            )
            assert_error(st, body, 409, "already_exploited", "replay already_exploited")

            # Check day 10: d3/A1 has fix_by=10, d=10 -> overdue is FALSE (10x only!)
            st, body = json_request(port, "GET", "/exposures?deployment_id=d3", token="t2-tok")
            d3_exps = {e["advisory_id"]: e for e in body["exposures"]}
            assert d3_exps["A1"]["exploited"] is True and d3_exps["A1"]["overdue"] is False

            expected_risk_day10 = (
                5 * 39 + 5 * 0 + 5 * 70 + 5 * 100
                + 2 * 40
                + 4 * 90 * 10 + 4 * 69
            )
            st, body = json_request(port, "GET", "/summary", token="ops-tok")
            assert st == 200 and body == {
                "day": 10,
                "open_exposures": 7,
                "overdue": 0,
                "exploited_open": 1,
                "risk": expected_risk_day10,
            }, f"summary day 10 mismatch: {st} {body}"

            # Advance day to 15 via flagging A5 (severity 0) exploited on day 15:
            # Now d=15:
            #   d3/A1 (fix_by=10, exploited): overdue AND exploited -> 50x!
            #   d1/A8 (fix_by=14, not exploited): overdue ONLY -> 5x!
            #   d1/A5 (fix_by=187, exploited, sev=0): exploited_open += 1, risk += 0!
            st, body = json_request(
                port,
                "POST",
                "/advisories/A5/exploited",
                {"day": 15},
                token="feed-tok",
                idem_key="exp-A5",
            )
            assert st == 200 and body["advisory"]["exploited_day"] == 15

            expected_risk_day15 = (
                5 * 39
                + 5 * 0 * 10
                + 5 * 70
                + 5 * 100 * 5
                + 2 * 40
                + 4 * 90 * 10 * 5
                + 4 * 69
            )
            st, body = json_request(port, "GET", "/summary", token="ops-tok")
            assert st == 200 and body == {
                "day": 15,
                "open_exposures": 7,
                "overdue": 2,
                "exploited_open": 2,
                "risk": expected_risk_day15,
            }, f"summary day 15 (1x/5x/10x/50x) mismatch: {st} {body} (expected risk {expected_risk_day15})"

            # Verify overdue flags on GET /exposures
            st, body = json_request(port, "GET", "/exposures", token="ops-tok")
            all_ops_exps = body["exposures"]
            by_pair = {(e["deployment_id"], e["advisory_id"]): e for e in all_ops_exps}
            assert by_pair[("d3", "A1")]["overdue"] is True and by_pair[("d3", "A1")]["exploited"] is True
            assert by_pair[("d1", "A8")]["overdue"] is True and by_pair[("d1", "A8")]["exploited"] is False
            assert by_pair[("d1", "A5")]["overdue"] is False and by_pair[("d1", "A5")]["exploited"] is True

            # 9. GET /exposures query validation (422 before 404), team isolation, & cursor pagination
            for bad_qs in [
                "foo=bar",
                "limit=10&limit=20",
                "limit=0",
                "limit=501",
                "limit=-1",
                "limit=1.0",
                "limit=abc",
                "limit=010",
                "limit=+5",
                "limit=",
                "after=",
                "after=d1",
                "after=d1/",
                "after=/A1",
                "after=d1/A1/extra",
                "after=bad%20id/A1",
                "deployment_id=nope&limit=0",      # 422 must beat 404!
                "deployment_id=d3&after=invalid",  # 422 must beat other-team 404!
                "barekey",
            ]:
                st, body = json_request(port, "GET", f"/exposures?{bad_qs}", token="t1-tok")
                assert_error(st, body, 422, "validation_failed", f"GET /exposures?{bad_qs}")

            # Team isolation: t1 sees only d1, d2 (5 exposures); t2 sees only d3 (2 exposures)
            st, body = json_request(port, "GET", "/exposures?deployment_id=d3", token="t1-tok")
            assert_error(st, body, 404, "not_found", "t1 querying t2 deployment_id")
            st, body = json_request(port, "GET", "/exposures?deployment_id=nope", token="ops-tok")
            assert_error(st, body, 404, "not_found", "ops querying unknown deployment_id")

            st, t1_all = json_request(port, "GET", "/exposures", token="t1-tok")
            assert st == 200 and t1_all["has_more"] is False
            assert [(e["deployment_id"], e["advisory_id"]) for e in t1_all["exposures"]] == [
                ("d1", "A4"),
                ("d1", "A5"),
                ("d1", "A6"),
                ("d1", "A8"),
                ("d2", "A3"),
            ]

            st, t2_all = json_request(port, "GET", "/exposures", token="t2-tok")
            assert st == 200 and t2_all["has_more"] is False
            assert [(e["deployment_id"], e["advisory_id"]) for e in t2_all["exposures"]] == [
                ("d3", "A1"),
                ("d3", "A7"),
            ]

            # Cursor pagination for ops across all 7 exposures with limit=2 (pages of 2, 2, 2, 1)
            collected: list[tuple[str, str]] = []
            after_q = ""
            pages = 0
            while True:
                qs = f"limit=2{after_q}"
                st, page = json_request(port, "GET", f"/exposures?{qs}", token="ops-tok")
                assert st == 200
                pages += 1
                items = page["exposures"]
                assert len(items) <= 2
                collected.extend((e["deployment_id"], e["advisory_id"]) for e in items)
                if not page["has_more"]:
                    break
                last = items[-1]
                cursor = urllib.parse.quote(f"{last['deployment_id']}/{last['advisory_id']}", safe="")
                after_q = f"&after={cursor}"
            assert pages == 4, f"expected 4 pages of <=2 for 7 items, got {pages}"
            assert collected == [
                ("d1", "A4"),
                ("d1", "A5"),
                ("d1", "A6"),
                ("d1", "A8"),
                ("d2", "A3"),
                ("d3", "A1"),
                ("d3", "A7"),
            ], f"pagination order/items mismatch: {collected}"

            # Exact boundary limit=7 -> has_more MUST be False
            st, exact_page = json_request(port, "GET", "/exposures?limit=7", token="ops-tok")
            assert st == 200 and len(exact_page["exposures"]) == 7 and exact_page["has_more"] is False

            # Lexicographical cursor with synthetic (non-existent) IDs + deployment_id filter
            st, filtered = json_request(
                port, "GET", "/exposures?deployment_id=d1&after=d1/A5&limit=10", token="t1-tok"
            )
            assert st == 200 and filtered["has_more"] is False
            assert [e["advisory_id"] for e in filtered["exposures"]] == ["A6", "A8"]

            # 10. Malformed chunked framing closes connection cleanly (S1.1 hardening)
            s = socket.create_connection(("127.0.0.1", port), timeout=5.0)
            try:
                s.sendall(
                    b"POST /_test/reset HTTP/1.1\r\n"
                    b"Host: 127.0.0.1\r\n"
                    b"Transfer-Encoding: chunked\r\n"
                    b"\r\n"
                    b"ZZZ\r\n"
                )
                chunks_resp = b""
                while True:
                    part = s.recv(4096)
                    if not part:
                        break
                    chunks_resp += part
                assert b"422" in chunks_resp and b"validation_failed" in chunks_resp, (
                    f"expected 422 and closed connection on bad chunk, got {chunks_resp!r}"
                )
            finally:
                s.close()

            # 11. SIGKILL (kill -9) + restart durability of all S1.2 state
            stop_server(proc, sig=signal.SIGKILL)
            port = find_free_port()
            proc = start_server(port, tmpdir)

            st, body = json_request(port, "GET", "/summary", token="ops-tok")
            assert st == 200 and body == {
                "day": 15,
                "open_exposures": 7,
                "overdue": 2,
                "exploited_open": 2,
                "risk": expected_risk_day15,
            }, f"post-SIGKILL summary mismatch: {st} {body}"

            st, body = json_request(port, "GET", "/deployments/d1", token="t1-tok")
            assert st == 200 and body["deployment"] == {
                "deployment_id": "d1",
                "team_id": "t1",
                "criticality": 5,
                "windows": [0, 2, 4],
                "packages": [
                    {"package": "alpha", "version": "1.0.0"},
                    {"package": "libz", "version": "1.8.9"},
                ],
                "last_scan_day": 7,
            }, f"post-SIGKILL deployment d1 mismatch: {st} {body}"

            st, body = json_request(port, "GET", "/advisories/A1", token="ops-tok")
            assert st == 200 and body["advisory"]["exploited_day"] == 10

            # Replay earlier S1.2 mutating responses across SIGKILL (even with stale day!)
            st, body = json_request(
                port,
                "POST",
                "/advisories/A1/exploited",
                {"day": 10},
                token="feed-tok",
                idem_key="exp-A1",
            )
            assert st == 200 and body["advisory"]["exploited_day"] == 10

            st, body = json_request(
                port,
                "POST",
                "/deployments/d1/changes",
                {"day": 8, "criticality": 5},
                token="ops-tok",
                idem_key="chg-d1-crit",
            )
            assert st == 200 and body["deployment"]["criticality"] == 5

            # 12. Regression: exact fix_by arithmetic & storage at MAX_INT64 boundary (advisory-opened & scan-opened + SIGKILL)
            reset_fixture(port)
            max_day = (1 << 63) - 1
            publish_release(port, "libz", "1.0.0", day=0, key="max-rel-1")
            st, body = json_request(
                port,
                "POST",
                "/deployments/d1/scans",
                {"day": 0, "packages": [{"package": "libz", "version": "1.0.0"}]},
                token="scan-tok",
                idem_key="max-scan-d1",
            )
            assert st == 200
            st, body = json_request(
                port,
                "POST",
                "/advisories",
                {
                    "advisory_id": "A-MAX-ADV",
                    "package": "libz",
                    "ranges": [{"introduced": None, "fixed": None}],
                    "severity": 10,
                    "likelihood": 0,
                    "day": max_day,
                },
                token="feed-tok",
                idem_key="max-adv-1",
            )
            assert st == 201
            st, body = json_request(
                port,
                "POST",
                "/advisories",
                {
                    "advisory_id": "A-MAX-SCAN",
                    "package": "libz",
                    "ranges": [{"introduced": None, "fixed": None}],
                    "severity": 95,
                    "likelihood": 0,
                    "day": max_day,
                },
                token="feed-tok",
                idem_key="max-adv-2",
            )
            assert st == 201
            st, body = json_request(
                port,
                "POST",
                "/deployments/d2/scans",
                {"day": max_day, "packages": [{"package": "libz", "version": "1.0.0"}]},
                token="scan-tok",
                idem_key="max-scan-d2",
            )
            assert st == 200

            stop_server(proc, sig=signal.SIGKILL)
            port = find_free_port()
            proc = start_server(port, tmpdir)

            st, body = json_request(port, "GET", "/exposures", token="ops-tok")
            assert st == 200
            max_exps = {(e["deployment_id"], e["advisory_id"]): e for e in body["exposures"]}
            assert max_exps[("d1", "A-MAX-ADV")]["fix_by"] == max_day + 180, (
                f"exact fix_by corrupted: {max_exps[('d1', 'A-MAX-ADV')]}"
            )
            assert max_exps[("d1", "A-MAX-ADV")]["overdue"] is False
            assert max_exps[("d2", "A-MAX-SCAN")]["fix_by"] == max_day + 7, (
                f"exact scan-opened fix_by corrupted: {max_exps[('d2', 'A-MAX-SCAN')]}"
            )
            assert max_exps[("d2", "A-MAX-SCAN")]["overdue"] is False

            st, body = json_request(port, "GET", "/summary", token="ops-tok")
            assert st == 200 and body["day"] == max_day and body["overdue"] == 0, (
                f"MAX_INT64 summary mismatch: {body}"
            )

            # 13. POST /_test/reset wipes all S1.2 tables cleanly
            reset_fixture(port)
            st, body = json_request(port, "GET", "/summary", token="ops-tok")
            assert st == 200 and body == {
                "day": 0,
                "open_exposures": 0,
                "overdue": 0,
                "exploited_open": 0,
                "risk": 0,
            }
            st, body = json_request(port, "GET", "/exposures", token="ops-tok")
            assert st == 200 and body == {"exposures": [], "has_more": False}
            st, body = json_request(port, "GET", "/advisories/A1", token="ops-tok")
            assert_error(st, body, 404, "not_found", "post-reset advisory wiped")
            st, body = json_request(port, "GET", "/deployments/d1", token="t1-tok")
            assert st == 200 and body["deployment"]["last_scan_day"] is None and body["deployment"]["packages"] == []

            print(
                "S1.2 CHECK PASSED: all assertions green (advisories, exploited, scans, deployments, changes, "
                "exposures, summary, §4 path-ID order, numeric ranges, SLA tiers, exposure lifecycle & immutable fix_by, "
                "risk multipliers, team 404 isolation, pagination, SIGKILL durability, reset wipe)."
            )
        finally:
            stop_server(proc)


if __name__ == "__main__":
    run_checks()

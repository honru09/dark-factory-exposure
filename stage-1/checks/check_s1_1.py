#!/usr/bin/env python3
"""Clean-state verification suite for Stage 1, sub-stage S1.1."""

from __future__ import annotations

import concurrent.futures
import http.client
import json
import os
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
            raise RuntimeError(f"Server exited early with code {proc.returncode}: {stderr}")
        try:
            status, _ = raw_request(port, "GET", "/health")
            if status == 200:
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
        if isinstance(body, str):
            body_bytes = body.encode("utf-8")
        else:
            body_bytes = body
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
    extra_headers: dict[str, str] | None = None,
) -> tuple[int, Any]:
    headers: dict[str, str] = {}
    if token is not None:
        headers["Authorization"] = f"Bearer {token}"
    if idem_key is not None:
        headers["Idempotency-Key"] = idem_key
    if extra_headers:
        headers.update(extra_headers)
    body = None
    if payload is not None:
        headers.setdefault("Content-Type", "application/json")
        body = json.dumps(payload).encode("utf-8")
    status, data = raw_request(port, method, path, body=body, headers=headers)
    if not data:
        return status, None
    return status, json.loads(data.decode("utf-8"))


def assert_error(status: int, body: Any, expected_status: int, expected_code: str, ctx: str) -> None:
    assert status == expected_status, f"{ctx}: expected status {expected_status}, got {status} ({body})"
    assert isinstance(body, dict) and set(body.keys()) == {"error"}, f"{ctx}: bad error envelope {body}"
    err = body["error"]
    assert isinstance(err, dict) and set(err.keys()) == {"code", "message"}, f"{ctx}: bad error fields {err}"
    assert err["code"] == expected_code, f"{ctx}: expected code {expected_code!r}, got {err['code']!r}"
    assert isinstance(err["message"], str) and len(err["message"]) > 0, f"{ctx}: empty error message"


def base_reset_payload() -> dict[str, Any]:
    return {
        "teams": [
            {"team_id": "t1", "token": "team1-tok"},
            {"team_id": "t2", "token": "team2-tok"},
        ],
        "deployments": [
            {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [3, 0]},
            {"deployment_id": "d2", "team_id": "t2", "criticality": 5, "windows": [6]},
        ],
        "feed_token": "feed-tok",
        "scanner_token": "scanner-tok",
        "ops_token": "ops-tok",
    }


def run_checks() -> None:
    with tempfile.TemporaryDirectory(prefix="exposure-s1-1-") as tmpdir:
        port = find_free_port()
        proc = start_server(port, tmpdir)
        try:
            # 1. Fresh boot before reset
            st, body = json_request(port, "GET", "/health")
            assert st == 200, f"health failed: {st} {body}"

            st, body = json_request(
                port,
                "POST",
                "/releases",
                {"package": "libz", "version": "1.0.0", "day": 0},
                token="feed-tok",
                idem_key="boot-1",
            )
            assert_error(st, body, 401, "unauthenticated", "fresh boot release")

            st, body = json_request(port, "GET", "/nonexistent")
            assert_error(st, body, 404, "not_found", "unknown route")

            st, body = json_request(port, "POST", "/health")
            assert_error(st, body, 405, "method_not_allowed", "wrong method on /health")

            st, body = json_request(port, "GET", "/releases")
            assert_error(st, body, 405, "method_not_allowed", "wrong method on /releases")

            # 2. Reset validation (happy & unhappy)
            empty_reset = {
                "teams": [],
                "deployments": [],
                "feed_token": "f0",
                "scanner_token": "s0",
                "ops_token": "o0",
            }
            st, body = json_request(port, "POST", "/_test/reset", empty_reset)
            assert st == 204 and body is None, f"empty reset failed: {st} {body}"

            st, body = json_request(port, "POST", "/_test/reset", base_reset_payload())
            assert st == 204 and body is None, f"base reset failed: {st} {body}"

            # Malformed / NaN / invalid reset payloads must return 422 and change nothing
            for label, raw_body in [
                ("empty body", b""),
                ("bad json", b"{not-json"),
                ("array json", b"[]"),
                ("NaN constant", b'{"teams":[],"deployments":[],"feed_token":"a","scanner_token":"b","ops_token":NaN}'),
                ("Infinity constant", b'{"teams":[],"deployments":[],"feed_token":"a","scanner_token":"b","ops_token":Infinity}'),
                ("-Infinity constant", b'{"teams":[],"deployments":[],"feed_token":"a","scanner_token":"b","ops_token":-Infinity}'),
            ]:
                st_r, data_r = raw_request(port, "POST", "/_test/reset", body=raw_body)
                assert_error(st_r, json.loads(data_r), 422, "validation_failed", f"reset {label}")

            invalid_resets = [
                ("extra top key", {**base_reset_payload(), "extra": 1}),
                ("missing ops_token", {k: v for k, v in base_reset_payload().items() if k != "ops_token"}),
                ("dup role token", {**base_reset_payload(), "ops_token": "feed-tok"}),
                ("dup team/role token", {**base_reset_payload(), "teams": [{"team_id": "t1", "token": "ops-tok"}], "deployments": []}),
                ("empty token", {**base_reset_payload(), "feed_token": ""}),
                ("dup team_id", {**base_reset_payload(), "teams": [{"team_id": "t1", "token": "a"}, {"team_id": "t1", "token": "b"}], "deployments": []}),
                ("bad team_id", {**base_reset_payload(), "teams": [{"team_id": "bad/id", "token": "a"}], "deployments": []}),
                ("extra team key", {**base_reset_payload(), "teams": [{"team_id": "t1", "token": "a", "x": 1}], "deployments": []}),
                ("dup deployment_id", {**base_reset_payload(), "deployments": [
                    {"deployment_id": "d1", "team_id": "t1", "criticality": 1, "windows": [0]},
                    {"deployment_id": "d1", "team_id": "t1", "criticality": 2, "windows": [1]},
                ]}),
                ("unknown deployment team", {**base_reset_payload(), "deployments": [
                    {"deployment_id": "d1", "team_id": "nope", "criticality": 1, "windows": [0]},
                ]}),
                ("criticality 0", {**base_reset_payload(), "deployments": [
                    {"deployment_id": "d1", "team_id": "t1", "criticality": 0, "windows": [0]},
                ]}),
                ("criticality 6", {**base_reset_payload(), "deployments": [
                    {"deployment_id": "d1", "team_id": "t1", "criticality": 6, "windows": [0]},
                ]}),
                ("criticality bool", {**base_reset_payload(), "deployments": [
                    {"deployment_id": "d1", "team_id": "t1", "criticality": True, "windows": [0]},
                ]}),
                ("criticality float", {**base_reset_payload(), "deployments": [
                    {"deployment_id": "d1", "team_id": "t1", "criticality": 3.0, "windows": [0]},
                ]}),
                ("empty windows", {**base_reset_payload(), "deployments": [
                    {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": []},
                ]}),
                ("dup windows", {**base_reset_payload(), "deployments": [
                    {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [1, 1]},
                ]}),
                ("window 7", {**base_reset_payload(), "deployments": [
                    {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [7]},
                ]}),
                ("window bool", {**base_reset_payload(), "deployments": [
                    {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [False]},
                ]}),
                ("extra deployment key", {**base_reset_payload(), "deployments": [
                    {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0], "z": 1},
                ]}),
            ]
            for label, payload in invalid_resets:
                st, body = json_request(port, "POST", "/_test/reset", payload)
                assert_error(st, body, 422, "validation_failed", f"invalid reset ({label})")

            # Verify invalid resets did NOT wipe state (feed-tok still authenticates)
            st, body = json_request(
                port,
                "POST",
                "/releases",
                {"package": "libz", "version": "1.0.0", "day": 2},
                token="feed-tok",
                idem_key="rel-1",
            )
            assert st == 201 and body == {
                "release": {"package": "libz", "version": "1.0.0", "day": 2}
            }, f"first release failed: {st} {body}"

            # 3. Strict §4 validation check order
            # Step 1 (401) beats step 2/4/6
            for label, hdrs in [
                ("no auth header", {}),
                ("wrong scheme", {"Authorization": "Basic feed-tok"}),
                ("lowercase bearer", {"Authorization": "bearer feed-tok"}),
                ("empty bearer", {"Authorization": "Bearer "}),
                ("unknown token", {"Authorization": "Bearer nope"}),
            ]:
                st_r, data_r = raw_request(port, "POST", "/releases", body=b"{bad", headers=hdrs)
                assert_error(st_r, json.loads(data_r), 401, "unauthenticated", f"auth {label}")

            # Step 2 (403) beats step 4 (missing Idempotency-Key & malformed JSON)
            for role_tok in ("scanner-tok", "ops-tok", "team1-tok"):
                st_r, data_r = raw_request(
                    port,
                    "POST",
                    "/releases",
                    body=b"{bad",
                    headers={"Authorization": f"Bearer {role_tok}"},
                )
                assert_error(st_r, json.loads(data_r), 403, "forbidden", f"releases forbidden for {role_tok}")

            for role_tok in ("feed-tok", "scanner-tok", "team1-tok"):
                st_r, data_r = raw_request(
                    port,
                    "POST",
                    "/tokens",
                    body=b"{bad",
                    headers={"Authorization": f"Bearer {role_tok}"},
                )
                assert_error(st_r, json.loads(data_r), 403, "forbidden", f"tokens forbidden for {role_tok}")

            # Step 4 (422) beats step 5 (repeated key) and step 6 (stale_time)
            # Reuse existing key "rel-1" with INVALID body and stale day=0 -> must be 422, not 409!
            st, body = json_request(
                port,
                "POST",
                "/releases",
                {"package": "libz", "version": "1.0.0", "day": 0, "extra": True},
                token="feed-tok",
                idem_key="rel-1",
            )
            assert_error(st, body, 422, "validation_failed", "step 4 beats step 5/6")

            # Missing, empty, 201-char, and duplicate Idempotency-Key headers -> 422
            st, body = json_request(
                port,
                "POST",
                "/releases",
                {"package": "libz", "version": "1.1.0", "day": 2},
                token="feed-tok",
            )
            assert_error(st, body, 422, "validation_failed", "missing Idempotency-Key")

            st, body = json_request(
                port,
                "POST",
                "/releases",
                {"package": "libz", "version": "1.1.0", "day": 2},
                token="feed-tok",
                idem_key="",
            )
            assert_error(st, body, 422, "validation_failed", "empty Idempotency-Key")

            st, body = json_request(
                port,
                "POST",
                "/releases",
                {"package": "libz", "version": "1.1.0", "day": 2},
                token="feed-tok",
                idem_key="k" * 201,
            )
            assert_error(st, body, 422, "validation_failed", "201-char Idempotency-Key")

            st_r, data_r = raw_request(
                port,
                "POST",
                "/releases",
                body=json.dumps({"package": "libz", "version": "1.1.0", "day": 2}),
                headers=[
                    ("Authorization", "Bearer feed-tok"),
                    ("Idempotency-Key", "dup-hdr-1"),
                    ("Idempotency-Key", "dup-hdr-2"),
                ],
            )
            assert_error(st_r, json.loads(data_r), 422, "validation_failed", "duplicate Idempotency-Key header")

            # Boundary 200-char Idempotency-Key is valid
            st, body = json_request(
                port,
                "POST",
                "/releases",
                {"package": "libz", "version": "1.10.0", "day": 5},
                token="feed-tok",
                idem_key="k" * 200,
            )
            assert st == 201, f"200-char key failed: {st} {body}"

            # 4. Package name, version, and day edge cases
            for bad_pkg in ("", "-abc", "Abc", "a_b", "libz\n", "a" * 65, 123):
                st, body = json_request(
                    port,
                    "POST",
                    "/releases",
                    {"package": bad_pkg, "version": "1.0.0", "day": 5},
                    token="feed-tok",
                    idem_key="bad-pkg-key",
                )
                assert_error(st, body, 422, "validation_failed", f"bad package {bad_pkg!r}")

            for bad_ver in (
                "",
                "01.0.0",
                "1.00.0",
                "1.0.01",
                "1000000000.0.0",
                "1.2",
                "1.2.3.4",
                "v1.2.3",
                "1.2.3-rc1",
                "1.2.3\n",
                " 1.2.3",
                "\u0661.0.0",
                123,
            ):
                st, body = json_request(
                    port,
                    "POST",
                    "/releases",
                    {"package": "libz", "version": bad_ver, "day": 5},
                    token="feed-tok",
                    idem_key="bad-ver-key",
                )
                assert_error(st, body, 422, "validation_failed", f"bad version {bad_ver!r}")

            for bad_day in (-1, True, False, 5.0, "5", None):
                st, body = json_request(
                    port,
                    "POST",
                    "/releases",
                    {"package": "libz", "version": "2.0.0", "day": bad_day},
                    token="feed-tok",
                    idem_key="bad-day-key",
                )
                assert_error(st, body, 422, "validation_failed", f"bad day {bad_day!r}")

            # Verify none of those 422s recorded "bad-pkg-key" (now usable!)
            st, body = json_request(
                port,
                "POST",
                "/releases",
                {"package": "0" + "a" * 63, "version": "0.0.0", "day": 5},
                token="feed-tok",
                idem_key="bad-pkg-key",
            )
            assert st == 201, f"422 should not have recorded key: {st} {body}"

            st, body = json_request(
                port,
                "POST",
                "/releases",
                {"package": "a-1", "version": "999999999.999999999.999999999", "day": 6},
                token="feed-tok",
                idem_key="max-ver-key",
            )
            assert st == 201, f"max version failed: {st} {body}"

            # 5. Step 5 (replay & reuse) beats step 6 (stale_time)
            # Highest accepted day is now 6; replay "rel-1" (day=2) with different JSON key order & whitespace
            raw_reordered = b'  { "version" : "1.0.0", "day": 2, "package": "libz" }  '
            st_r, data_r = raw_request(
                port,
                "POST",
                "/releases",
                body=raw_reordered,
                headers={"Authorization": "Bearer feed-tok", "Idempotency-Key": "rel-1"},
            )
            assert st_r == 201 and json.loads(data_r) == {
                "release": {"package": "libz", "version": "1.0.0", "day": 2}
            }, f"canonical replay failed: {st_r} {data_r}"

            # Reuse "rel-1" with different body on stale day=1 -> 409 idempotency_key_reuse (NOT stale_time)
            st, body = json_request(
                port,
                "POST",
                "/releases",
                {"package": "libz", "version": "1.0.1", "day": 1},
                token="feed-tok",
                idem_key="rel-1",
            )
            assert_error(st, body, 409, "idempotency_key_reuse", "step 5 reuse beats step 6 stale_time")

            # 6. Step 6 (stale_time) beats step 7 (already_released) and records refusal
            st, body = json_request(
                port,
                "POST",
                "/releases",
                {"package": "libz", "version": "1.0.0", "day": 4},
                token="feed-tok",
                idem_key="stale-rel-1",
            )
            assert_error(st, body, 409, "stale_time", "step 6 beats step 7 already_released")

            # Replaying stale-rel-1 returns exact 409 stale_time
            st, body = json_request(
                port,
                "POST",
                "/releases",
                {"package": "libz", "version": "1.0.0", "day": 4},
                token="feed-tok",
                idem_key="stale-rel-1",
            )
            assert_error(st, body, 409, "stale_time", "replay recorded stale_time")

            # Reusing stale-rel-1 with a different body (even valid day=10) -> 409 idempotency_key_reuse
            st, body = json_request(
                port,
                "POST",
                "/releases",
                {"package": "libz", "version": "3.0.0", "day": 10},
                token="feed-tok",
                idem_key="stale-rel-1",
            )
            assert_error(st, body, 409, "idempotency_key_reuse", "reuse after recorded refusal")

            # Step 7: already_released does NOT advance highest_accepted_day (day=50 fails -> day=6 still works!)
            st, body = json_request(
                port,
                "POST",
                "/releases",
                {"package": "libz", "version": "1.0.0", "day": 50},
                token="feed-tok",
                idem_key="dup-rel-1",
            )
            assert_error(st, body, 409, "already_released", "duplicate release")

            # Verify highest_accepted_day stayed 6 (not 50) by accepting day=6
            st, body = json_request(
                port,
                "POST",
                "/releases",
                {"package": "libz", "version": "1.2.0", "day": 6},
                token="feed-tok",
                idem_key="rel-day6",
            )
            assert st == 201, f"refusal must not advance highest_accepted_day: {st} {body}"

            # Replay of dup-rel-1 returns 409 already_released
            st, body = json_request(
                port,
                "POST",
                "/releases",
                {"package": "libz", "version": "1.0.0", "day": 50},
                token="feed-tok",
                idem_key="dup-rel-1",
            )
            assert_error(st, body, 409, "already_released", "replay recorded already_released")

            # 7. POST /tokens validation, errors, rotation, and idempotency continuity
            for label, payload in [
                ("neither role nor team_id", {"token": "x1", "day": 6}),
                ("both role and team_id", {"role": "feed", "team_id": "t1", "token": "x1", "day": 6}),
                ("role ops forbidden", {"role": "ops", "token": "x1", "day": 6}),
                ("role team invalid", {"role": "team", "token": "x1", "day": 6}),
                ("empty token", {"role": "feed", "token": "", "day": 6}),
                ("bad team_id", {"team_id": "bad/id", "token": "x1", "day": 6}),
                ("extra field", {"role": "feed", "token": "x1", "day": 6, "foo": 1}),
            ]:
                st, body = json_request(
                    port,
                    "POST",
                    "/tokens",
                    payload,
                    token="ops-tok",
                    idem_key="bad-tok-req",
                )
                assert_error(st, body, 422, "validation_failed", f"POST /tokens {label}")

            # Caller-scoped keys: ops can use "rel-1" (already used by feed) with no conflict!
            # Also test step 6 stale_time beats step 7 unknown team on POST /tokens
            st, body = json_request(
                port,
                "POST",
                "/tokens",
                {"team_id": "unknown-team", "token": "new-u1", "day": 1},
                token="ops-tok",
                idem_key="rel-1",
            )
            assert_error(st, body, 409, "stale_time", "ops caller scope + stale beats unknown team")

            # Unknown team -> 404 not_found, does NOT advance highest_accepted_day (day=99)
            st, body = json_request(
                port,
                "POST",
                "/tokens",
                {"team_id": "unknown-team", "token": "new-u1", "day": 99},
                token="ops-tok",
                idem_key="tok-unknown-team",
            )
            assert_error(st, body, 404, "not_found", "unknown team_id")

            # Replay unknown team refusal -> 404 not_found
            st, body = json_request(
                port,
                "POST",
                "/tokens",
                {"team_id": "unknown-team", "token": "new-u1", "day": 99},
                token="ops-tok",
                idem_key="tok-unknown-team",
            )
            assert_error(st, body, 404, "not_found", "replay unknown team_id")

            # Token already held (by another caller or by self) -> 409 token_taken, does NOT advance highest_accepted_day
            st, body = json_request(
                port,
                "POST",
                "/tokens",
                {"role": "feed", "token": "scanner-tok", "day": 88},
                token="ops-tok",
                idem_key="tok-taken-1",
            )
            assert_error(st, body, 409, "token_taken", "token currently held by scanner")

            st, body = json_request(
                port,
                "POST",
                "/tokens",
                {"role": "feed", "token": "feed-tok", "day": 88},
                token="ops-tok",
                idem_key="tok-taken-self",
            )
            assert_error(st, body, 409, "token_taken", "token currently held by target itself")

            # Rotate feed token on day 12 (confirming day=88/99 refusals did not advance day!)
            st, body = json_request(
                port,
                "POST",
                "/tokens",
                {"role": "feed", "token": "feed-tok-2", "day": 12},
                token="ops-tok",
                idem_key="rotate-feed-1",
            )
            assert st == 200 and body == {"token": {"role": "feed", "day": 12}}, f"rotate feed failed: {st} {body}"
            assert "feed-tok-2" not in json.dumps(body), "secret token leaked in response"

            # Retrying POST /tokens with same key replays 200 (not 409 token_taken!)
            st, body = json_request(
                port,
                "POST",
                "/tokens",
                {"role": "feed", "token": "feed-tok-2", "day": 12},
                token="ops-tok",
                idem_key="rotate-feed-1",
            )
            assert st == 200 and body == {"token": {"role": "feed", "day": 12}}, f"replay rotate feed failed: {st} {body}"

            # Old feed token is immediately 401
            st, body = json_request(
                port,
                "POST",
                "/releases",
                {"package": "libz", "version": "1.3.0", "day": 12},
                token="feed-tok",
                idem_key="after-rotate-old",
            )
            assert_error(st, body, 401, "unauthenticated", "old feed token must be 401")

            # Old feed token cannot be reused for any caller (409 token_taken)
            st, body = json_request(
                port,
                "POST",
                "/tokens",
                {"role": "scanner", "token": "feed-tok", "day": 12},
                token="ops-tok",
                idem_key="reuse-old-feed-tok",
            )
            assert_error(st, body, 409, "token_taken", "previously held token must be token_taken")

            # New feed token KEEPS caller's idempotency keys (even for stale day=2!)
            st, body = json_request(
                port,
                "POST",
                "/releases",
                {"package": "libz", "version": "1.0.0", "day": 2},
                token="feed-tok-2",
                idem_key="rel-1",
            )
            assert st == 201 and body == {
                "release": {"package": "libz", "version": "1.0.0", "day": 2}
            }, f"idempotency continuity across rotation failed: {st} {body}"

            # Reusing pre-rotation key with different body -> 409 idempotency_key_reuse
            st, body = json_request(
                port,
                "POST",
                "/releases",
                {"package": "libz", "version": "9.9.9", "day": 12},
                token="feed-tok-2",
                idem_key="rel-1",
            )
            assert_error(st, body, 409, "idempotency_key_reuse", "pre-rotation key reuse conflict")

            # Rotate team token
            st, body = json_request(
                port,
                "POST",
                "/tokens",
                {"team_id": "t1", "token": "team1-tok-2", "day": 15},
                token="ops-tok",
                idem_key="rotate-t1-1",
            )
            assert st == 200 and body == {"token": {"team_id": "t1", "day": 15}}, f"rotate team failed: {st} {body}"
            assert "team1-tok-2" not in json.dumps(body), "secret team token leaked"

            # Old team token -> 401; new team token authenticates (403 on /releases)
            st, body = json_request(port, "POST", "/releases", {}, token="team1-tok", idem_key="x")
            assert_error(st, body, 401, "unauthenticated", "old team1 token")
            st, body = json_request(port, "POST", "/releases", {}, token="team1-tok-2", idem_key="x")
            assert_error(st, body, 403, "forbidden", "new team1 token authenticated as team")

            # 8. Concurrent burst test (serialization under simultaneous writes)
            def _post_rel(i: int) -> tuple[int, Any]:
                return json_request(
                    port,
                    "POST",
                    "/releases",
                    {"package": "conc-pkg", "version": f"1.0.{i}", "day": 15},
                    token="feed-tok-2",
                    idem_key=f"conc-{i}",
                )

            with concurrent.futures.ThreadPoolExecutor(max_workers=20) as pool:
                futs = [pool.submit(_post_rel, i) for i in range(20)]
                results = [f.result() for f in futs]
            for i, (st, body) in enumerate(results):
                assert st == 201 and body["release"]["version"] == f"1.0.{i}", (
                    f"concurrent release {i} failed: {st} {body}"
                )

            # Concurrent duplicate race on same (package, version) with distinct keys:
            # exactly one 201 and nineteen 409 already_released
            def _race_dup(i: int) -> tuple[int, Any]:
                return json_request(
                    port,
                    "POST",
                    "/releases",
                    {"package": "race-pkg", "version": "1.0.0", "day": 16},
                    token="feed-tok-2",
                    idem_key=f"race-dup-{i}",
                )

            with concurrent.futures.ThreadPoolExecutor(max_workers=20) as pool:
                race_results = list(pool.map(_race_dup, range(20)))
            statuses = [st for st, _ in race_results]
            assert statuses.count(201) == 1 and statuses.count(409) == 19, (
                f"duplicate race expected 1x201 + 19x409, got {statuses}"
            )

            # 9. Abrupt SIGKILL (kill -9) + restart durability check
            stop_server(proc, sig=signal.SIGKILL)
            port = find_free_port()
            proc = start_server(port, tmpdir)

            # Rotated tokens persisted; old tokens still 401
            st, body = json_request(port, "POST", "/releases", {}, token="feed-tok", idem_key="post-kill-1")
            assert_error(st, body, 401, "unauthenticated", "post-SIGKILL old feed token")
            st, body = json_request(port, "POST", "/releases", {}, token="team1-tok-2", idem_key="post-kill-2")
            assert_error(st, body, 403, "forbidden", "post-SIGKILL new team1 token")

            # Used tokens persisted
            st, body = json_request(
                port,
                "POST",
                "/tokens",
                {"role": "scanner", "token": "team1-tok", "day": 16},
                token="ops-tok",
                idem_key="post-kill-used-tok",
            )
            assert_error(st, body, 409, "token_taken", "post-SIGKILL used_tokens persisted")

            # Releases & highest_accepted_day (16) persisted
            st, body = json_request(
                port,
                "POST",
                "/releases",
                {"package": "race-pkg", "version": "1.0.0", "day": 16},
                token="feed-tok-2",
                idem_key="post-kill-dup-rel",
            )
            assert_error(st, body, 409, "already_released", "post-SIGKILL release persisted")

            st, body = json_request(
                port,
                "POST",
                "/releases",
                {"package": "post-kill-pkg", "version": "1.0.0", "day": 15},
                token="feed-tok-2",
                idem_key="post-kill-stale",
            )
            assert_error(st, body, 409, "stale_time", "post-SIGKILL highest_accepted_day=16 persisted")

            # Idempotency keys persisted (replay 201, replay 200, replay 409, and reuse conflict)
            st, body = json_request(
                port,
                "POST",
                "/releases",
                {"package": "libz", "version": "1.0.0", "day": 2},
                token="feed-tok-2",
                idem_key="rel-1",
            )
            assert st == 201 and body == {
                "release": {"package": "libz", "version": "1.0.0", "day": 2}
            }, f"post-SIGKILL replay 201 failed: {st} {body}"

            st, body = json_request(
                port,
                "POST",
                "/tokens",
                {"role": "feed", "token": "feed-tok-2", "day": 12},
                token="ops-tok",
                idem_key="rotate-feed-1",
            )
            assert st == 200 and body == {"token": {"role": "feed", "day": 12}}, (
                f"post-SIGKILL replay 200 failed: {st} {body}"
            )

            st, body = json_request(
                port,
                "POST",
                "/releases",
                {"package": "libz", "version": "1.0.0", "day": 4},
                token="feed-tok-2",
                idem_key="stale-rel-1",
            )
            assert_error(st, body, 409, "stale_time", "post-SIGKILL replay 409 stale_time")

            st, body = json_request(
                port,
                "POST",
                "/releases",
                {"package": "other", "version": "1.0.0", "day": 16},
                token="feed-tok-2",
                idem_key="rel-1",
            )
            assert_error(st, body, 409, "idempotency_key_reuse", "post-SIGKILL reuse conflict")

            # 10. Second reset wipes all state cleanly
            st, body = json_request(port, "POST", "/_test/reset", base_reset_payload())
            assert st == 204 and body is None, f"second reset failed: {st} {body}"

            # Original feed-tok works again, day=0 accepted, libz 1.0.0 can be released again, rel-1 is fresh
            st, body = json_request(
                port,
                "POST",
                "/releases",
                {"package": "libz", "version": "1.0.0", "day": 0},
                token="feed-tok",
                idem_key="rel-1",
            )
            assert st == 201 and body == {
                "release": {"package": "libz", "version": "1.0.0", "day": 0}
            }, f"post-reset clean state failed: {st} {body}"

            # Previously rotated token feed-tok-2 is no longer in used_tokens after reset
            st, body = json_request(
                port,
                "POST",
                "/tokens",
                {"role": "scanner", "token": "feed-tok-2", "day": 0},
                token="ops-tok",
                idem_key="post-reset-tok",
            )
            assert st == 200 and body == {"token": {"role": "scanner", "day": 0}}, (
                f"post-reset token reuse failed: {st} {body}"
            )

            # 11. HTTP/1.1 persistent keep-alive & chunked request body check
            ka = http.client.HTTPConnection("127.0.0.1", port, timeout=5.0)
            try:
                ka.request("GET", "/health")
                r1 = ka.getresponse()
                assert r1.status == 200 and json.loads(r1.read())["status"] == "ok"

                # Chunked POST /releases on the same keep-alive socket
                chunk_payload = json.dumps({"package": "chunk-pkg", "version": "1.0.0", "day": 1}).encode("utf-8")
                chunked = f"{len(chunk_payload):x}\r\n".encode("ascii") + chunk_payload + b"\r\n0\r\n\r\n"
                ka.putrequest("POST", "/releases")
                ka.putheader("Authorization", "Bearer feed-tok")
                ka.putheader("Idempotency-Key", "chunk-rel-1")
                ka.putheader("Transfer-Encoding", "chunked")
                ka.endheaders()
                ka.send(chunked)
                r2 = ka.getresponse()
                r2_body = json.loads(r2.read())
                assert r2.status == 201 and r2_body["release"]["package"] == "chunk-pkg"

                # 204 reset on the same keep-alive socket (verify no Content-Length on 204)
                reset_bytes = json.dumps(base_reset_payload()).encode("utf-8")
                ka.request("POST", "/_test/reset", body=reset_bytes, headers={"Content-Type": "application/json"})
                r3 = ka.getresponse()
                assert r3.status == 204 and r3.getheader("Content-Length") is None and r3.read() == b""

                # Follow-up request on the SAME socket after 204 still works cleanly
                ka.request("GET", "/health")
                r4 = ka.getresponse()
                assert r4.status == 200 and json.loads(r4.read())["status"] == "ok"
            finally:
                ka.close()

            print("S1.1 CHECK PASSED: all assertions green (endpoints, §4 check order, validation, token rotation + idempotency continuity, concurrency, SIGKILL durability, reset wipe, HTTP/1.1 keep-alive & chunked).")
        finally:
            stop_server(proc)


if __name__ == "__main__":
    run_checks()

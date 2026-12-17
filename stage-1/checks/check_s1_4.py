#!/usr/bin/env python3
"""Clean-state verification & E2E suite for Stage 1, sub-stage S1.4."""

from __future__ import annotations

import copy
import hashlib
import http.client
import json
import os
import random
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

STAGE1_DIR = Path(__file__).resolve().parent.parent
MAX_INT64 = (1 << 63) - 1


def find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def start_server(
    port: int,
    data_dir: str,
    *,
    cwd: Path | None = None,
    use_minus_s: bool = False,
    set_pythonpath: bool = True,
) -> tuple[subprocess.Popen[bytes], float]:
    t0 = time.monotonic()
    env = os.environ.copy()
    env["PORT"] = str(port)
    env["HOST"] = "127.0.0.1"
    env["DATA_DIR"] = data_dir
    if set_pythonpath:
        env["PYTHONPATH"] = str(STAGE1_DIR)
    else:
        env.pop("PYTHONPATH", None)
    cmd = [sys.executable]
    if use_minus_s:
        cmd.append("-S")
    cmd.extend(["-m", "exposure"])
    proc = subprocess.Popen(
        cmd,
        cwd=str(cwd if cwd is not None else STAGE1_DIR),
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    deadline = time.monotonic() + 15.0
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
                return proc, (time.monotonic() - t0) * 1000.0
        except OSError:
            pass
        time.sleep(0.03)
    proc.kill()
    raise RuntimeError("Server did not become healthy within 15s")


def stop_server(proc: subprocess.Popen[bytes], sig: int = signal.SIGTERM) -> None:
    if proc.poll() is None:
        proc.send_signal(sig)
        try:
            proc.wait(timeout=5.0)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5.0)


class Client:
    """Persistent HTTP/1.1 client for clean-state and benchmark tests."""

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
    assert isinstance(body, dict) and "error" in body, f"{ctx}: malformed error body {body}"
    assert body["error"]["code"] == expected_code, (
        f"{ctx}: expected error code {expected_code!r}, got {body['error']['code']!r}"
    )


def canonical_json(obj: Any) -> str:
    return json.dumps(
        obj,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )


def resign_export(doc: dict[str, Any]) -> dict[str, Any]:
    """Recompute SHA-256 checksum for testing strict post-checksum schema validation."""
    out = copy.deepcopy(doc)
    out["checksum"] = hashlib.sha256(
        canonical_json(out["state"]).encode("utf-8")
    ).hexdigest()
    return out


def test_methods_and_empty_roundtrip() -> None:
    """Verify 405 guards, keep-alive hygiene, and empty post-boot export/import."""
    with tempfile.TemporaryDirectory(prefix="exposure-s1-4-empty-a-") as dir_a, tempfile.TemporaryDirectory(
        prefix="exposure-s1-4-empty-b-"
    ) as dir_b:
        port_a = find_free_port()
        port_b = find_free_port()
        proc_a, _ = start_server(port_a, dir_a)
        proc_b, _ = start_server(port_b, dir_b)
        try:
            # 1. Method guards on /_test/export and /_test/import on a single keep-alive socket
            raw = http.client.HTTPConnection("127.0.0.1", port_a, timeout=5.0)
            try:
                for m in ("POST", "PUT", "DELETE", "PATCH", "HEAD"):
                    raw.request(
                        m,
                        "/_test/export",
                        body=b'{"x":1}' if m in ("POST", "PUT", "PATCH") else None,
                        headers={"Content-Type": "application/json"}
                        if m in ("POST", "PUT", "PATCH")
                        else {},
                    )
                    r = raw.getresponse()
                    b = r.read()
                    assert r.status == 405, f"{m} /_test/export expected 405, got {r.status}"
                    if m != "HEAD":
                        assert json.loads(b)["error"]["code"] == "method_not_allowed"
                    raw.request("GET", "/health")
                    hr = raw.getresponse()
                    assert hr.status == 200 and json.loads(hr.read()) == {"status": "ok"}

                for m in ("GET", "PUT", "DELETE", "PATCH", "HEAD"):
                    raw.request(
                        m,
                        "/_test/import",
                        body=b'{"y":2}' if m in ("PUT", "PATCH") else None,
                        headers={"Content-Type": "application/json"}
                        if m in ("PUT", "PATCH")
                        else {},
                    )
                    r = raw.getresponse()
                    b = r.read()
                    assert r.status == 405, f"{m} /_test/import expected 405, got {r.status}"
                    if m != "HEAD":
                        assert json.loads(b)["error"]["code"] == "method_not_allowed"
                    raw.request("GET", "/health")
                    hr = raw.getresponse()
                    assert hr.status == 200 and json.loads(hr.read()) == {"status": "ok"}
            finally:
                raw.close()

            cli_a = Client(port_a)
            cli_b = Client(port_b)
            try:
                # 2. Fresh post-boot export from A (no auth needed)
                st, empty_export = cli_a.request("GET", "/_test/export")
                assert st == 200, f"empty export failed: {st} {empty_export}"
                assert empty_export["format"] == "exposure-stage1-export"
                assert empty_export["schema_version"] == 1
                assert empty_export["state"]["highest_accepted_day"] == 0
                assert empty_export["state"]["callers"] == []
                assert empty_export["state"]["teams"] == []

                # Populate B with non-empty state via reset
                st, _ = cli_b.request(
                    "POST",
                    "/_test/reset",
                    {
                        "teams": [{"team_id": "t1", "token": "t1-tok"}],
                        "deployments": [
                            {"deployment_id": "d1", "team_id": "t1", "criticality": 2, "windows": [0]}
                        ],
                        "feed_token": "f-tok",
                        "scanner_token": "s-tok",
                        "ops_token": "o-tok",
                    },
                )
                assert st == 204
                st, _ = cli_b.request("GET", "/summary", token="o-tok")
                assert st == 200

                # Import A's empty post-boot export into B -> wipes B cleanly
                st, body = cli_b.request("POST", "/_test/import", empty_export)
                assert st == 204 and body is None, f"empty import failed: {st} {body}"

                # Previous ops token on B is now unknown (401)
                st, body = cli_b.request("GET", "/summary", token="o-tok")
                assert_error(st, body, 401, "unauthenticated", "post-empty-import auth")

                # Re-export from B equals A's empty export
                st, re_export = cli_b.request("GET", "/_test/export")
                assert st == 200 and re_export == empty_export
            finally:
                cli_a.close()
                cli_b.close()
        finally:
            stop_server(proc_a)
            stop_server(proc_b)


def test_cross_instance_equivalence_sigkill_and_rejection() -> None:
    """Verify full cross-instance export->import equivalence, MAX_INT64 fix_by,
    SIGKILL durability, and strict 422 rejection of every invalid/tampered document."""
    with tempfile.TemporaryDirectory(prefix="exposure-s1-4-eq-a-") as dir_a, tempfile.TemporaryDirectory(
        prefix="exposure-s1-4-eq-b-"
    ) as dir_b:
        port_a = find_free_port()
        port_b = find_free_port()
        proc_a, _ = start_server(port_a, dir_a)
        proc_b, _ = start_server(port_b, dir_b)
        try:
            cli_a = Client(port_a)
            cli_b = Client(port_b)
            try:
                # Populate rich state on Instance A
                st, _ = cli_a.request(
                    "POST",
                    "/_test/reset",
                    {
                        "teams": [
                            {"team_id": "t1", "token": "t1-old"},
                            {"team_id": "t2", "token": "t2-tok"},
                        ],
                        "deployments": [
                            {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0, 3]},
                            {"deployment_id": "d2", "team_id": "t1", "criticality": 5, "windows": [1]},
                            {"deployment_id": "d3", "team_id": "t2", "criticality": 2, "windows": [0, 4]},
                        ],
                        "feed_token": "feed-old",
                        "scanner_token": "scan-tok",
                        "ops_token": "ops-tok",
                    },
                )
                assert st == 204

                # Releases on day 1 (using feed-old)
                for ver, key in [("1.0.0", "r1"), ("1.1.0", "r2"), ("2.0.0", "r3")]:
                    st, _ = cli_a.request(
                        "POST",
                        "/releases",
                        {"package": "libz", "version": ver, "day": 1},
                        token="feed-old",
                        idem_key=key,
                    )
                    assert st == 201
                # Recorded 409 already_released refusal under feed idempotency key
                st, ref_already_rel = cli_a.request(
                    "POST",
                    "/releases",
                    {"package": "libz", "version": "1.0.0", "day": 1},
                    token="feed-old",
                    idem_key="r-dup-409",
                )
                assert_error(st, ref_already_rel, 409, "already_released", "seed dup release")

                # Rotate feed token and t1 token on day 2
                st, _ = cli_a.request(
                    "POST",
                    "/tokens",
                    {"role": "feed", "token": "feed-new", "day": 2},
                    token="ops-tok",
                    idem_key="rot-feed",
                )
                assert st == 200
                st, _ = cli_a.request(
                    "POST",
                    "/tokens",
                    {"team_id": "t1", "token": "t1-new", "day": 2},
                    token="ops-tok",
                    idem_key="rot-t1",
                )
                assert st == 200

                # Advisories on day 3 (with rotated feed-new)
                st, _ = cli_a.request(
                    "POST",
                    "/advisories",
                    {
                        "advisory_id": "ADV-1",
                        "package": "libz",
                        "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}],
                        "severity": 95,
                        "likelihood": 600,
                        "day": 3,
                    },
                    token="feed-new",
                    idem_key="a1",
                )
                assert st == 201
                st, _ = cli_a.request(
                    "POST",
                    "/advisories",
                    {
                        "advisory_id": "ADV-2",
                        "package": "libz",
                        "ranges": [{"introduced": None, "fixed": "1.1.0"}],
                        "severity": 50,
                        "likelihood": 200,
                        "day": 3,
                    },
                    token="feed-new",
                    idem_key="a2",
                )
                assert st == 201

                # Scans on day 4 (opens ADV-1 fix_by=11 and ADV-2 fix_by=94 on d1; ADV-1 on d3)
                st, _ = cli_a.request(
                    "POST",
                    "/deployments/d1/scans",
                    {"day": 4, "packages": [{"package": "libz", "version": "1.0.0"}]},
                    token="scan-tok",
                    idem_key="s-d1-4",
                )
                assert st == 200
                st, _ = cli_a.request(
                    "POST",
                    "/deployments/d3/scans",
                    {"day": 4, "packages": [{"package": "libz", "version": "1.1.0"}]},
                    token="scan-tok",
                    idem_key="s-d3-4",
                )
                assert st == 200

                # Re-scan d1 with 1.1.0 on day 6 -> closes ADV-2, keeps ADV-1 open with immutable fix_by=11!
                st, _ = cli_a.request(
                    "POST",
                    "/deployments/d1/scans",
                    {"day": 6, "packages": [{"package": "libz", "version": "1.1.0"}]},
                    token="scan-tok",
                    idem_key="s-d1-6",
                )
                assert st == 200

                # Flag ADV-1 exploited on day 7
                st, _ = cli_a.request(
                    "POST",
                    "/advisories/ADV-1/exploited",
                    {"day": 7},
                    token="feed-new",
                    idem_key="exp-a1",
                )
                assert st == 200

                # Change d1 criticality & windows on day 8 (must not move fix_by=11)
                st, _ = cli_a.request(
                    "POST",
                    "/deployments/d1/changes",
                    {"day": 8, "criticality": 5, "windows": [3, 6]},
                    token="ops-tok",
                    idem_key="chg-d1",
                )
                assert st == 200

                # Plan on day 10 (10 % 7 == 3 -> d1 is in window)
                st, plan10_a = cli_a.request(
                    "POST",
                    "/plans",
                    {"day": 10, "slots": 2},
                    token="ops-tok",
                    idem_key="plan-10",
                )
                assert st == 201 and len(plan10_a["plan"]["upgrades"]) == 1

                # Record a 409 stale_time refusal on ops idempotency key
                st, ref_stale = cli_a.request(
                    "POST",
                    "/plans",
                    {"day": 5, "slots": 1},
                    token="ops-tok",
                    idem_key="plan-stale-409",
                )
                assert_error(st, ref_stale, 409, "stale_time", "seed stale plan")

                # Snapshot Instance A reads
                st, exp_doc_a = cli_a.request("GET", "/_test/export")
                assert st == 200
                st, summ_a = cli_a.request("GET", "/summary", token="ops-tok")
                assert st == 200
                st, exps_a = cli_a.request("GET", "/exposures", token="ops-tok")
                assert st == 200
                st, d1_a = cli_a.request("GET", "/deployments/d1", token="t1-new")
                assert st == 200
                st, adv1_a = cli_a.request("GET", "/advisories/ADV-1", token="ops-tok")
                assert st == 200

                # Re-serialize export with pretty formatting & different key order to test client JSON round-trip
                pretty_bytes = json.dumps(
                    {
                        "state": exp_doc_a["state"],
                        "checksum": exp_doc_a["checksum"],
                        "schema_version": exp_doc_a["schema_version"],
                        "format": exp_doc_a["format"],
                    },
                    indent=2,
                ).encode("utf-8")

                # Import into fresh Instance B
                st, body = cli_b.request("POST", "/_test/import", raw_body=pretty_bytes)
                assert st == 204 and body is None, f"import into B failed: {st} {body}"

                def verify_b_equivalence(phase: str) -> None:
                    # Exact read equivalence
                    st_, summ_b = cli_b.request("GET", "/summary", token="ops-tok")
                    assert st_ == 200 and summ_b == summ_a, f"{phase}: summary mismatch {summ_b} != {summ_a}"
                    st_, exps_b = cli_b.request("GET", "/exposures", token="ops-tok")
                    assert st_ == 200 and exps_b == exps_a, f"{phase}: exposures mismatch"
                    assert exps_b["exposures"][0]["fix_by"] == 11, f"{phase}: fix_by changed"
                    st_, d1_b = cli_b.request("GET", "/deployments/d1", token="t1-new")
                    assert st_ == 200 and d1_b == d1_a, f"{phase}: d1 mismatch"
                    st_, adv1_b = cli_b.request("GET", "/advisories/ADV-1", token="ops-tok")
                    assert st_ == 200 and adv1_b == adv1_a, f"{phase}: adv1 mismatch"

                    # Rotated tokens & used_tokens enforcement
                    st_, b_ = cli_b.request("GET", "/deployments/d1", token="t1-old")
                    assert_error(st_, b_, 401, "unauthenticated", f"{phase}: old t1 token")
                    st_, b_ = cli_b.request("GET", "/deployments/d3", token="t1-new")
                    assert_error(st_, b_, 404, "not_found", f"{phase}: team 404 isolation")
                    st_, b_ = cli_b.request(
                        "POST",
                        "/releases",
                        {"package": "libz", "version": "3.0.0", "day": 10},
                        token="feed-old",
                        idem_key=f"old-feed-chk-{phase}",
                    )
                    assert_error(st_, b_, 401, "unauthenticated", f"{phase}: old feed token")

                    # Idempotency replay across token rotation (feed-new replays feed-old's key r1 & r-dup-409!)
                    st_, b_ = cli_b.request(
                        "POST",
                        "/releases",
                        {"package": "libz", "version": "1.0.0", "day": 1},
                        token="feed-new",
                        idem_key="r1",
                    )
                    assert st_ == 201 and b_ == {
                        "release": {"package": "libz", "version": "1.0.0", "day": 1}
                    }, f"{phase}: rotated feed replay r1 failed: {st_} {b_}"

                    st_, b_ = cli_b.request(
                        "POST",
                        "/releases",
                        {"package": "libz", "version": "1.0.0", "day": 1},
                        token="feed-new",
                        idem_key="r-dup-409",
                    )
                    assert st_ == 409 and b_ == ref_already_rel, f"{phase}: 409 replay failed"

                    # Idempotency key reuse with different body -> 409 idempotency_key_reuse
                    st_, b_ = cli_b.request(
                        "POST",
                        "/releases",
                        {"package": "libz", "version": "9.9.9", "day": 10},
                        token="feed-new",
                        idem_key="r1",
                    )
                    assert_error(st_, b_, 409, "idempotency_key_reuse", f"{phase}: key reuse")

                    # Recorded stale_time refusal replay & plan replay
                    st_, b_ = cli_b.request(
                        "POST",
                        "/plans",
                        {"day": 5, "slots": 1},
                        token="ops-tok",
                        idem_key="plan-stale-409",
                    )
                    assert st_ == 409 and b_ == ref_stale, f"{phase}: stale replay failed"

                    st_, b_ = cli_b.request(
                        "POST",
                        "/plans",
                        {"day": 10, "slots": 2},
                        token="ops-tok",
                        idem_key="plan-10",
                    )
                    assert st_ == 201 and b_ == plan10_a, f"{phase}: plan replay failed"

                    # Re-export from B matches A byte-for-byte / structurally
                    st_, exp_doc_b = cli_b.request("GET", "/_test/export")
                    assert st_ == 200 and exp_doc_b == exp_doc_a, f"{phase}: re-export mismatch"

                verify_b_equivalence("before-sigkill")

                # SIGKILL Instance B immediately after import and restart on same DATA_DIR!
                cli_b.close()
                stop_server(proc_b, sig=signal.SIGKILL)
                proc_b, _ = start_server(port_b, dir_b)
                cli_b = Client(port_b)

                verify_b_equivalence("after-sigkill")

                # Verify new state-dependent refusals on B (token_taken, already_planned, stale_time)
                # Keep a snapshot first so we can verify invalid imports below don't mutate B
                st, b_ = cli_b.request(
                    "POST",
                    "/tokens",
                    {"role": "feed", "token": "feed-old", "day": 10},
                    token="ops-tok",
                    idem_key="try-reuse-old-tok",
                )
                assert_error(st, b_, 409, "token_taken", "imported used_tokens enforcement")

                st, b_ = cli_b.request(
                    "POST",
                    "/plans",
                    {"day": 10, "slots": 1},
                    token="ops-tok",
                    idem_key="try-plan-10-again",
                )
                assert_error(st, b_, 409, "already_planned", "imported plan day enforcement")

                st, b_ = cli_b.request(
                    "POST",
                    "/releases",
                    {"package": "libz", "version": "2.1.0", "day": 9},
                    token="feed-new",
                    idem_key="try-stale-9",
                )
                assert_error(st, b_, 409, "stale_time", "imported highest_accepted_day enforcement")

                # --- Invalid / tampered import rejection (422, ZERO mutation) ---
                st, snap_before = cli_b.request("GET", "/_test/export")
                assert st == 200

                bad_raw_cases: list[tuple[str, bytes]] = [
                    ("empty", b""),
                    ("malformed-json", b"{not json"),
                    ("nan-constant", b'{"a": NaN}'),
                    ("array", b"[]"),
                    ("empty-obj", b"{}"),
                    (
                        "reset-payload",
                        json.dumps(
                            {
                                "teams": [],
                                "deployments": [],
                                "feed_token": "f",
                                "scanner_token": "s",
                                "ops_token": "o",
                            }
                        ).encode("utf-8"),
                    ),
                ]
                for label, raw_b in bad_raw_cases:
                    st, err = cli_b.request("POST", "/_test/import", raw_body=raw_b)
                    assert_error(st, err, 422, "validation_failed", f"bad raw import ({label})")

                # Envelope tampering
                bad_docs: list[tuple[str, dict[str, Any]]] = []
                d_fmt = copy.deepcopy(snap_before)
                d_fmt["format"] = "other-service-export"
                bad_docs.append(("wrong-format", d_fmt))

                d_ver = copy.deepcopy(snap_before)
                d_ver["schema_version"] = 2
                bad_docs.append(("wrong-schema-version", d_ver))

                d_ver_bool = copy.deepcopy(snap_before)
                d_ver_bool["schema_version"] = True
                bad_docs.append(("bool-schema-version", d_ver_bool))

                d_extra = copy.deepcopy(snap_before)
                d_extra["extra"] = 1
                bad_docs.append(("extra-envelope-key", d_extra))

                d_missing = copy.deepcopy(snap_before)
                del d_missing["checksum"]
                bad_docs.append(("missing-checksum", d_missing))

                d_bad_chk = copy.deepcopy(snap_before)
                d_bad_chk["checksum"] = "0" * 64
                bad_docs.append(("wrong-checksum", d_bad_chk))

                d_tampered = copy.deepcopy(snap_before)
                d_tampered["state"]["highest_accepted_day"] = 99
                bad_docs.append(("tampered-without-checksum", d_tampered))

                # Forged-checksum semantic / FK / Rule-2 violations
                f_extra = copy.deepcopy(snap_before)
                f_extra["state"]["unknown_table"] = []
                bad_docs.append(("forged-extra-state-key", resign_export(f_extra)))

                f_bool_day = copy.deepcopy(snap_before)
                f_bool_day["state"]["highest_accepted_day"] = True
                bad_docs.append(("forged-bool-day", resign_export(f_bool_day)))

                f_fk_dep = copy.deepcopy(snap_before)
                f_fk_dep["state"]["deployments"][0]["team_id"] = "ghost-team"
                bad_docs.append(("forged-broken-dep-fk", resign_export(f_fk_dep)))

                f_tok_missing = copy.deepcopy(snap_before)
                f_tok_missing["state"]["used_tokens"] = [
                    t for t in f_tok_missing["state"]["used_tokens"] if t != "ops-tok"
                ]
                bad_docs.append(("forged-current-token-not-in-used", resign_export(f_tok_missing)))

                f_unreleased = copy.deepcopy(snap_before)
                f_unreleased["state"]["deployment_packages"][0]["version"] = "9.9.9"
                bad_docs.append(("forged-unreleased-dep-pkg", resign_export(f_unreleased)))

                f_null_scan = copy.deepcopy(snap_before)
                for dep in f_null_scan["state"]["deployments"]:
                    if dep["deployment_id"] == "d1":
                        dep["last_scan_day"] = None
                bad_docs.append(("forged-pkgs-with-null-scan", resign_export(f_null_scan)))

                f_missing_exp = copy.deepcopy(snap_before)
                f_missing_exp["state"]["exposures"] = []
                bad_docs.append(("forged-missing-rule2-exposure", resign_export(f_missing_exp)))

                f_bad_fixby = copy.deepcopy(snap_before)
                f_bad_fixby["state"]["exposures"][0]["fix_by"] += 1
                bad_docs.append(("forged-wrong-fix-by", resign_export(f_bad_fixby)))

                f_future_rel = copy.deepcopy(snap_before)
                f_future_rel["state"]["releases"][0]["day"] = 999
                bad_docs.append(("forged-release-day-gt-highest", resign_export(f_future_rel)))

                f_empty_callers = copy.deepcopy(snap_before)
                f_empty_callers["state"]["callers"] = []
                bad_docs.append(("forged-empty-callers-nonempty-state", resign_export(f_empty_callers)))

                for label, bad_doc in bad_docs:
                    st, err = cli_b.request("POST", "/_test/import", bad_doc)
                    assert_error(st, err, 422, "validation_failed", f"bad doc ({label})")

                # Confirm zero state mutation after all 23 rejected imports
                st, snap_after = cli_b.request("GET", "/_test/export")
                assert st == 200 and snap_after == snap_before, "Rejected imports mutated state!"

                # --- Exact MAX_INT64 + 180 fix_by round-trip + SIGKILL ---
                st, _ = cli_a.request(
                    "POST",
                    "/advisories",
                    {
                        "advisory_id": "ADV-MAX64",
                        "package": "libz",
                        "ranges": [{"introduced": None, "fixed": None}],
                        "severity": 10,
                        "likelihood": 0,
                        "day": MAX_INT64,
                    },
                    token="feed-new",
                    idem_key="adv-max64",
                )
                assert st == 201
                st, exp_max = cli_a.request("GET", "/_test/export")
                assert st == 200
                st, _ = cli_b.request("POST", "/_test/import", exp_max)
                assert st == 204
                cli_b.close()
                stop_server(proc_b, sig=signal.SIGKILL)
                proc_b, _ = start_server(port_b, dir_b)
                cli_b = Client(port_b)
                st, exps_max = cli_b.request("GET", "/exposures", token="ops-tok")
                assert st == 200
                found = [
                    e for e in exps_max["exposures"] if e["advisory_id"] == "ADV-MAX64"
                ]
                assert len(found) == 2 and all(
                    e["fix_by"] == MAX_INT64 + 180 for e in found
                ), f"MAX_INT64 fix_by corrupted after import+SIGKILL: {found}"
            finally:
                cli_a.close()
                cli_b.close()
        finally:
            stop_server(proc_a)
            stop_server(proc_b)


def test_max_scale_export_import_reset_and_concurrency() -> dict[str, float]:
    """Verify full §2 max-scale export/import/reset (< 10s) and 50-in-flight mixed concurrency (< 1s)."""
    rng = random.Random(2026)
    with tempfile.TemporaryDirectory(prefix="exposure-s1-4-scale-a-") as dir_a, tempfile.TemporaryDirectory(
        prefix="exposure-s1-4-scale-b-"
    ) as dir_b:
        port_a = find_free_port()
        port_b = find_free_port()
        proc_a, _ = start_server(port_a, dir_a)
        proc_b, _ = start_server(port_b, dir_b)
        try:
            cli_a = Client(port_a, timeout=30.0)
            cli_b = Client(port_b, timeout=30.0)
            try:
                teams = [{"team_id": f"team-{i:02d}", "token": f"tok-{i:02d}"} for i in range(20)]
                deployments = [
                    {
                        "deployment_id": f"dep-{i:03d}",
                        "team_id": f"team-{i % 20:02d}",
                        "criticality": (i % 5) + 1,
                        "windows": [i % 7],
                    }
                    for i in range(300)
                ]
                reset_payload = {
                    "teams": teams,
                    "deployments": deployments,
                    "feed_token": "feed-tok",
                    "scanner_token": "scan-tok",
                    "ops_token": "ops-tok",
                }
                st, _ = cli_a.request("POST", "/_test/reset", reset_payload)
                assert st == 204

                # 100 packages x 30 releases = 3,000 releases
                packages = [f"pkg-{i:03d}" for i in range(100)]
                for p_idx, pkg in enumerate(packages):
                    for v_idx in range(30):
                        st, _ = cli_a.request(
                            "POST",
                            "/releases",
                            {"package": pkg, "version": f"1.{v_idx}.0", "day": 0},
                            token="feed-tok",
                            idem_key=f"r-{p_idx}-{v_idx}",
                        )
                        assert st == 201

                # 600 advisories (6 per package)
                for p_idx, pkg in enumerate(packages):
                    for a_idx in range(6):
                        intro_m = a_idx * 3
                        fixed_m = min(29, intro_m + 10)
                        st, _ = cli_a.request(
                            "POST",
                            "/advisories",
                            {
                                "advisory_id": f"ADV-{p_idx:03d}-{a_idx}",
                                "package": pkg,
                                "ranges": [{"introduced": f"1.{intro_m}.0", "fixed": f"1.{fixed_m}.0"}],
                                "severity": 25 + a_idx * 15,
                                "likelihood": a_idx * 180,
                                "day": 1,
                            },
                            token="feed-tok",
                            idem_key=f"a-{p_idx}-{a_idx}",
                        )
                        assert st == 201

                # 300 deployments x 30 packages = 9,000 deployment_packages
                for d_idx in range(300):
                    chosen = rng.sample(packages, 30)
                    pkgs_payload = [
                        {"package": p, "version": f"1.{rng.randint(0, 14)}.0"}
                        for p in chosen
                    ]
                    st, _ = cli_a.request(
                        "POST",
                        f"/deployments/dep-{d_idx:03d}/scans",
                        {"day": 2, "packages": pkgs_payload},
                        token="scan-tok",
                        idem_key=f"s-{d_idx}",
                    )
                    assert st == 200

                # 180 days / 180 plans (days 3..182)
                for day in range(3, 183):
                    st, pbody = cli_a.request(
                        "POST",
                        "/plans",
                        {"day": day, "slots": 10},
                        token="ops-tok",
                        idem_key=f"plan-{day}",
                    )
                    assert st == 201, f"max-scale plan day {day} failed: {st} {pbody}"

                st, summ_a = cli_a.request("GET", "/summary", token="ops-tok")
                assert st == 200 and summ_a["day"] == 182 and summ_a["open_exposures"] > 0

                # Measure GET /_test/export
                t0 = time.monotonic()
                raw_conn = http.client.HTTPConnection("127.0.0.1", port_a, timeout=30.0)
                raw_conn.request("GET", "/_test/export")
                exp_resp = raw_conn.getresponse()
                exp_bytes = exp_resp.read()
                raw_conn.close()
                export_ms = (time.monotonic() - t0) * 1000.0
                assert exp_resp.status == 200
                assert export_ms < 10000.0, f"max-scale export took {export_ms:.1f}ms >= 10s"

                # Measure POST /_test/import into fresh Instance B
                t0 = time.monotonic()
                st, _ = cli_b.request("POST", "/_test/import", raw_body=exp_bytes)
                import_ms = (time.monotonic() - t0) * 1000.0
                assert st == 204
                assert import_ms < 10000.0, f"max-scale import took {import_ms:.1f}ms >= 10s"

                st, summ_b = cli_b.request("GET", "/summary", token="ops-tok")
                assert st == 200 and summ_b == summ_a, f"max-scale summary mismatch: {summ_b} != {summ_a}"

                # Measure POST /_test/reset on fully populated Instance B (< 10s)
                t0 = time.monotonic()
                st, _ = cli_b.request("POST", "/_test/reset", reset_payload)
                reset_ms = (time.monotonic() - t0) * 1000.0
                assert st == 204
                assert reset_ms < 10000.0, f"max-scale reset took {reset_ms:.1f}ms >= 10s"

                # --- 50-in-flight mixed read/write concurrency stress + abrupt client disconnects ---
                # Re-import max-scale state into B? No, run concurrency stress against A (full max-scale!)
                # Start 50 concurrent workers synchronized on a barrier!
                n_workers = 50
                barrier = threading.Barrier(n_workers)
                latencies_ms: list[float] = []
                errors: list[str] = []
                lock = threading.Lock()

                def worker(idx: int) -> None:
                    c = http.client.HTTPConnection("127.0.0.1", port_a, timeout=10.0)
                    try:
                        barrier.wait(timeout=10.0)
                        for step in range(4):
                            t_req = time.monotonic()
                            kind = (idx + step) % 8
                            if kind == 0:
                                c.request("GET", "/summary", headers={"Authorization": "Bearer ops-tok"})
                                r = c.getresponse()
                                r.read()
                                ok = r.status == 200
                            elif kind == 1:
                                c.request("GET", "/exposures?limit=50", headers={"Authorization": "Bearer ops-tok"})
                                r = c.getresponse()
                                r.read()
                                ok = r.status == 200
                            elif kind == 2:
                                t_id = idx % 20
                                c.request(
                                    "GET",
                                    f"/deployments/dep-{t_id:03d}",
                                    headers={"Authorization": f"Bearer tok-{t_id:02d}"},
                                )
                                r = c.getresponse()
                                r.read()
                                ok = r.status == 200
                            elif kind == 3:
                                c.request(
                                    "GET",
                                    f"/advisories/ADV-{idx % 100:03d}-0",
                                    headers={"Authorization": "Bearer ops-tok"},
                                )
                                r = c.getresponse()
                                r.read()
                                ok = r.status == 200
                            elif kind == 4:
                                payload = json.dumps(
                                    {
                                        "package": f"pkg-{idx % 50:03d}",
                                        "version": f"2.{idx}.{step}",
                                        "day": 183,
                                    }
                                ).encode("utf-8")
                                c.request(
                                    "POST",
                                    "/releases",
                                    body=payload,
                                    headers={
                                        "Authorization": "Bearer feed-tok",
                                        "Idempotency-Key": f"conc-rel-{idx}-{step}",
                                        "Content-Type": "application/json",
                                    },
                                )
                                r = c.getresponse()
                                r.read()
                                ok = r.status == 201
                            elif kind == 5:
                                # Concurrent idempotency replay race on shared key!
                                payload = json.dumps(
                                    {"day": 183, "criticality": 4}
                                ).encode("utf-8")
                                c.request(
                                    "POST",
                                    "/deployments/dep-000/changes",
                                    body=payload,
                                    headers={
                                        "Authorization": "Bearer ops-tok",
                                        "Idempotency-Key": "shared-conc-change-key",
                                        "Content-Type": "application/json",
                                    },
                                )
                                r = c.getresponse()
                                r.read()
                                ok = r.status == 200
                            elif kind == 6:
                                c.request(
                                    "POST",
                                    f"/deployments/dep-{(idx % 50) + 1:03d}/changes",
                                    body=json.dumps({"day": 183, "criticality": (idx % 5) + 1}).encode("utf-8"),
                                    headers={
                                        "Authorization": "Bearer ops-tok",
                                        "Idempotency-Key": f"conc-chg-{idx}-{step}",
                                        "Content-Type": "application/json",
                                    },
                                )
                                r = c.getresponse()
                                r.read()
                                ok = r.status == 200
                            else:
                                c.request("GET", "/health")
                                r = c.getresponse()
                                r.read()
                                ok = r.status == 200
                            dt_ms = (time.monotonic() - t_req) * 1000.0
                            with lock:
                                latencies_ms.append(dt_ms)
                                if not ok or r.status >= 500:
                                    errors.append(f"worker {idx} step {step} kind {kind}: status={r.status}")
                    except Exception as exc:
                        with lock:
                            errors.append(f"worker {idx} exception: {exc!r}")
                    finally:
                        c.close()

                # Also fire abrupt client disconnects concurrently
                def disconnect_storm() -> None:
                    for _ in range(10):
                        try:
                            s = socket.create_connection(("127.0.0.1", port_a), timeout=2.0)
                            s.sendall(b"GET /exposures?limit=500 HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer ops-tok\r\n\r\n")
                            s.close()
                        except OSError:
                            pass
                        try:
                            s = socket.create_connection(("127.0.0.1", port_a), timeout=2.0)
                            s.sendall(b"POST /_test/import HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 5000\r\n\r\n{")
                            s.close()
                        except OSError:
                            pass

                disc_thread = threading.Thread(target=disconnect_storm, daemon=True)
                disc_thread.start()
                with ThreadPoolExecutor(max_workers=n_workers) as pool:
                    list(pool.map(worker, range(n_workers)))
                disc_thread.join(timeout=5.0)

                assert not errors, f"50-in-flight concurrency errors: {errors[:5]}"
                max_conc_ms = max(latencies_ms)
                assert max_conc_ms < 1000.0, f"50-in-flight max latency {max_conc_ms:.1f}ms >= 1000ms"

                # Post-concurrency invariant check: export from A and re-import into B (proves 100% Rule 2 + FKs!)
                raw_conn = http.client.HTTPConnection("127.0.0.1", port_a, timeout=30.0)
                raw_conn.request("GET", "/_test/export")
                r = raw_conn.getresponse()
                post_conc_bytes = r.read()
                raw_conn.close()
                assert r.status == 200
                st, _ = cli_b.request("POST", "/_test/import", raw_body=post_conc_bytes)
                assert st == 204, f"Post-concurrency state failed strict import validation: {st}"

                return {
                    "export_ms": export_ms,
                    "import_ms": import_ms,
                    "reset_ms": reset_ms,
                    "max_conc_ms": max_conc_ms,
                    "export_bytes": float(len(exp_bytes)),
                }
            finally:
                cli_a.close()
                cli_b.close()
        finally:
            stop_server(proc_a)
            stop_server(proc_b)


def test_container_layout_and_delivery_files() -> float:
    """Verify Dockerfile, .dockerignore, RUN.md structurally and boot clean container layout with python3 -S."""
    dockerfile = STAGE1_DIR / "Dockerfile"
    dockerignore = STAGE1_DIR / ".dockerignore"
    run_md = STAGE1_DIR / "RUN.md"

    assert dockerfile.is_file(), "stage-1/Dockerfile is missing"
    assert dockerignore.is_file(), "stage-1/.dockerignore is missing"
    assert run_md.is_file(), "stage-1/RUN.md is missing"

    df_text = dockerfile.read_text(encoding="utf-8")
    for required in (
        "FROM python:3.12-slim",
        "WORKDIR /app",
        "HOST=0.0.0.0",
        "PORT=8080",
        "DATA_DIR=/data",
        "COPY exposure /app/exposure",
        "EXPOSE 8080",
        'CMD ["python3", "-m", "exposure"]',
    ):
        assert required in df_text, f"Dockerfile missing required directive: {required}"

    di_lines = {ln.strip() for ln in dockerignore.read_text(encoding="utf-8").splitlines()}
    for required in ("__pycache__/", "*.pyc", "data/", "checks/"):
        assert required in di_lines, f".dockerignore missing entry: {required}"

    run_text = run_md.read_text(encoding="utf-8")
    for required in ("docker build", "docker run", "-e PORT=", "python3 -m exposure", "/health"):
        assert required in run_text, f"RUN.md missing required section/command: {required}"

    # Simulate exact container layout: COPY exposure -> /app/exposure, DATA_DIR=/data, python3 -S -m exposure
    with tempfile.TemporaryDirectory(prefix="exposure-s1-4-container-") as tmp:
        app_dir = Path(tmp) / "app"
        data_dir = Path(tmp) / "data"
        app_dir.mkdir()
        data_dir.mkdir()
        shutil.copytree(
            STAGE1_DIR / "exposure",
            app_dir / "exposure",
            ignore=shutil.ignore_patterns("__pycache__", "*.pyc"),
        )
        port = find_free_port()
        proc, boot_ms = start_server(
            port,
            str(data_dir),
            cwd=app_dir,
            use_minus_s=True,
            set_pythonpath=False,
        )
        try:
            assert boot_ms < 60000.0, f"container-layout boot took {boot_ms:.1f}ms >= 60s"
            cli = Client(port)
            try:
                st, _ = cli.request(
                    "POST",
                    "/_test/reset",
                    {
                        "teams": [{"team_id": "t1", "token": "t1-tok"}],
                        "deployments": [
                            {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0]}
                        ],
                        "feed_token": "f-tok",
                        "scanner_token": "s-tok",
                        "ops_token": "o-tok",
                    },
                )
                assert st == 204
                st, _ = cli.request(
                    "POST",
                    "/releases",
                    {"package": "libz", "version": "1.0.0", "day": 1},
                    token="f-tok",
                    idem_key="c-r1",
                )
                assert st == 201
            finally:
                cli.close()

            # SIGKILL container process and restart with same DATA_DIR
            stop_server(proc, sig=signal.SIGKILL)
            proc, _ = start_server(
                port,
                str(data_dir),
                cwd=app_dir,
                use_minus_s=True,
                set_pythonpath=False,
            )
            cli = Client(port)
            try:
                st, b = cli.request(
                    "POST",
                    "/releases",
                    {"package": "libz", "version": "1.0.0", "day": 1},
                    token="f-tok",
                    idem_key="c-r1",
                )
                assert st == 201 and b["release"]["version"] == "1.0.0"
            finally:
                cli.close()
        finally:
            stop_server(proc)
        return boot_ms


def run_checks() -> None:
    test_methods_and_empty_roundtrip()
    test_cross_instance_equivalence_sigkill_and_rejection()
    metrics = test_max_scale_export_import_reset_and_concurrency()
    boot_ms = test_container_layout_and_delivery_files()
    print(
        f"S1.4 CHECK PASSED: all assertions green "
        f"(export/import equivalence + SIGKILL + empty round-trip + 23 invalid/tampered 422s, "
        f"max-scale export={metrics['export_ms']:.1f}ms import={metrics['import_ms']:.1f}ms "
        f"reset={metrics['reset_ms']:.1f}ms [{int(metrics['export_bytes'])}B] < 10000ms, "
        f"50-in-flight max={metrics['max_conc_ms']:.1f}ms < 1000ms, "
        f"container-layout python3 -S boot={boot_ms:.1f}ms < 60000ms)."
    )


if __name__ == "__main__":
    run_checks()

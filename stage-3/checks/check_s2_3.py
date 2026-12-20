#!/usr/bin/env python3
"""Clean-state verification & benchmark suite for Stage 2, sub-stage S2.3."""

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

STAGE2_DIR = Path(__file__).resolve().parent.parent
REPO_ROOT = STAGE2_DIR.parent
STAGE1_DIR = REPO_ROOT / "stage-1"
sys.path.insert(0, str(STAGE2_DIR))

from exposure.versions import parse_version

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
        [sys.executable, "-m", "exposure"],
        cwd=str(stage_dir),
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
            raise RuntimeError(
                f"Server ({stage_dir.name}) exited early ({proc.returncode}): {stderr}"
            )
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
    raise RuntimeError(f"Server ({stage_dir.name}) did not become healthy within 10s")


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
        if not data:
            return st, None
        return st, json.loads(data.decode("utf-8"))


def assert_error(
    status: int, body: Any, expected_status: int, expected_code: str, ctx: str
) -> None:
    assert status == expected_status, f"{ctx}: expected {expected_status}, got {status} ({body})"
    assert isinstance(body, dict) and "error" in body, f"{ctx}: malformed error {body}"
    assert body["error"]["code"] == expected_code, (
        f"{ctx}: expected code {expected_code!r}, got {body['error']['code']!r}"
    )


def canonical_json(obj: Any) -> str:
    return json.dumps(
        obj,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )


def resign(doc: dict[str, Any]) -> dict[str, Any]:
    out = copy.deepcopy(doc)
    out["checksum"] = hashlib.sha256(
        canonical_json(out["state"]).encode("utf-8")
    ).hexdigest()
    return out


def test_live_stage1_to_stage2_upgrade() -> None:
    """Boot real stage-1/, export live state, import into stage-2/, verify verbatim §12 replays & continuation."""
    with tempfile.TemporaryDirectory(prefix="exp-s1-live-") as d1, tempfile.TemporaryDirectory(
        prefix="exp-s2-upg-a-"
    ) as d2a, tempfile.TemporaryDirectory(prefix="exp-s2-upg-b-") as d2b:
        p1 = find_free_port()
        p2a = find_free_port()
        p2b = find_free_port()
        proc1 = start_server(STAGE1_DIR, p1, d1)
        proc2a = start_server(STAGE2_DIR, p2a, d2a)
        proc2b = start_server(STAGE2_DIR, p2b, d2b)
        try:
            c1 = Client(p1)
            c2a = Client(p2a)
            c2b = Client(p2b)
            try:
                # 0. Empty post-boot Stage-1 export imports cleanly into Stage-2
                st, empty_s1_bytes = c1.request_raw("GET", "/_test/export")
                assert st == 200
                st, _ = c2a.request("POST", "/_test/import", raw_body=empty_s1_bytes)
                assert st == 204

                # 1. Populate rich state on real Stage-1 server
                st, _ = c1.request(
                    "POST",
                    "/_test/reset",
                    {
                        "teams": [
                            {"team_id": "t1", "token": "t1-old"},
                            {"team_id": "t2", "token": "t2-tok"},
                        ],
                        "deployments": [
                            {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0, 3]},
                            {"deployment_id": "d2", "team_id": "t2", "criticality": 4, "windows": [0, 4]},
                        ],
                        "feed_token": "feed-old",
                        "scanner_token": "scan-tok",
                        "ops_token": "ops-tok",
                    },
                )
                assert st == 204

                st, s1_rel1_bytes = c1.request_raw(
                    "POST",
                    "/releases",
                    {"package": "libz", "version": "1.0.0", "day": 1},
                    token="feed-old",
                    idem_key="s1-r1",
                )
                assert st == 201 and b"ecosystem" not in s1_rel1_bytes
                st, _ = c1.request(
                    "POST",
                    "/releases",
                    {"package": "libz", "version": "2.0.0", "day": 1},
                    token="feed-old",
                    idem_key="s1-r2",
                )
                assert st == 201
                st, s1_dup_rel_bytes = c1.request_raw(
                    "POST",
                    "/releases",
                    {"package": "libz", "version": "1.0.0", "day": 1},
                    token="feed-old",
                    idem_key="s1-r-dup409",
                )
                assert st == 409

                # Rotate feed & t1 tokens on Stage 1
                st, _ = c1.request(
                    "POST",
                    "/tokens",
                    {"role": "feed", "token": "feed-new", "day": 2},
                    token="ops-tok",
                    idem_key="s1-rot-f",
                )
                assert st == 200
                st, _ = c1.request(
                    "POST",
                    "/tokens",
                    {"team_id": "t1", "token": "t1-new", "day": 2},
                    token="ops-tok",
                    idem_key="s1-rot-t1",
                )
                assert st == 200

                # Advisory + exploited on Stage 1
                st, s1_adv1_bytes = c1.request_raw(
                    "POST",
                    "/advisories",
                    {
                        "advisory_id": "A1",
                        "package": "libz",
                        "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}],
                        "severity": 95,
                        "likelihood": 500,
                        "day": 3,
                    },
                    token="feed-new",
                    idem_key="s1-a1",
                )
                assert st == 201 and b"ecosystem" not in s1_adv1_bytes

                # Scan d1 on day 4 -> opens A1 (fix_by=11)
                st, s1_scan1_bytes = c1.request_raw(
                    "POST",
                    "/deployments/d1/scans",
                    {"day": 4, "packages": [{"package": "libz", "version": "1.0.0"}]},
                    token="scan-tok",
                    idem_key="s1-scan-d1",
                )
                assert st == 200 and b"ecosystem" not in s1_scan1_bytes

                # Change d1 criticality on day 5 (fix_by stays 11)
                st, _ = c1.request(
                    "POST",
                    "/deployments/d1/changes",
                    {"day": 5, "criticality": 5},
                    token="ops-tok",
                    idem_key="s1-chg-d1",
                )
                assert st == 200

                # Exploit A1 on day 6
                st, _ = c1.request(
                    "POST",
                    "/advisories/A1/exploited",
                    {"day": 6},
                    token="feed-new",
                    idem_key="s1-exp-a1",
                )
                assert st == 200

                # Plan on day 7 (dow=0, d1 in window) -> upgrades d1 libz to 2.0.0
                st, s1_plan7_bytes = c1.request_raw(
                    "POST",
                    "/plans",
                    {"day": 7, "slots": 1},
                    token="ops-tok",
                    idem_key="s1-plan-7",
                )
                assert st == 201 and b"ecosystem" not in s1_plan7_bytes

                # Stored 409 stale_time refusal
                st, s1_stale_bytes = c1.request_raw(
                    "POST",
                    "/plans",
                    {"day": 2, "slots": 1},
                    token="ops-tok",
                    idem_key="s1-plan-stale",
                )
                assert st == 409

                # Capture Stage-1 summary & export
                st, summ_s1 = c1.request("GET", "/summary", token="ops-tok")
                assert st == 200
                st, exp_s1_bytes = c1.request_raw("GET", "/_test/export")
                assert st == 200
                exp_s1_obj = json.loads(exp_s1_bytes.decode("utf-8"))
                assert exp_s1_obj["format"] == "exposure-stage1-export"
                assert exp_s1_obj["schema_version"] == 1

                # 2. Import live Stage-1 export into fresh Stage-2 instance A!
                st, body = c2a.request("POST", "/_test/import", raw_body=exp_s1_bytes)
                assert st == 204 and body is None, f"Stage-1 -> Stage-2 import failed: {st} {body}"

                # 3. Verify BYTE-FOR-BYTE VERBATIM Stage-1 §12 replays on Stage-2!
                def verify_verbatim_s1_replays(client: Client, phase: str) -> None:
                    # feed-new replays feed-old's s1-r1 & s1-r-dup409 verbatim!
                    st_, b_ = client.request_raw(
                        "POST",
                        "/releases",
                        {"package": "libz", "version": "1.0.0", "day": 1},
                        token="feed-new",
                        idem_key="s1-r1",
                    )
                    assert st_ == 201 and b_ == s1_rel1_bytes, f"{phase}: s1-r1 not verbatim: {b_!r} != {s1_rel1_bytes!r}"
                    st_, b_ = client.request_raw(
                        "POST",
                        "/releases",
                        {"package": "libz", "version": "1.0.0", "day": 1},
                        token="feed-new",
                        idem_key="s1-r-dup409",
                    )
                    assert st_ == 409 and b_ == s1_dup_rel_bytes, f"{phase}: s1-r-dup409 not verbatim"
                    st_, b_ = client.request_raw(
                        "POST",
                        "/advisories",
                        {
                            "advisory_id": "A1",
                            "package": "libz",
                            "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}],
                            "severity": 95,
                            "likelihood": 500,
                            "day": 3,
                        },
                        token="feed-new",
                        idem_key="s1-a1",
                    )
                    assert st_ == 201 and b_ == s1_adv1_bytes, f"{phase}: s1-a1 not verbatim"
                    st_, b_ = client.request_raw(
                        "POST",
                        "/deployments/d1/scans",
                        {"day": 4, "packages": [{"package": "libz", "version": "1.0.0"}]},
                        token="scan-tok",
                        idem_key="s1-scan-d1",
                    )
                    assert st_ == 200 and b_ == s1_scan1_bytes, f"{phase}: s1-scan-d1 not verbatim"
                    st_, b_ = client.request_raw(
                        "POST",
                        "/plans",
                        {"day": 7, "slots": 1},
                        token="ops-tok",
                        idem_key="s1-plan-7",
                    )
                    assert st_ == 201 and b_ == s1_plan7_bytes, f"{phase}: s1-plan-7 not verbatim"
                    st_, b_ = client.request_raw(
                        "POST",
                        "/plans",
                        {"day": 2, "slots": 1},
                        token="ops-tok",
                        idem_key="s1-plan-stale",
                    )
                    assert st_ == 409 and b_ == s1_stale_bytes, f"{phase}: s1-plan-stale not verbatim"

                verify_verbatim_s1_replays(c2a, "after-s1-import")

                # 4. Verify migrated state on Stage-2 reads with ecosystem="plain" & matches summary
                st, summ_s2 = c2a.request("GET", "/summary", token="ops-tok")
                assert st == 200 and summ_s2 == summ_s1
                st, dep1 = c2a.request("GET", "/deployments/d1", token="t1-new")
                assert st == 200 and dep1["deployment"]["packages"] == [
                    {"ecosystem": "plain", "package": "libz", "version": "1.0.0"}
                ]
                st, adv1 = c2a.request("GET", "/advisories/A1", token="ops-tok")
                assert st == 200 and adv1["advisory"]["ecosystem"] == "plain"
                st, exps_plain = c2a.request("GET", "/exposures?ecosystem=plain", token="ops-tok")
                assert st == 200 and len(exps_plain["exposures"]) == 1
                assert exps_plain["exposures"][0]["ecosystem"] == "plain"
                assert exps_plain["exposures"][0]["fix_by"] == 11
                st, exps_wren = c2a.request("GET", "/exposures?ecosystem=wren", token="ops-tok")
                assert st == 200 and exps_wren["exposures"] == []

                # Enforced old tokens / stale_time / already_planned
                st, b_ = c2a.request(
                    "POST", "/tokens", {"role": "feed", "token": "feed-old", "day": 7}, token="ops-tok", idem_key="chk-tok"
                )
                assert_error(st, b_, 409, "token_taken", "s1->s2 used_tokens")
                st, b_ = c2a.request(
                    "POST", "/plans", {"day": 7, "slots": 1}, token="ops-tok", idem_key="chk-plan7"
                )
                assert_error(st, b_, 409, "already_planned", "s1->s2 plan day 7")
                st, b_ = c2a.request(
                    "POST", "/releases", {"package": "libz", "version": "3.0.0", "day": 6}, token="feed-new", idem_key="chk-stale"
                )
                assert_error(st, b_, 409, "stale_time", "s1->s2 stale_time")

                # 5. Continue the quarter seamlessly on Stage-2 with Stage-2 features!
                # Yank migrated plain libz 2.0.0, release plain 2.1.0, freeze d1 on [10, 10], add wren libz!
                st, b_ = c2a.request(
                    "POST", "/yanks", {"package": "libz", "version": "2.0.0", "day": 8}, token="feed-new", idem_key="s2-yank-p2"
                )
                assert st == 200 and b_["yank"] == {"ecosystem": "plain", "package": "libz", "version": "2.0.0", "day": 8}
                st, _ = c2a.request(
                    "POST", "/releases", {"package": "libz", "version": "2.1.0", "day": 8}, token="feed-new", idem_key="s2-rel-p21"
                )
                assert st == 201
                st, _ = c2a.request(
                    "POST", "/freezes", {"deployment_id": "d1", "from": 10, "until": 10, "day": 8}, token="t1-new", idem_key="s2-frz-d1"
                )
                assert st == 201
                for ver, k in (("1.0.0-alpha", "s2-rw1"), ("1.0.0+rel.1", "s2-rw2")):
                    st, _ = c2a.request(
                        "POST",
                        "/releases",
                        {"ecosystem": "wren", "package": "libz", "version": ver, "day": 8},
                        token="feed-new",
                        idem_key=k,
                    )
                    assert st == 201
                st, _ = c2a.request(
                    "POST",
                    "/advisories",
                    {
                        "advisory_id": "AW1",
                        "ecosystem": "wren",
                        "package": "libz",
                        "ranges": [{"introduced": "1.0.0-alpha", "fixed": "1.0.0"}],
                        "severity": 80,
                        "likelihood": 100,
                        "day": 8,
                    },
                    token="feed-new",
                    idem_key="s2-aw1",
                )
                assert st == 201
                st, _ = c2a.request(
                    "POST",
                    "/deployments/d2/scans",
                    {"day": 8, "packages": [{"ecosystem": "wren", "package": "libz", "version": "1.0.0-alpha+scan"}]},
                    token="scan-tok",
                    idem_key="s2-scan-d2",
                )
                assert st == 200

                # Day 10 (10%7==3 -> d1 in window, FROZEN by [10,10]!): plan upgrades nobody
                st, p10 = c2a.request("POST", "/plans", {"day": 10, "slots": 2}, token="ops-tok", idem_key="s2-p10")
                assert st == 201 and p10["plan"]["upgrades"] == []

                # Day 14 (14%7==0 -> d1 & d2 in window, unfrozen): upgrades d1 plain libz to 2.1.0 (NOT yanked 2.0.0!) and d2 wren libz to 1.0.0+rel.1
                st, p14 = c2a.request("POST", "/plans", {"day": 14, "slots": 2}, token="ops-tok", idem_key="s2-p14")
                assert st == 201 and p14["plan"]["upgrades"] == [
                    {"deployment_id": "d1", "ecosystem": "plain", "package": "libz", "version": "2.1.0"},
                    {"deployment_id": "d2", "ecosystem": "wren", "package": "libz", "version": "1.0.0+rel.1"},
                ]

                # 6. Export Stage-2 (v2) from c2a -> import into c2b -> SIGKILL c2b -> restart -> verify ALL!
                st, exp_s2_bytes = c2a.request_raw("GET", "/_test/export")
                assert st == 200
                exp_s2_obj = json.loads(exp_s2_bytes.decode("utf-8"))
                assert exp_s2_obj["format"] == "exposure-stage3-export"
                assert exp_s2_obj["schema_version"] == 3

                st, _ = c2b.request("POST", "/_test/import", raw_body=exp_s2_bytes)
                assert st == 204

                c2b.close()
                stop_server(proc2b, sig=signal.SIGKILL)
                proc2b = start_server(STAGE2_DIR, p2b, d2b)
                c2b = Client(p2b)

                # Pre-export Stage-1 replays STILL byte-for-byte verbatim even after Stage-2 re-export + SIGKILL!
                verify_verbatim_s1_replays(c2b, "after-s2-reexport-sigkill")
                st, re_exp_b = c2b.request_raw("GET", "/_test/export")
                assert st == 200 and json.loads(re_exp_b) == exp_s2_obj
            finally:
                c1.close()
                c2a.close()
                c2b.close()
        finally:
            stop_server(proc1)
            stop_server(proc2a)
            stop_server(proc2b)


def test_stage2_roundtrip_methods_and_invalid_422s() -> None:
    """Verify Stage-2 export/import across all 4 ecosystems, yanks, freezes, shared-slot plans,
    MAX_INT64 fix_by, empty round-trip, 405 keep-alive, and 25+ invalid/tampered v1 & v2 422s."""
    with tempfile.TemporaryDirectory(prefix="exp-s2-rt-a-") as da, tempfile.TemporaryDirectory(
        prefix="exp-s2-rt-b-"
    ) as db:
        pa = find_free_port()
        pb = find_free_port()
        proca = start_server(STAGE2_DIR, pa, da)
        procb = start_server(STAGE2_DIR, pb, db)
        try:
            # 1. Method guards (405) + keep-alive cleanliness
            raw = http.client.HTTPConnection("127.0.0.1", pa, timeout=5.0)
            try:
                for m in ("POST", "PUT", "DELETE", "HEAD"):
                    raw.request(m, "/_test/export", body=b'{"x":1}' if m in ("POST", "PUT") else None)
                    r = raw.getresponse()
                    b = r.read()
                    assert r.status == 405, f"{m} /_test/export got {r.status}"
                    if m != "HEAD":
                        assert json.loads(b)["error"]["code"] == "method_not_allowed"
                    raw.request("GET", "/health")
                    hr = raw.getresponse()
                    assert hr.status == 200 and json.loads(hr.read()) == {"status": "ok"}
                for m in ("GET", "PUT", "DELETE", "HEAD"):
                    raw.request(m, "/_test/import", body=b'{"x":1}' if m == "PUT" else None)
                    r = raw.getresponse()
                    b = r.read()
                    assert r.status == 405, f"{m} /_test/import got {r.status}"
                    if m != "HEAD":
                        assert json.loads(b)["error"]["code"] == "method_not_allowed"
                    raw.request("GET", "/health")
                    hr = raw.getresponse()
                    assert hr.status == 200 and json.loads(hr.read()) == {"status": "ok"}
            finally:
                raw.close()

            ca = Client(pa)
            cb = Client(pb)
            try:
                # 2. Empty post-boot round-trip
                st, empty_v2 = ca.request("GET", "/_test/export")
                assert st == 200 and empty_v2["format"] == "exposure-stage3-export"
                assert empty_v2["state"]["freezes"] == [] and empty_v2["state"]["callers"] == []

                # Populate A with full Stage-2 features:
                # - 3 deployments sharing 1 slot (len(upgrades) == 3 > slots == 1!)
                # - scan equivalent version != release version
                # - deployment running a yanked release + historical plan whose target was later yanked!
                # - overlapping freezes
                st, _ = ca.request(
                    "POST",
                    "/_test/reset",
                    {
                        "teams": [{"team_id": "t1", "token": "t1-tok"}],
                        "deployments": [
                            {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0]},
                            {"deployment_id": "d2", "team_id": "t1", "criticality": 4, "windows": [0]},
                            {"deployment_id": "d3", "team_id": "t1", "criticality": 5, "windows": [0]},
                        ],
                        "feed_token": "f-tok",
                        "scanner_token": "s-tok",
                        "ops_token": "o-tok",
                    },
                )
                assert st == 204
                for eco, pkg, ver, k in (
                    ("crane", "libz", "1.2~rc1", "r1"),
                    ("crane", "libz", "1.2", "r2"),
                    ("heron", "libz", "2.0", "r3"),
                ):
                    st, _ = ca.request(
                        "POST",
                        "/releases",
                        {"ecosystem": eco, "package": pkg, "version": ver, "day": 1},
                        token="f-tok",
                        idem_key=k,
                    )
                    assert st == 201
                st, _ = ca.request(
                    "POST",
                    "/advisories",
                    {
                        "advisory_id": "AC1",
                        "ecosystem": "crane",
                        "package": "libz",
                        "ranges": [{"introduced": "1.2~rc1", "fixed": "1.2"}],
                        "severity": 80,
                        "likelihood": 300,
                        "day": 1,
                    },
                    token="f-tok",
                    idem_key="a1",
                )
                assert st == 201
                for did, ver in (("d1", "0:01.02~rc1-00"), ("d2", "1.2~rc1-0"), ("d3", "1.2~rc1")):
                    st, _ = ca.request(
                        "POST",
                        f"/deployments/{did}/scans",
                        {"day": 2, "packages": [{"ecosystem": "crane", "package": "libz", "version": ver}]},
                        token="s-tok",
                        idem_key=f"s-{did}",
                    )
                    assert st == 200
                # Plan on day 7 with slots=1 -> upgrades ALL 3 deployments (len(upgrades)=3 > slots=1!)
                st, p7 = ca.request("POST", "/plans", {"day": 7, "slots": 1}, token="o-tok", idem_key="p7")
                assert st == 201 and len(p7["plan"]["upgrades"]) == 3
                # NOW yank BOTH crane 1.2~rc1 (currently running!) AND crane 1.2 (in historical plan day 7!)
                st, _ = ca.request(
                    "POST", "/yanks", {"ecosystem": "crane", "package": "libz", "version": "0:01.02~rc1", "day": 8}, token="f-tok", idem_key="y1"
                )
                assert st == 200
                st, _ = ca.request(
                    "POST", "/yanks", {"ecosystem": "crane", "package": "libz", "version": "1.2-0", "day": 8}, token="f-tok", idem_key="y2"
                )
                assert st == 200
                # Overlapping freezes on d1
                st, _ = ca.request(
                    "POST", "/freezes", {"deployment_id": "d1", "from": 10, "until": 20, "day": 8}, token="t1-tok", idem_key="f1"
                )
                assert st == 201
                st, _ = ca.request(
                    "POST", "/freezes", {"deployment_id": "d1", "from": 15, "until": 25, "day": 8}, token="o-tok", idem_key="f2"
                )
                assert st == 201

                # Export A, pretty-reformat with swapped keys, import into B -> 204
                st, doc_a = ca.request("GET", "/_test/export")
                assert st == 200
                pretty_a = json.dumps(
                    {
                        "state": doc_a["state"],
                        "checksum": doc_a["checksum"],
                        "schema_version": doc_a["schema_version"],
                        "format": doc_a["format"],
                    },
                    indent=2,
                ).encode("utf-8")
                st, _ = cb.request("POST", "/_test/import", raw_body=pretty_a)
                assert st == 204
                st, doc_b = cb.request("GET", "/_test/export")
                assert st == 200 and doc_b == doc_a

                # 3. Exhaustive invalid/tampered v1 & v2 import rejections (422, ZERO mutation!)
                raw_bad = [
                    ("empty", b""),
                    ("malformed", b"{bad"),
                    ("nan", b'{"a":NaN}'),
                    ("array", b"[]"),
                    ("empty-obj", b"{}"),
                    (
                        "reset-body",
                        json.dumps(
                            {"teams": [], "deployments": [], "feed_token": "f", "scanner_token": "s", "ops_token": "o"}
                        ).encode("utf-8"),
                    ),
                ]
                for label, rb in raw_bad:
                    st, err = cb.request("POST", "/_test/import", raw_body=rb)
                    assert_error(st, err, 422, "validation_failed", f"raw bad ({label})")

                bad_docs: list[tuple[str, dict[str, Any]]] = []
                # Wrong format/version combinations
                d = copy.deepcopy(doc_a)
                d["schema_version"] = 1  # v2 format with v1 version
                bad_docs.append(("v2-fmt-v1-ver", d))

                d = copy.deepcopy(doc_a)
                d["format"] = "exposure-stage1-export"  # v1 format with v2 version
                bad_docs.append(("v1-fmt-v2-ver", d))

                d = copy.deepcopy(doc_a)
                d["schema_version"] = True
                bad_docs.append(("bool-ver", d))

                d = copy.deepcopy(doc_a)
                d["extra"] = 1
                bad_docs.append(("extra-env", d))

                d = copy.deepcopy(doc_a)
                d["checksum"] = "0" * 64
                bad_docs.append(("bad-checksum", d))

                d = copy.deepcopy(doc_a)
                d["state"]["highest_accepted_day"] = 99
                bad_docs.append(("tampered-no-resign", d))

                # Forged-checksum v2 semantic violations
                f = copy.deepcopy(doc_a)
                f["state"]["releases"][0]["ecosystem"] = "npm"
                bad_docs.append(("v2-bad-eco", resign(f)))

                f = copy.deepcopy(doc_a)
                f["state"]["releases"][0]["yanked_day"] = 0  # < release.day (1)
                bad_docs.append(("v2-yank-before-rel", resign(f)))

                f = copy.deepcopy(doc_a)
                f["state"]["releases"][0]["yanked_day"] = 99  # > highest (8)
                bad_docs.append(("v2-yank-after-highest", resign(f)))

                f = copy.deepcopy(doc_a)
                f["state"]["freezes"][0]["from"] = 7  # < freeze.day (8)
                bad_docs.append(("v2-freeze-from-lt-day", resign(f)))

                f = copy.deepcopy(doc_a)
                f["state"]["freezes"][0]["until"] = 9  # < freeze.from (10)
                bad_docs.append(("v2-freeze-until-lt-from", resign(f)))

                f = copy.deepcopy(doc_a)
                f["state"]["freezes"][0]["day"] = 99  # > highest (8)
                bad_docs.append(("v2-freeze-day-gt-highest", resign(f)))

                f = copy.deepcopy(doc_a)
                f["state"]["freezes"][0]["deployment_id"] = "ghost"
                bad_docs.append(("v2-freeze-unknown-dep", resign(f)))

                f = copy.deepcopy(doc_a)
                f["state"]["plans"][0]["slots"] = 0  # used 1 slot > 0!
                bad_docs.append(("v2-plan-exceeds-slots", resign(f)))

                f = copy.deepcopy(doc_a)
                f["state"]["exposures"] = []
                bad_docs.append(("v2-rule2-missing-exp", resign(f)))

                f = copy.deepcopy(doc_a)
                f["state"]["exposures"][0]["fix_by"] += 1
                bad_docs.append(("v2-rule5-bad-fixby", resign(f)))

                f = copy.deepcopy(doc_a)
                f["state"]["exposures"][0]["ecosystem"] = "plain"
                bad_docs.append(("v2-exp-eco-mismatch", resign(f)))

                f = copy.deepcopy(doc_a)
                f["state"]["deployments"][0]["team_id"] = "ghost"
                bad_docs.append(("v2-dep-fk", resign(f)))

                f = copy.deepcopy(doc_a)
                f["state"]["callers"] = []
                bad_docs.append(("v2-empty-callers-nonempty", resign(f)))

                # Forged-checksum v1 violations (extra v2 keys like freezes or ecosystem)
                v1_bad_freezes = {
                    "format": "exposure-stage1-export",
                    "schema_version": 1,
                    "checksum": "",
                    "state": {
                        "highest_accepted_day": 0,
                        "teams": [],
                        "callers": [],
                        "used_tokens": [],
                        "deployments": [],
                        "releases": [],
                        "advisories": [],
                        "deployment_packages": [],
                        "exposures": [],
                        "freezes": [],
                        "plans": [],
                        "idempotency_keys": [],
                    },
                }
                bad_docs.append(("v1-with-v2-freezes-key", resign(v1_bad_freezes)))

                v1_bad_fk = {
                    "format": "exposure-stage1-export",
                    "schema_version": 1,
                    "checksum": "",
                    "state": {
                        "highest_accepted_day": 0,
                        "teams": [],
                        "callers": [
                            {"caller_id": "role:feed", "role": "feed", "team_id": None, "current_token": "f"},
                            {"caller_id": "role:scanner", "role": "scanner", "team_id": None, "current_token": "s"},
                            {"caller_id": "role:ops", "role": "ops", "team_id": None, "current_token": "o"},
                        ],
                        "used_tokens": ["f", "s", "o"],
                        "deployments": [
                            {"deployment_id": "d1", "team_id": "ghost", "criticality": 1, "windows": [0], "last_scan_day": None}
                        ],
                        "releases": [],
                        "advisories": [],
                        "deployment_packages": [],
                        "exposures": [],
                        "plans": [],
                        "idempotency_keys": [],
                    },
                }
                bad_docs.append(("v1-broken-fk", resign(v1_bad_fk)))

                for label, bdoc in bad_docs:
                    st, err = cb.request("POST", "/_test/import", bdoc)
                    assert_error(st, err, 422, "validation_failed", f"bad doc ({label})")

                # Confirm ZERO mutation after all 27 rejected imports
                st, doc_b_after = cb.request("GET", "/_test/export")
                assert st == 200 and doc_b_after == doc_a

                # 4. Exact MAX_INT64 fix_by round-trip + SIGKILL + empty wipe
                st, _ = ca.request(
                    "POST",
                    "/advisories",
                    {
                        "advisory_id": "A-MAX64",
                        "ecosystem": "crane",
                        "package": "libz",
                        "ranges": [{"introduced": None, "fixed": None}],
                        "severity": 10,
                        "likelihood": 0,
                        "day": MAX_INT64,
                    },
                    token="f-tok",
                    idem_key="a-max64",
                )
                assert st == 201
                st, doc_max = ca.request("GET", "/_test/export")
                assert st == 200
                st, _ = cb.request("POST", "/_test/import", doc_max)
                assert st == 204
                cb.close()
                stop_server(procb, sig=signal.SIGKILL)
                procb = start_server(STAGE2_DIR, pb, db)
                cb = Client(pb)
                st, exps_max = cb.request("GET", "/exposures?ecosystem=crane", token="o-tok")
                assert st == 200
                found = [e for e in exps_max["exposures"] if e["advisory_id"] == "A-MAX64"]
                assert len(found) == 3 and all(e["fix_by"] == MAX_INT64 + 180 for e in found)

                # Empty v2 import wipes populated B cleanly
                st, _ = cb.request("POST", "/_test/import", empty_v2)
                assert st == 204
                st, err = cb.request("GET", "/summary", token="o-tok")
                assert_error(st, err, 401, "unauthenticated", "post-empty-v2-import")
            finally:
                ca.close()
                cb.close()
        finally:
            stop_server(proca)
            stop_server(procb)


def _version_for_eco(eco: str, idx: int) -> str:
    if eco == "plain":
        return f"1.{idx}.0"
    if eco == "wren":
        return f"1.{idx}.0+b.{idx}" if idx % 2 == 0 else f"1.{idx}.0-rc.1"
    if eco == "heron":
        return f"1.{idx}" if idx % 3 != 0 else f"1.{idx}.post1"
    return f"1.{idx}~rc1" if idx % 3 == 0 else f"1.{idx}-1"


def test_max_scale_stage2_timing() -> dict[str, float]:
    """Max-scale Stage-2 timing: export < 1s, import < 10s, reset < 10s."""
    rng = random.Random(20263)
    with tempfile.TemporaryDirectory(prefix="exp-s2-ms-a-") as da, tempfile.TemporaryDirectory(
        prefix="exp-s2-ms-b-"
    ) as db:
        pa = find_free_port()
        pb = find_free_port()
        proca = start_server(STAGE2_DIR, pa, da)
        procb = start_server(STAGE2_DIR, pb, db)
        try:
            ca = Client(pa, timeout=30.0)
            cb = Client(pb, timeout=30.0)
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
                st, _ = ca.request("POST", "/_test/reset", reset_payload)
                assert st == 204

                pkg_specs = [(ECOSYSTEMS[i % 4], f"pkg-{i:03d}") for i in range(100)]
                vers_by_ep: dict[tuple[str, str], list[str]] = {}
                for p_idx, (eco, pkg) in enumerate(pkg_specs):
                    pvs = sorted(
                        parse_version(eco, _version_for_eco(eco, v)) for v in range(30)
                    )
                    vers_by_ep[(eco, pkg)] = [pv.text for pv in pvs]
                    for v_idx, pv in enumerate(pvs):
                        st, _ = ca.request(
                            "POST",
                            "/releases",
                            {"ecosystem": eco, "package": pkg, "version": pv.text, "day": 0},
                            token="feed-tok",
                            idem_key=f"r-{p_idx}-{v_idx}",
                        )
                        assert st == 201

                for p_idx, (eco, pkg) in enumerate(pkg_specs):
                    st, _ = ca.request(
                        "POST",
                        "/yanks",
                        {"ecosystem": eco, "package": pkg, "version": vers_by_ep[(eco, pkg)][20], "day": 1},
                        token="feed-tok",
                        idem_key=f"y-{p_idx}",
                    )
                    assert st == 200

                for p_idx, (eco, pkg) in enumerate(pkg_specs):
                    vers = vers_by_ep[(eco, pkg)]
                    for a_idx in range(6):
                        lo_i = a_idx * 3
                        hi_i = min(29, lo_i + 10)
                        st, _ = ca.request(
                            "POST",
                            "/advisories",
                            {
                                "advisory_id": f"ADV-{p_idx:03d}-{a_idx}",
                                "ecosystem": eco,
                                "package": pkg,
                                "ranges": [{"introduced": vers[lo_i], "fixed": vers[hi_i]}],
                                "severity": 25 + a_idx * 15,
                                "likelihood": a_idx * 180,
                                "day": 1,
                            },
                            token="feed-tok",
                            idem_key=f"a-{p_idx}-{a_idx}",
                        )
                        assert st == 201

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
                    st, _ = ca.request(
                        "POST",
                        f"/deployments/dep-{d_idx:03d}/scans",
                        {"day": 2, "packages": pkgs_payload},
                        token="scan-tok",
                        idem_key=f"s-{d_idx}",
                    )
                    assert st == 200

                for d_idx in range(60):
                    st, _ = ca.request(
                        "POST",
                        "/freezes",
                        {"deployment_id": f"dep-{d_idx:03d}", "from": 10 + (d_idx % 20), "until": 25 + (d_idx % 20), "day": 2},
                        token="ops-tok",
                        idem_key=f"f-{d_idx}",
                    )
                    assert st == 201

                for day in range(3, 183):
                    st, _ = ca.request(
                        "POST",
                        "/plans",
                        {"day": day, "slots": 5},
                        token="ops-tok",
                        idem_key=f"p-{day}",
                    )
                    assert st == 201

                st, summ_a = ca.request("GET", "/summary", token="ops-tok")
                assert st == 200 and summ_a["day"] == 182 and summ_a["open_exposures"] > 0

                t0 = time.monotonic()
                st, exp_bytes = ca.request_raw("GET", "/_test/export")
                export_ms = (time.monotonic() - t0) * 1000.0
                assert st == 200
                assert export_ms < 1000.0, f"max-scale export took {export_ms:.1f}ms >= 1000ms"

                t0 = time.monotonic()
                st, _ = cb.request("POST", "/_test/import", raw_body=exp_bytes)
                import_ms = (time.monotonic() - t0) * 1000.0
                assert st == 204
                assert import_ms < 10000.0, f"max-scale import took {import_ms:.1f}ms >= 10000ms"

                st, summ_b = cb.request("GET", "/summary", token="ops-tok")
                assert st == 200 and summ_b == summ_a

                t0 = time.monotonic()
                st, _ = cb.request("POST", "/_test/reset", reset_payload)
                reset_ms = (time.monotonic() - t0) * 1000.0
                assert st == 204
                assert reset_ms < 10000.0, f"max-scale reset took {reset_ms:.1f}ms >= 10000ms"

                return {
                    "export_ms": export_ms,
                    "import_ms": import_ms,
                    "reset_ms": reset_ms,
                    "export_bytes": float(len(exp_bytes)),
                }
            finally:
                ca.close()
                cb.close()
        finally:
            stop_server(proca)
            stop_server(procb)


def run_checks() -> None:
    test_live_stage1_to_stage2_upgrade()
    test_stage2_roundtrip_methods_and_invalid_422s()
    metrics = test_max_scale_stage2_timing()
    print(
        f"S2.3 CHECK PASSED: all assertions green "
        f"(live stage-1->stage-2 upgrade + verbatim §12 replays + continuation + SIGKILL, "
        f"Stage-2 4-eco round-trip + yanks/freezes/shared-slot plans + MAX_INT64 + 27 invalid v1/v2 422s, "
        f"max-scale export={metrics['export_ms']:.1f}ms < 1000ms "
        f"import={metrics['import_ms']:.1f}ms < 10000ms reset={metrics['reset_ms']:.1f}ms < 10000ms "
        f"[{int(metrics['export_bytes'])}B])."
    )


if __name__ == "__main__":
    run_checks()

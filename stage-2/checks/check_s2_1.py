#!/usr/bin/env python3
"""Clean-state verification suite for Stage 2, sub-stage S2.1."""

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
from pathlib import Path
from typing import Any

STAGE2_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(STAGE2_DIR))

from exposure.errors import ApiError
from exposure.versions import (
    canonical_key,
    compare_versions,
    parse_version,
    version_in_ranges,
)

MAX_INT64 = (1 << 63) - 1


def find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def start_server(port: int, data_dir: str) -> subprocess.Popen[bytes]:
    env = os.environ.copy()
    env["PORT"] = str(port)
    env["HOST"] = "127.0.0.1"
    env["DATA_DIR"] = data_dir
    env["PYTHONPATH"] = str(STAGE2_DIR)
    proc = subprocess.Popen(
        [sys.executable, "-m", "exposure"],
        cwd=str(STAGE2_DIR),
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
        time.sleep(0.03)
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
    def __init__(self, port: int) -> None:
        self.port = port
        self._conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10.0)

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
            self._conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10.0)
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
    assert isinstance(body, dict) and "error" in body, f"{ctx}: malformed error {body}"
    assert body["error"]["code"] == expected_code, (
        f"{ctx}: expected code {expected_code!r}, got {body['error']['code']!r}"
    )


def assert_invalid_version(eco: str, text: Any) -> None:
    try:
        parse_version(eco, text)
    except ApiError as err:
        assert err.status == 422 and err.code == "validation_failed", (
            f"Expected 422 validation_failed for ({eco}, {text!r}), got {err}"
        )
        return
    raise AssertionError(f"Expected ({eco}, {text!r}) to be rejected, but it parsed!")


def assert_strict_chain(eco: str, chain: list[str]) -> None:
    parsed = [parse_version(eco, v) for v in chain]
    for i in range(len(chain)):
        assert compare_versions(eco, chain[i], chain[i]) == 0
        assert parsed[i] == parsed[i]
        for j in range(i + 1, len(chain)):
            assert compare_versions(eco, chain[i], chain[j]) == -1, (
                f"{eco}: expected {chain[i]!r} < {chain[j]!r}"
            )
            assert compare_versions(eco, chain[j], chain[i]) == 1, (
                f"{eco}: expected {chain[j]!r} > {chain[i]!r}"
            )
            assert canonical_key(eco, chain[i]) != canonical_key(eco, chain[j]), (
                f"{eco}: distinct versions {chain[i]!r} and {chain[j]!r} collided in canonical_key"
            )
            assert parsed[i] < parsed[j]


def assert_equiv_group(eco: str, group: list[str]) -> None:
    keys = {canonical_key(eco, v) for v in group}
    assert len(keys) == 1, f"{eco}: expected equivalent group {group} to share canonical_key, got {keys}"
    for a in group:
        for b in group:
            assert compare_versions(eco, a, b) == 0, f"{eco}: expected {a!r} == {b!r}"


def test_version_engine_unit() -> None:
    """Exhaustively test grammar, total order, canonical equivalence, and ranges across all 4 ecosystems."""
    # --- 1. plain ---
    assert_strict_chain(
        "plain",
        [
            "0.0.0",
            "0.0.1",
            "0.1.0",
            "1.9.0",
            "1.10.0",
            "10.0.0",
            "999999999.999999999.999999999",
        ],
    )
    for bad in (
        "",
        "1",
        "1.2",
        "1.2.3.4",
        "01.2.3",
        "1.02.3",
        "1.2.03",
        "1000000000.0.0",
        "1.2.3-rc1",
        "1.2.3+b1",
        "1.2.3\n",
        123,
        None,
    ):
        assert_invalid_version("plain", bad)

    # --- 2. wren ---
    # Explicitly tests: numeric > alphanumeric, ASCII string order, prefix < longer, build ignored
    assert_strict_chain(
        "wren",
        [
            "1.0.0--",
            "1.0.0-01a",
            "1.0.0-A",
            "1.0.0-Z",
            "1.0.0-a",
            "1.0.0-alpha",
            "1.0.0-alpha.a",
            "1.0.0-alpha.0",
            "1.0.0-alpha.1",
            "1.0.0-alpha-1",
            "1.0.0-beta",
            "1.0.0-rc.2",
            "1.0.0-0",
            "1.0.0-1",
            "1.0.0-1.a",
            "1.0.0-1.0",
            "1.0.0-2",
            "1.0.0-10",
            "1.0.0-999999999",
            "1.0.0",
            "1.0.1-a",
            "1.0.1",
        ],
    )
    assert_equiv_group("wren", ["1.4.0", "1.4.0+exp.7", "1.4.0+001.202612170001", "1.4.0+a-b"])
    assert_equiv_group("wren", ["1.4.0-rc.2", "1.4.0-rc.2+exp.7", "1.4.0-rc.2+build-9"])
    # Exact 64-char boundary in wren
    v64_wren = "1.0.0-" + ("a" * 58)
    assert len(v64_wren) == 64
    parse_version("wren", v64_wren)
    assert_invalid_version("wren", v64_wren + "a")
    for bad in (
        "",
        "1.0",
        "01.0.0",
        "1.0.0-",
        "1.0.0+",
        "1.0.0-01",
        "1.0.0-a.00",
        "1.0.0-1000000000",
        "1.0.0-a..b",
        "1.0.0-.a",
        "1.0.0-a.",
        "1.0.0+a..b",
        "1.0.0+a+b",
        "1.0.0-a_b",
        "1.0.0+a_b",
    ):
        assert_invalid_version("wren", bad)

    # --- 3. heron ---
    assert_strict_chain(
        "heron",
        [
            "0.0.dev0",
            "0.0.dev1",
            "0.0a0",
            "0.0b0",
            "0.0rc0",
            "0",
            "0.0.post0",
            "0.0.0.0.1",
            "1.0.dev0",
            "1.0a0",
            "1.0a1",
            "1.0b0",
            "1.0b2",
            "1.0rc0",
            "1.0rc10",
            "1.0",
            "1.0.post0",
            "1.0.post10",
            "1.4.2",
            "2.0",
            "1!0.0.dev0",
            "1!0.3",
            "1!2.0.post999999999",
            "999999999!0",
        ],
    )
    assert_equiv_group("heron", ["2", "2.0", "2.0.0", "2.0.0.0", "2.0.0.0.0", "0!2", "0!2.0.0.0.0"])
    assert_equiv_group("heron", ["2rc1", "2.0rc1", "0!2.0.0.0.0rc1"])
    assert_equiv_group("heron", ["3.1.dev0", "0!3.1.0.0.0.dev0"])
    assert_equiv_group("heron", ["2.0.post3", "0!2.0.0.post3"])
    v64_heron = "1!999999999.999999999.999999999.999999999.999999999.post123456"
    assert len(v64_heron) == 62
    parse_version("heron", v64_heron)
    assert_invalid_version("heron", "123!999999999.999999999.999999999.999999999.999999999.post1234567")  # 65 chars
    for bad in (
        "",
        "1.2.3.4.5.6",
        "01!1.0",
        "1000000000!1.0",
        "1.01",
        "1.1000000000",
        "1.0.a1",
        "1.0post1",
        "1.0dev0",
        "1.0a1.dev0",
        "1.0.post1.dev0",
        "1.0a1b2",
        "1.0rc01",
        "1.0rc1000000000",
        "1.0rc",
        "1.0A1",
        "1.0-rc1",
        "!1.0",
    ):
        assert_invalid_version("heron", bad)

    # --- 4. crane ---
    # Explicitly tests: ~ < end-of-run < A-Z < a-z < . < +, leading zeros, implicit rev 0, 1a == 1a0
    assert_strict_chain(
        "crane",
        [
            "0~",
            "0",
            "0a",
            "1~~",
            "1~",
            "1~a",
            "1~rc1",
            "1~rc2",
            "1-~",
            "1",
            "1-0a",
            "1-1",
            "1-2",
            "1-10",
            "1-A",
            "1-a",
            "1-a.1",
            "1-.",
            "1-+",
            "1A",
            "1Z",
            "1a",
            "1a0.0",
            "1a.0",
            "1z",
            "1.0~",
            "1.0",
            "1.2~rc1",
            "1.2",
            "1.2-1",
            "1.2-3",
            "1.2+dfsg.1",
            "1.9",
            "1.10",
            "1.10+dfsg.1",
            "1:0~",
            "2:0.9~rc1-1",
            "2:0.9-0",
        ],
    )
    assert_equiv_group("crane", ["1.2", "1.2-0", "0:1.2", "0:01.02-00", "0:000000001.000000002-000000000"])
    assert_equiv_group("crane", ["1a", "1a0", "0:01a00-0"])
    assert_equiv_group("crane", ["1~", "1~0", "0:01~00-00"])
    assert_equiv_group("crane", ["0", "00", "0:0-0", "0:000000000-000000000"])
    v64_crane = "1." + ("a" * 62)
    assert len(v64_crane) == 64
    parse_version("crane", v64_crane)
    assert_invalid_version("crane", v64_crane + "a")
    for bad in (
        "",
        "a1.0",
        "~1.0",
        ".1.0",
        "+1.0",
        "01:1.0",
        "1000000000:1.0",
        ":1.0",
        "1.0-",
        "1.0-1-2",
        "1:2:3",
        "1.0000000001",
        "1.0-0000000001",
        "1.0_1",
        "1.0!1",
    ):
        assert_invalid_version("crane", bad)

    # Ranges sanity check across ecosystems
    assert version_in_ranges("wren", "1.0.0-alpha", [(parse_version("wren", "1.0.0-A"), parse_version("wren", "1.0.0-1"))])
    assert not version_in_ranges("wren", "1.0.0-1", [(parse_version("wren", "1.0.0-A"), parse_version("wren", "1.0.0-1"))])
    assert version_in_ranges("crane", "1.2~rc1", [(parse_version("crane", "1.2~~"), parse_version("crane", "1.2"))])
    assert not version_in_ranges("crane", "1.2-0", [(parse_version("crane", "1.2~~"), parse_version("crane", "1.2"))])


def test_http_api_ecosystems_and_invariants() -> None:
    """Verify full S2.1 HTTP API, ecosystem isolation, equivalence, and continuing Stage-1 invariants."""
    with tempfile.TemporaryDirectory(prefix="exposure-s2-1-") as tmpdir:
        port = find_free_port()
        proc = start_server(port, tmpdir)
        try:
            cli = Client(port)
            try:
                # 1. Reset state with 2 teams, 2 deployments
                st, _ = cli.request(
                    "POST",
                    "/_test/reset",
                    {
                        "teams": [
                            {"team_id": "t1", "token": "t1-tok"},
                            {"team_id": "t2", "token": "t2-tok"},
                        ],
                        "deployments": [
                            {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0, 3]},
                            {"deployment_id": "d2", "team_id": "t2", "criticality": 4, "windows": [1]},
                        ],
                        "feed_token": "feed-tok",
                        "scanner_token": "scan-tok",
                        "ops_token": "ops-tok",
                    },
                )
                assert st == 204

                # 2. Out-of-scope Stage-2 routes must be 404 in S2.1 (and keep-alive stays clean!)
                raw = http.client.HTTPConnection("127.0.0.1", port, timeout=5.0)
                try:
                    for method, route, body in (
                        ("POST", "/yanks", b'{"package":"libz"}'),
                        ("POST", "/freezes", b'{"deployment_id":"d1"}'),
                        ("POST", "/plans", b'{"day":1,"slots":1}'),
                        ("GET", "/_test/export", None),
                        ("POST", "/_test/import", b"{}"),
                        ("GET", "/dashboard", None),
                        ("POST", "/health", b'{"x":1}'),
                    ):
                        raw.request(method, route, body=body, headers={"Content-Type": "application/json"} if body else {})
                        r = raw.getresponse()
                        b = json.loads(r.read())
                        expected = 405 if route == "/health" else 404
                        assert r.status == expected, f"{method} {route}: got {r.status} {b}"
                        raw.request("GET", "/health")
                        hr = raw.getresponse()
                        assert hr.status == 200 and json.loads(hr.read()) == {"status": "ok"}
                finally:
                    raw.close()

                # 3. Releases across all 4 ecosystems for the SAME package name "libz"
                # 3a. Omitted ecosystem defaults to "plain"
                st, b = cli.request(
                    "POST",
                    "/releases",
                    {"package": "libz", "version": "1.0.0", "day": 1},
                    token="feed-tok",
                    idem_key="rel-plain-1",
                )
                assert st == 201 and b == {
                    "release": {"ecosystem": "plain", "package": "libz", "version": "1.0.0", "day": 1}
                }
                # Invalid ecosystems -> 422
                for bad_eco in ("npm", "", "PLAIN", None, 123):
                    st, b = cli.request(
                        "POST",
                        "/releases",
                        {"ecosystem": bad_eco, "package": "libz", "version": "1.0.0", "day": 1},
                        token="feed-tok",
                        idem_key=f"bad-eco-{bad_eco}",
                    )
                    assert_error(st, b, 422, "validation_failed", f"bad release ecosystem {bad_eco!r}")

                # 3b. wren releases + equivalent build-metadata collision (409 already_released)
                for ver, key in [("1.4.0-alpha", "rw1"), ("1.4.0-1", "rw2"), ("1.4.0+build.1", "rw3")]:
                    st, b = cli.request(
                        "POST",
                        "/releases",
                        {"ecosystem": "wren", "package": "libz", "version": ver, "day": 1},
                        token="feed-tok",
                        idem_key=key,
                    )
                    assert st == 201 and b["release"] == {
                        "ecosystem": "wren",
                        "package": "libz",
                        "version": ver,
                        "day": 1,
                    }
                st, b = cli.request(
                    "POST",
                    "/releases",
                    {"ecosystem": "wren", "package": "libz", "version": "1.4.0+other.9", "day": 1},
                    token="feed-tok",
                    idem_key="rw3-equiv",
                )
                assert_error(st, b, 409, "already_released", "wren build-metadata equivalence")

                # 3c. heron releases + zero-padded / epoch equivalence collision
                for ver, key in [("2.0.dev0", "rh1"), ("2.0", "rh2"), ("2.0.post1", "rh3")]:
                    st, b = cli.request(
                        "POST",
                        "/releases",
                        {"ecosystem": "heron", "package": "libz", "version": ver, "day": 1},
                        token="feed-tok",
                        idem_key=key,
                    )
                    assert st == 201 and b["release"]["version"] == ver
                st, b = cli.request(
                    "POST",
                    "/releases",
                    {"ecosystem": "heron", "package": "libz", "version": "0!2.0.0.0.0", "day": 1},
                    token="feed-tok",
                    idem_key="rh2-equiv",
                )
                assert_error(st, b, 409, "already_released", "heron zero-pad equivalence")

                # 3d. crane releases + leading-zero / implicit-rev / 1a==1a0 equivalence collisions
                for ver, key in [("1.2~rc1", "rc1"), ("1.2", "rc2"), ("1a", "rc3"), ("1.2+dfsg.1", "rc4")]:
                    st, b = cli.request(
                        "POST",
                        "/releases",
                        {"ecosystem": "crane", "package": "libz", "version": ver, "day": 1},
                        token="feed-tok",
                        idem_key=key,
                    )
                    assert st == 201 and b["release"]["version"] == ver
                for equiv, key in [("0:01.02-00", "rc2-eq"), ("1a0", "rc3-eq")]:
                    st, b = cli.request(
                        "POST",
                        "/releases",
                        {"ecosystem": "crane", "package": "libz", "version": equiv, "day": 1},
                        token="feed-tok",
                        idem_key=key,
                    )
                    assert_error(st, b, 409, "already_released", f"crane equivalence {equiv}")

                # 4. Scan d1 with libz in ALL FOUR ecosystems simultaneously using EQUIVALENT version spellings!
                # Also verify duplicate (ecosystem, package) is 422
                st, b = cli.request(
                    "POST",
                    "/deployments/d1/scans",
                    {
                        "day": 2,
                        "packages": [
                            {"ecosystem": "wren", "package": "libz", "version": "1.4.0-alpha"},
                            {"ecosystem": "wren", "package": "libz", "version": "1.4.0-1"},
                        ],
                    },
                    token="scan-tok",
                    idem_key="scan-dup-eco-pkg",
                )
                assert_error(st, b, 422, "validation_failed", "duplicate (ecosystem, package) in scan")

                # Unreleased version in another ecosystem -> 409 unknown_release
                st, b = cli.request(
                    "POST",
                    "/deployments/d1/scans",
                    {
                        "day": 2,
                        "packages": [
                            {"ecosystem": "plain", "package": "libz", "version": "1.4.0"},
                        ],
                    },
                    token="scan-tok",
                    idem_key="scan-unrel-plain",
                )
                assert_error(st, b, 409, "unknown_release", "cross-ecosystem release isolation")

                # Valid multi-ecosystem scan with alternative equivalent spellings!
                st, dep_body = cli.request(
                    "POST",
                    "/deployments/d1/scans",
                    {
                        "day": 2,
                        "packages": [
                            {"ecosystem": "wren", "package": "libz", "version": "1.4.0-alpha+scan.9"},
                            {"package": "libz", "version": "1.0.0"},  # omitted -> plain
                            {"ecosystem": "heron", "package": "libz", "version": "0!2.0.0"},
                            {"ecosystem": "crane", "package": "libz", "version": "0:01.02~rc1-00"},
                        ],
                    },
                    token="scan-tok",
                    idem_key="scan-d1-multi",
                )
                assert st == 200, f"multi-ecosystem scan failed: {st} {dep_body}"
                # Verify (ecosystem, package) ASCII sort order AND exact scan version text preservation!
                assert dep_body["deployment"]["packages"] == [
                    {"ecosystem": "crane", "package": "libz", "version": "0:01.02~rc1-00"},
                    {"ecosystem": "heron", "package": "libz", "version": "0!2.0.0"},
                    {"ecosystem": "plain", "package": "libz", "version": "1.0.0"},
                    {"ecosystem": "wren", "package": "libz", "version": "1.4.0-alpha+scan.9"},
                ], f"unexpected deployment packages: {dep_body['deployment']['packages']}"

                # Scan d2 with wren libz 1.4.0-1 (NOT affected by [alpha, 1) since numeric > alpha!)
                st, _ = cli.request(
                    "POST",
                    "/deployments/d2/scans",
                    {
                        "day": 2,
                        "packages": [
                            {"ecosystem": "wren", "package": "libz", "version": "1.4.0-1+alt"},
                            {"ecosystem": "crane", "package": "libz", "version": "1a0"},
                        ],
                    },
                    token="scan-tok",
                    idem_key="scan-d2",
                )
                assert st == 200

                # 5. Advisories: reject equivalent/inverted bounds (422), preserve range text, isolate ecosystems!
                for label, eco, rngs in (
                    ("wren-equiv", "wren", [{"introduced": "1.4.0", "fixed": "1.4.0+b1"}]),
                    ("wren-inverted-num-gt-alpha", "wren", [{"introduced": "1.4.0-1", "fixed": "1.4.0-alpha"}]),
                    ("heron-equiv", "heron", [{"introduced": "2.0", "fixed": "0!2.0.0"}]),
                    ("crane-equiv", "crane", [{"introduced": "1.2", "fixed": "0:01.02-00"}]),
                    ("crane-inverted-tilde", "crane", [{"introduced": "1.2", "fixed": "1.2~rc1"}]),
                ):
                    st, b = cli.request(
                        "POST",
                        "/advisories",
                        {
                            "advisory_id": f"BAD-{label}",
                            "ecosystem": eco,
                            "package": "libz",
                            "ranges": rngs,
                            "severity": 80,
                            "likelihood": 100,
                            "day": 3,
                        },
                        token="feed-tok",
                        idem_key=f"bad-adv-{label}",
                    )
                    assert_error(st, b, 422, "validation_failed", f"invalid advisory range {label}")

                # Valid advisories in each ecosystem
                # ADV-WREN: [1.4.0-alpha, 1.4.0-1) -> hits d1 (1.4.0-alpha+scan.9), NOT d2 (1.4.0-1+alt)!
                st, b = cli.request(
                    "POST",
                    "/advisories",
                    {
                        "advisory_id": "ADV-WREN",
                        "ecosystem": "wren",
                        "package": "libz",
                        "ranges": [{"introduced": "1.4.0-alpha", "fixed": "1.4.0-1"}],
                        "severity": 95,
                        "likelihood": 500,
                        "day": 3,
                    },
                    token="feed-tok",
                    idem_key="adv-wren",
                )
                assert st == 201 and b["advisory"]["ecosystem"] == "wren"
                assert b["advisory"]["ranges"] == [{"introduced": "1.4.0-alpha", "fixed": "1.4.0-1"}]

                # ADV-CRANE: [1.2~rc1, 1.2) -> hits d1 (0:01.02~rc1-00), NOT d2 (1a0)!
                st, b = cli.request(
                    "POST",
                    "/advisories",
                    {
                        "advisory_id": "ADV-CRANE",
                        "ecosystem": "crane",
                        "package": "libz",
                        "ranges": [{"introduced": "1.2~rc1", "fixed": "1.2"}],
                        "severity": 75,
                        "likelihood": 200,
                        "day": 3,
                    },
                    token="feed-tok",
                    idem_key="adv-crane",
                )
                assert st == 201 and b["advisory"]["ecosystem"] == "crane"

                # ADV-HERON: [2.0.dev0, 2.0.post1) -> hits d1 (0!2.0.0)
                st, b = cli.request(
                    "POST",
                    "/advisories",
                    {
                        "advisory_id": "ADV-HERON",
                        "ecosystem": "heron",
                        "package": "libz",
                        "ranges": [{"introduced": "2.0.dev0", "fixed": "2.0.post1"}],
                        "severity": 50,
                        "likelihood": 100,
                        "day": 3,
                    },
                    token="feed-tok",
                    idem_key="adv-heron",
                )
                assert st == 201 and b["advisory"]["ecosystem"] == "heron"

                # ADV-PLAIN (omitted ecosystem -> plain): [null, 2.0.0) -> hits d1 (1.0.0)
                st, b = cli.request(
                    "POST",
                    "/advisories",
                    {
                        "advisory_id": "ADV-PLAIN",
                        "package": "libz",
                        "ranges": [{"introduced": None, "fixed": "2.0.0"}],
                        "severity": 20,
                        "likelihood": 50,
                        "day": 3,
                    },
                    token="feed-tok",
                    idem_key="adv-plain",
                )
                assert st == 201 and b["advisory"]["ecosystem"] == "plain"

                # GET /advisories/{id} includes ecosystem
                st, b = cli.request("GET", "/advisories/ADV-WREN", token="ops-tok")
                assert st == 200 and b["advisory"]["ecosystem"] == "wren"

                # 6. GET /exposures: ecosystem field, scan version text, ecosystem filter, 422-before-404
                st, all_exps = cli.request("GET", "/exposures", token="ops-tok")
                assert st == 200 and all_exps["has_more"] is False
                assert len(all_exps["exposures"]) == 4
                by_aid = {e["advisory_id"]: e for e in all_exps["exposures"]}
                assert by_aid["ADV-WREN"]["ecosystem"] == "wren"
                assert by_aid["ADV-WREN"]["version"] == "1.4.0-alpha+scan.9"
                assert by_aid["ADV-WREN"]["fix_by"] == 10  # 3 + 7
                assert by_aid["ADV-CRANE"]["ecosystem"] == "crane"
                assert by_aid["ADV-CRANE"]["version"] == "0:01.02~rc1-00"
                assert by_aid["ADV-CRANE"]["fix_by"] == 33  # 3 + 30
                assert by_aid["ADV-HERON"]["ecosystem"] == "heron"
                assert by_aid["ADV-HERON"]["version"] == "0!2.0.0"
                assert by_aid["ADV-HERON"]["fix_by"] == 93  # 3 + 90
                assert by_aid["ADV-PLAIN"]["ecosystem"] == "plain"
                assert by_aid["ADV-PLAIN"]["version"] == "1.0.0"
                assert by_aid["ADV-PLAIN"]["fix_by"] == 183  # 3 + 180

                # Filter by each ecosystem
                for eco, expected_aid in (
                    ("crane", "ADV-CRANE"),
                    ("heron", "ADV-HERON"),
                    ("plain", "ADV-PLAIN"),
                    ("wren", "ADV-WREN"),
                ):
                    st, fe = cli.request("GET", f"/exposures?ecosystem={eco}", token="ops-tok")
                    assert st == 200 and len(fe["exposures"]) == 1
                    assert fe["exposures"][0]["advisory_id"] == expected_aid

                # Invalid/empty/duplicate ecosystem -> 422 BEFORE deployment_id 404!
                for bad_q in (
                    "ecosystem=invalid&deployment_id=ghost",
                    "ecosystem=&deployment_id=ghost",
                    "ecosystem=plain&ecosystem=wren&deployment_id=ghost",
                ):
                    st, b = cli.request("GET", f"/exposures?{bad_q}", token="ops-tok")
                    assert_error(st, b, 422, "validation_failed", f"GET /exposures?{bad_q}")

                # Team 404 isolation
                st, b = cli.request("GET", "/exposures?deployment_id=d1", token="t2-tok")
                assert_error(st, b, 404, "not_found", "team 404 isolation on exposures")
                st, b = cli.request("GET", "/deployments/d1", token="t2-tok")
                assert_error(st, b, 404, "not_found", "team 404 isolation on deployment")

                # 7. Re-scan d1: keep ADV-WREN open (new equivalent version spelling updates version, keeps fix_by=10!)
                # and close ADV-CRANE (upgrade to 0:01.02-00 which == 1.2 == fixed bound!)
                st, _ = cli.request(
                    "POST",
                    "/deployments/d1/scans",
                    {
                        "day": 5,
                        "packages": [
                            {"ecosystem": "wren", "package": "libz", "version": "1.4.0-alpha+newbuild"},
                            {"ecosystem": "crane", "package": "libz", "version": "0:01.02-00"},
                            {"ecosystem": "heron", "package": "libz", "version": "2.0.post1"},
                            {"ecosystem": "plain", "package": "libz", "version": "1.0.0"},
                        ],
                    },
                    token="scan-tok",
                    idem_key="scan-d1-day5",
                )
                assert st == 200
                st, exps5 = cli.request("GET", "/exposures", token="ops-tok")
                assert st == 200 and {e["advisory_id"] for e in exps5["exposures"]} == {"ADV-WREN", "ADV-PLAIN"}
                wren_exp = [e for e in exps5["exposures"] if e["advisory_id"] == "ADV-WREN"][0]
                assert wren_exp["version"] == "1.4.0-alpha+newbuild"
                assert wren_exp["opened_day"] == 3 and wren_exp["fix_by"] == 10

                # 8. Exploit ADV-WREN + change d1 criticality (must not move fix_by) + verify /summary
                st, b = cli.request(
                    "POST",
                    "/advisories/ADV-WREN/exploited",
                    {"day": 11},
                    token="feed-tok",
                    idem_key="exp-wren",
                )
                assert st == 200 and b["advisory"]["ecosystem"] == "wren" and b["advisory"]["exploited_day"] == 11

                st, _ = cli.request(
                    "POST",
                    "/deployments/d1/changes",
                    {"day": 11, "criticality": 5},
                    token="ops-tok",
                    idem_key="chg-d1",
                )
                assert st == 200

                # On day 11: ADV-WREN (crit=5, sev=95, exploited=10x, overdue=5x [11>10]) = 23750
                #            ADV-PLAIN (crit=5, sev=20, 1x, 1x) = 100 -> total 23850
                st, summ = cli.request("GET", "/summary", token="ops-tok")
                assert st == 200 and summ == {
                    "day": 11,
                    "open_exposures": 2,
                    "overdue": 1,
                    "exploited_open": 1,
                    "risk": 23850,
                }, f"unexpected summary: {summ}"

                # 9. Token rotation + idempotency key continuity across rotation + §4 check order
                st, _ = cli.request(
                    "POST",
                    "/tokens",
                    {"role": "feed", "token": "feed-tok-2", "day": 11},
                    token="ops-tok",
                    idem_key="rot-feed",
                )
                assert st == 200
                st, b = cli.request(
                    "POST",
                    "/releases",
                    {"package": "libz", "version": "1.0.0", "day": 1},
                    token="feed-tok",
                    idem_key="rel-plain-1",
                )
                assert_error(st, b, 401, "unauthenticated", "old rotated token")
                # Replay old feed key with NEW token (even with day=1 < highest=11!)
                st, b = cli.request(
                    "POST",
                    "/releases",
                    {"package": "libz", "version": "1.0.0", "day": 1},
                    token="feed-tok-2",
                    idem_key="rel-plain-1",
                )
                assert st == 201 and b["release"]["ecosystem"] == "plain"
                # Stale time with fresh key -> 409 stale_time
                st, b = cli.request(
                    "POST",
                    "/releases",
                    {"package": "libz", "version": "9.9.9", "day": 5},
                    token="feed-tok-2",
                    idem_key="stale-rel",
                )
                assert_error(st, b, 409, "stale_time", "stale time check")

                # 10. Exact MAX_INT64 fix_by + SIGKILL persistence + /_test/reset wipe
                st, _ = cli.request(
                    "POST",
                    "/advisories",
                    {
                        "advisory_id": "ADV-MAX64",
                        "ecosystem": "plain",
                        "package": "libz",
                        "ranges": [{"introduced": None, "fixed": None}],
                        "severity": 10,
                        "likelihood": 0,
                        "day": MAX_INT64,
                    },
                    token="feed-tok-2",
                    idem_key="adv-max64",
                )
                assert st == 201

                cli.close()
                stop_server(proc, sig=signal.SIGKILL)
                proc = start_server(port, tmpdir)
                cli = Client(port)

                st, exps_after = cli.request("GET", "/exposures?ecosystem=plain", token="ops-tok")
                assert st == 200
                max_exp = [e for e in exps_after["exposures"] if e["advisory_id"] == "ADV-MAX64"][0]
                assert max_exp["fix_by"] == MAX_INT64 + 180 and max_exp["overdue"] is False

                # /summary on MAX_INT64: ADV-WREN (23750) + ADV-PLAIN (5*20*1*5=500) + ADV-MAX64 (5*10*1*1=50) = 24300
                st, summ_max = cli.request("GET", "/summary", token="ops-tok")
                assert st == 200 and summ_max == {
                    "day": MAX_INT64,
                    "open_exposures": 3,
                    "overdue": 2,
                    "exploited_open": 1,
                    "risk": 24300,
                }, f"unexpected MAX_INT64 summary: {summ_max}"

                # /_test/reset wipes everything cleanly
                st, _ = cli.request(
                    "POST",
                    "/_test/reset",
                    {
                        "teams": [],
                        "deployments": [],
                        "feed_token": "f2",
                        "scanner_token": "s2",
                        "ops_token": "o2",
                    },
                )
                assert st == 204
                st, summ_zero = cli.request("GET", "/summary", token="o2")
                assert st == 200 and summ_zero == {
                    "day": 0,
                    "open_exposures": 0,
                    "overdue": 0,
                    "exploited_open": 0,
                    "risk": 0,
                }
            finally:
                cli.close()
        finally:
            stop_server(proc)


def run_checks() -> None:
    test_version_engine_unit()
    test_http_api_ecosystems_and_invariants()
    print(
        "S2.1 CHECK PASSED: all assertions green "
        "(4-ecosystem grammar/ordering/equivalence [plain, wren numeric>alpha + build, heron epoch/pad/suffixes, "
        "crane ~<end<A-Z<a-z<.<+ & leading zeros & 1a==1a0], ecosystem isolation & defaults, "
        "equivalent-version release/scan/advisory text preservation, GET /exposures?ecosystem filter + 422-before-404, "
        "Stage-1 §4/rotation/idempotency/MAX_INT64/SIGKILL/reset invariants)."
    )


if __name__ == "__main__":
    run_checks()

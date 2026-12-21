#!/usr/bin/env python3
"""Clean-state, offline verification & final E2E suite for Stage 3, sub-stage S3.4.

Covers:
  A: Stage-3 Operations Dashboard E2E (GET/HEAD/405, zero external hosts, XSS-safe,
     live Node.js DOM + fetch exercising all Stage-2 data-testids + Stage-3 `via` display
     including empty `via` "—", optional `as_of` past-day viewing persisted across Refresh
     and ecosystem filters, 422 error handling including `min_as_of_day` floor, and exact
     > 2^53 MAX_INT64 integer rendering).
  B: Full Stage-3 lifecycle E2E (live stage-2/ -> stage-3/ upgrade, `min_as_of_day` floor,
     verbatim §12 replays, multi-day Stage-3 continuation with `requires`/`via`/yanks/
     freezes/coordinated POST /plans [Rules 3 & 4 verified]/`as_of`, v3 export -> fresh
     stage-3/ import -> byte-identical re-export -> SIGKILL recovery).
  C: Hardening & planner polish regressions:
     - C1: `fix_by > MAX_INT64` multi-day deferral scoring (no SQLite int64 clamping).
     - C2: Uncoupled component 0-slot piggybacking onto active shared slots (both 1-slot
       shared and 2-slot bundle exhausting `slots`).
     - C3: 50-in-flight mixed Stage-3 writes + live reads + `as_of` reads concurrency,
       60 abrupt SO_LINGER TCP RSTs (0 tracebacks, stable FD count), and mid-workload
       SIGKILL recovery with SQLite integrity_check + acknowledged-write durability.
  D: Clean container-layout boot (`COPY exposure` into isolated `/app`, `python3 -S -m exposure`
     with no `PYTHONPATH`, `/health` < 1s, `/dashboard` + Stage-3 API + SIGKILL smoke) and
     structural verification of `Dockerfile`, `.dockerignore`, and `RUN.md`.

Run from `stage-3/`:  python3 -S checks/check_s3_4.py
"""

from __future__ import annotations

import http.client
import json
import os
import re
import shutil
import signal
import socket
import sqlite3
import struct
import subprocess
import sys
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

STAGE3_DIR = Path(__file__).resolve().parent.parent
REPO_ROOT = STAGE3_DIR.parent
STAGE2_DIR = REPO_ROOT / "stage-2"
MAX_INT64 = (1 << 63) - 1


def find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def start_server(
    stage_dir: Path,
    port: int,
    data_dir: str,
    *,
    cwd: Path | None = None,
    set_pythonpath: bool = True,
) -> tuple[subprocess.Popen[bytes], float]:
    t0 = time.monotonic()
    env = os.environ.copy()
    env["PORT"] = str(port)
    env["HOST"] = "127.0.0.1"
    env["DATA_DIR"] = data_dir
    if set_pythonpath:
        env["PYTHONPATH"] = str(stage_dir)
    else:
        env.pop("PYTHONPATH", None)
    proc = subprocess.Popen(
        [sys.executable, "-S", "-m", "exposure"],
        cwd=str(cwd if cwd is not None else stage_dir),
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
                return proc, (time.monotonic() - t0) * 1000.0
        except OSError:
            pass
        time.sleep(0.02)
    proc.kill()
    raise RuntimeError(f"Server ({stage_dir.name}) did not become healthy within 15s")


def stop_server(proc: subprocess.Popen[bytes], sig: int = signal.SIGTERM) -> str:
    if proc.poll() is None:
        proc.send_signal(sig)
        try:
            proc.wait(timeout=5.0)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5.0)
    if proc.stderr is not None:
        try:
            return proc.stderr.read().decode("utf-8", "replace")
        except Exception:
            return ""
    return ""


class Client:
    def __init__(self, port: int, timeout: float = 25.0) -> None:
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
        body: bytes | None = raw_body
        if payload is not None:
            headers["Content-Type"] = "application/json"
            body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        elif raw_body is not None:
            headers["Content-Type"] = "application/json"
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
    ) -> tuple[int, Any]:
        st, data = self.request_raw(
            method, path, payload, token=token, idem_key=idem_key
        )
        if not data:
            return st, None
        return st, json.loads(data.decode("utf-8"))


# --------------------------------------------------------------------------- Group A: Dashboard E2E

NODE_STAGE3_DASHBOARD_HARNESS = r"""
const assert = require("node:assert/strict");
const vm = require("node:vm");

const BASE = process.env.BASE_URL;
const S2_EXPORT_B64 = process.env.S2_EXPORT_B64;
assert.ok(BASE, "BASE_URL required");
assert.ok(S2_EXPORT_B64, "S2_EXPORT_B64 required");

class Element {
  constructor(tag, attrs = {}) {
    this.tagName = tag.toUpperCase();
    this.attrs = new Map();
    for (const [k, v] of Object.entries(attrs)) {
      this.attrs.set(k, String(v));
    }
    this.children = [];
    this.parentNode = null;
    this.listeners = new Map();
    this._textContent = "";
    this.value = attrs.value || "";
    this.className = attrs.class || "";
    this.hidden = Object.prototype.hasOwnProperty.call(attrs, "hidden");
    this.id = attrs.id || "";
  }
  setAttribute(k, v) {
    this.attrs.set(k, String(v));
    if (k === "id") this.id = String(v);
    if (k === "hidden") this.hidden = true;
  }
  getAttribute(k) {
    return this.attrs.has(k) ? this.attrs.get(k) : null;
  }
  appendChild(child) {
    child.parentNode = this;
    this.children.push(child);
    return child;
  }
  get textContent() {
    if (this.children.length === 0) return this._textContent;
    return this.children.map((c) => c.textContent).join("");
  }
  set textContent(val) {
    this.children = [];
    this._textContent = String(val);
  }
  addEventListener(ev, fn) {
    if (!this.listeners.has(ev)) this.listeners.set(ev, []);
    this.listeners.get(ev).push(fn);
  }
  dispatchEvent(evName) {
    const ev = { type: evName, defaultPrevented: false, preventDefault() { this.defaultPrevented = true; } };
    for (const fn of this.listeners.get(evName) || []) {
      fn(ev);
    }
    return ev;
  }
}

function walk(root, fn) {
  fn(root);
  for (const ch of root.children) walk(ch, fn);
}

function isVisible(el) {
  let cur = el;
  while (cur) {
    if (cur.hidden) return false;
    cur = cur.parentNode;
  }
  return true;
}

async function flushAsync() {
  for (let i = 0; i < 12; i++) {
    await new Promise((r) => setTimeout(r, 15));
  }
}

async function main() {
  const dashResp = await fetch(BASE + "/dashboard");
  assert.equal(dashResp.status, 200);
  const html = await dashResp.text();

  const scriptMatches = [...html.matchAll(/<script>([\s\S]*?)<\/script>/g)];
  assert.equal(scriptMatches.length, 1, "expected exactly 1 inline <script>");
  const scriptSource = scriptMatches[0][1];

  // XSS-safety: dashboard script must never use unsafe HTML injection sinks
  for (const sink of ["innerHTML", "outerHTML", "insertAdjacentHTML", "document.write"]) {
    assert.ok(!scriptSource.includes(sink), "forbidden unsafe DOM sink: " + sink);
  }

  // Verify Stage-3 markup elements exist
  assert.ok(html.includes('data-testid="dashboard-as-of"'), "missing dashboard-as-of input");
  assert.ok(/<th>\s*Via\s*<\/th>/.test(html), "missing Via column header");

  const selectMatch = html.match(/<select[^>]*data-testid="exposures-ecosystem"[^>]*>([\s\S]*?)<\/select>/);
  assert.ok(selectMatch, "missing exposures-ecosystem select");
  const optValues = [...selectMatch[1].matchAll(/<option\s+value="([^"]*)"/g)].map((m) => m[1]);
  assert.deepEqual(optValues, ["", "plain", "wren", "heron", "crane"]);

  // Build Stage-3 DOM including dashboard-as-of
  const root = new Element("body");
  const form = root.appendChild(new Element("form", { id: "dashboard-form" }));
  const tokenInput = form.appendChild(new Element("input", { type: "text", "data-testid": "dashboard-token" }));
  const openBtn = form.appendChild(new Element("button", { type: "submit", "data-testid": "dashboard-open" }));
  const refreshBtn = form.appendChild(new Element("button", { type: "button", "data-testid": "dashboard-refresh" }));
  const ecoSelect = form.appendChild(new Element("select", { "data-testid": "exposures-ecosystem", value: "" }));
  for (const val of optValues) {
    ecoSelect.appendChild(new Element("option", { value: val }));
  }
  const asOfInput = form.appendChild(new Element("input", { type: "text", "data-testid": "dashboard-as-of", value: "" }));
  const errorEl = root.appendChild(new Element("div", { "data-testid": "dashboard-error", hidden: "" }));
  const fleetEl = root.appendChild(new Element("section", { id: "fleet-view", hidden: "" }));
  const summaryIds = [
    "summary-day",
    "summary-open-exposures",
    "summary-overdue",
    "summary-exploited-open",
    "summary-risk",
  ];
  const summaryEls = {};
  for (const tid of summaryIds) {
    summaryEls[tid] = fleetEl.appendChild(new Element("div", { "data-testid": tid }));
  }
  const exposuresEl = fleetEl.appendChild(new Element("tbody", { "data-testid": "exposures" }));
  const emptyNoteEl = fleetEl.appendChild(new Element("p", { id: "exposures-empty-note", hidden: "" }));

  const documentObj = {
    getElementById(id) {
      let found = null;
      walk(root, (n) => {
        if (!found && n.id === id) found = n;
      });
      return found;
    },
    querySelector(sel) {
      const m = sel.match(/^\[data-testid="([^"]+)"\]$/);
      assert.ok(m, "unsupported selector: " + sel);
      const target = m[1];
      let found = null;
      walk(root, (n) => {
        if (!found && n.getAttribute("data-testid") === target) found = n;
      });
      return found;
    },
    createElement(tag) {
      return new Element(tag);
    },
  };
  const byTestId = (tid) => documentObj.querySelector(`[data-testid="${tid}"]`);

  const fetchedUrls = [];
  async function trackedFetch(url, opts) {
    assert.equal(typeof url, "string");
    assert.ok(url.startsWith("/"), "dashboard must only fetch relative same-origin paths: " + url);
    fetchedUrls.push(url);
    return fetch(BASE + url, opts);
  }

  vm.runInNewContext(scriptSource, {
    document: documentObj,
    fetch: trackedFetch,
    encodeURIComponent,
    Promise,
    JSON,
    Array,
    String,
  });

  // Phase 1: Initial hidden state; changing filters before Open triggers 0 fetches
  assert.equal(isVisible(fleetEl), false);
  assert.equal(isVisible(errorEl), false);
  ecoSelect.value = "wren";
  ecoSelect.dispatchEvent("change");
  asOfInput.value = "1";
  asOfInput.dispatchEvent("change");
  await flushAsync();
  assert.equal(fetchedUrls.length, 0);
  ecoSelect.value = "";
  asOfInput.value = "";

  // Phase 2: Invalid tokens fail cleanly & hide fleet
  for (const bad of ["", "bad-tok", "t1-tok", "feed-tok", "scan-tok"]) {
    tokenInput.value = bad;
    openBtn.dispatchEvent("click");
    await flushAsync();
    assert.equal(isVisible(errorEl), true);
    assert.equal(isVisible(fleetEl), false);
    assert.equal(exposuresEl.children.length, 0);
  }

  // Phase 3: Live view (day 10) — 50-row cap, exact Stage-2 testids + Stage-3 `via`
  tokenInput.value = "ops-tok";
  openBtn.dispatchEvent("click");
  await flushAsync();
  assert.equal(isVisible(errorEl), false);
  assert.equal(isVisible(fleetEl), true);
  assert.equal(summaryEls["summary-day"].textContent, "10");
  assert.equal(summaryEls["summary-open-exposures"].textContent, "54");
  assert.equal(exposuresEl.children.length, 50, "must cap live view at 50 rows");

  ecoSelect.value = "wren";
  ecoSelect.dispatchEvent("change");
  await flushAsync();
  assert.equal(exposuresEl.children.length, 2);
  assert.equal(byTestId("exposure-d00/A-CYC-package").textContent, "wren cyc-a");
  assert.equal(byTestId("exposure-d00/A-CYC-via").textContent, "—", "cycle-only package must display em-dash");
  assert.equal(byTestId("exposure-d00/A-WREN-package").textContent, "wren libz");
  assert.equal(byTestId("exposure-d00/A-WREN-via").textContent, "api", "day-10 live via must be 'api'");
  assert.equal(byTestId("exposure-d00/A-WREN-state").textContent, "exploited");

  // Phase 4: Historical `as_of=1` — earlier via ("api, worker"), earlier state ("open"), earlier criticality
  ecoSelect.value = "";
  ecoSelect.dispatchEvent("change");
  await flushAsync();

  asOfInput.value = "1";
  asOfInput.dispatchEvent("change");
  await flushAsync();
  assert.equal(isVisible(errorEl), false);
  assert.equal(isVisible(fleetEl), true);
  assert.equal(summaryEls["summary-day"].textContent, "1");
  assert.equal(summaryEls["summary-exploited-open"].textContent, "0");
  assert.equal(summaryEls["summary-overdue"].textContent, "0");
  const sumDay1 = await (await fetch(BASE + "/summary?as_of=1", { headers: { Authorization: "Bearer ops-tok" } })).json();
  assert.equal(summaryEls["summary-risk"].textContent, String(sumDay1.risk));

  // Filter ecosystem to wren while keeping as_of=1
  const beforeEcoCount = fetchedUrls.length;
  ecoSelect.value = "wren";
  ecoSelect.dispatchEvent("change");
  await flushAsync();
  assert.ok(fetchedUrls.slice(beforeEcoCount).some((u) => u.includes("ecosystem=wren") && u.includes("as_of=1")));
  assert.equal(byTestId("exposure-d00/A-WREN-via").textContent, "api, worker", "day-1 via must include api and worker");
  assert.equal(byTestId("exposure-d00/A-WREN-state").textContent, "open", "day-1 state must be open (exploited on day 5)");
  assert.equal(byTestId("exposure-d00/A-CYC-via").textContent, "—");

  // Refresh must preserve activeToken, eco="wren", and as_of="1"
  tokenInput.value = "unsaved-junk";
  const beforeRefCount = fetchedUrls.length;
  refreshBtn.dispatchEvent("click");
  await flushAsync();
  assert.equal(isVisible(errorEl), false);
  assert.ok(fetchedUrls.slice(beforeRefCount).some((u) => u === "/summary?as_of=1"));
  assert.ok(fetchedUrls.slice(beforeRefCount).some((u) => u === "/exposures?limit=50&ecosystem=wren&as_of=1"));
  assert.equal(byTestId("exposure-d00/A-WREN-via").textContent, "api, worker");

  // Phase 5: Invalid as_of -> 422 error shown & fleet hidden; clearing as_of recovers cleanly
  for (const badAsOf of ["999", "-1", "notaday"]) {
    asOfInput.value = badAsOf;
    asOfInput.dispatchEvent("change");
    await flushAsync();
    assert.equal(isVisible(errorEl), true, `as_of=${badAsOf} must show error`);
    assert.ok(errorEl.textContent.trim().length > 0);
    assert.equal(isVisible(fleetEl), false, `as_of=${badAsOf} must hide fleet`);
    assert.equal(exposuresEl.children.length, 0);
  }
  asOfInput.value = "";
  asOfInput.dispatchEvent("change");
  await flushAsync();
  assert.equal(isVisible(errorEl), false, "clearing invalid as_of must recover");
  assert.equal(isVisible(fleetEl), true);
  assert.equal(summaryEls["summary-day"].textContent, "10");

  // Phase 6: MAX_INT64 exact precision in both live and as_of views
  const maxResp = await fetch(BASE + "/advisories", {
    method: "POST",
    headers: {
      Authorization: "Bearer feed-tok",
      "Idempotency-Key": "s34-max64",
      "Content-Type": "application/json",
    },
    body: '{"advisory_id":"A-MAX64","ecosystem":"heron","package":"top-heron","ranges":[{"introduced":null,"fixed":null}],"severity":10,"likelihood":0,"day":9223372036854775807}',
  });
  assert.equal(maxResp.status, 201);

  ecoSelect.value = "heron";
  asOfInput.value = "9223372036854775807";
  asOfInput.dispatchEvent("change");
  await flushAsync();
  assert.equal(isVisible(errorEl), false);
  assert.equal(summaryEls["summary-day"].textContent, "9223372036854775807");
  assert.equal(byTestId("exposure-d00/A-MAX64-due").textContent, "9223372036854775987");
  assert.equal(byTestId("exposure-d00/A-MAX64-via").textContent, "top-heron");

  // Phase 7: min_as_of_day floor after live Stage-2 import (H=8) surfaced as 422 in dashboard
  const s2Bytes = Buffer.from(S2_EXPORT_B64, "base64");
  const impResp = await fetch(BASE + "/_test/import", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: s2Bytes,
  });
  assert.equal(impResp.status, 204);

  // Advance imported DB to day 10
  const adv10 = await fetch(BASE + "/releases", {
    method: "POST",
    headers: {
      Authorization: "Bearer s2-feed",
      "Idempotency-Key": "post-s2-rel",
      "Content-Type": "application/json",
    },
    body: JSON.stringify({ ecosystem: "wren", package: "libz", version: "2.0.0", day: 10 }),
  });
  assert.equal(adv10.status, 201);

  tokenInput.value = "s2-ops";
  ecoSelect.value = "";
  asOfInput.value = "7"; // < min_as_of_day (8)!
  openBtn.dispatchEvent("click");
  await flushAsync();
  assert.equal(isVisible(errorEl), true, "as_of < min_as_of_day must show dashboard-error");
  assert.ok(errorEl.textContent.includes("8"), "422 message should state floor 8, got: " + errorEl.textContent);
  assert.equal(isVisible(fleetEl), false);

  asOfInput.value = "8"; // == min_as_of_day (8) -> allowed!
  asOfInput.dispatchEvent("change");
  await flushAsync();
  assert.equal(isVisible(errorEl), false, "as_of == min_as_of_day must succeed");
  assert.equal(isVisible(fleetEl), true);
  assert.equal(summaryEls["summary-day"].textContent, "8");
  assert.equal(byTestId("exposure-d2/S2-ADV-via").textContent, "libz");

  console.log("NODE_S3_DASHBOARD_OK:" + fetchedUrls.length);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
"""


def _build_live_stage2_export_bytes(s2_port: int) -> bytes:
    """Create a real Stage-2 state at H=8 and export it via live stage-2/ GET /_test/export."""
    c = Client(s2_port)
    try:
        st, _ = c.request(
            "POST",
            "/_test/reset",
            {
                "teams": [{"team_id": "t2", "token": "s2-t2"}],
                "deployments": [
                    {"deployment_id": "d2", "team_id": "t2", "criticality": 3, "windows": [0, 1, 2, 3, 4, 5, 6]}
                ],
                "feed_token": "s2-feed",
                "scanner_token": "s2-scan",
                "ops_token": "s2-ops",
            },
        )
        assert st == 204
        st, _ = c.request(
            "POST",
            "/releases",
            {"ecosystem": "wren", "package": "libz", "version": "1.0.0", "day": 2},
            token="s2-feed",
            idem_key="s2-r1",
        )
        assert st == 201
        st, _ = c.request(
            "POST",
            "/deployments/d2/scans",
            {"day": 4, "packages": [{"ecosystem": "wren", "package": "libz", "version": "1.0.0"}]},
            token="s2-scan",
            idem_key="s2-sc1",
        )
        assert st == 200
        st, _ = c.request(
            "POST",
            "/advisories",
            {
                "advisory_id": "S2-ADV",
                "ecosystem": "wren",
                "package": "libz",
                "ranges": [{"introduced": None, "fixed": "2.0.0"}],
                "severity": 60,
                "likelihood": 100,
                "day": 8,
            },
            token="s2-feed",
            idem_key="s2-a1",
        )
        assert st == 201
        st, raw = c.request_raw("GET", "/_test/export")
        assert st == 200
        return raw
    finally:
        c.close()


def test_group_a_dashboard_e2e() -> int:
    import base64

    with tempfile.TemporaryDirectory(prefix="exp-s3-4-dash-") as tmp:
        s2_dir = os.path.join(tmp, "s2")
        s3_dir = os.path.join(tmp, "s3")
        os.makedirs(s2_dir)
        os.makedirs(s3_dir)

        s2_port = find_free_port()
        s2_proc, _ = start_server(STAGE2_DIR, s2_port, s2_dir)
        try:
            s2_export_bytes = _build_live_stage2_export_bytes(s2_port)
        finally:
            stop_server(s2_proc)

        s3_port = find_free_port()
        s3_proc, _ = start_server(STAGE3_DIR, s3_port, s3_dir)
        try:
            # HTTP contract: GET/HEAD/405 + zero external hosts
            raw = http.client.HTTPConnection("127.0.0.1", s3_port, timeout=5.0)
            try:
                raw.request("GET", "/dashboard")
                r = raw.getresponse()
                html_bytes = r.read()
                assert r.status == 200
                ct = (r.getheader("Content-Type") or "").lower()
                assert "text/html" in ct and "utf-8" in ct
                html_lower = html_bytes.decode("utf-8").lower()
                for bad in ("http://", "https://", "<script src", "<link ", "<img ", "url("):
                    assert bad not in html_lower, f"external host pattern found: {bad!r}"

                raw.request("HEAD", "/dashboard")
                rh = raw.getresponse()
                assert rh.status == 200 and rh.read() == b""
                assert int(rh.getheader("Content-Length") or "0") == len(html_bytes)

                for meth in ("POST", "PUT", "DELETE", "PATCH", "OPTIONS"):
                    raw.request(meth, "/dashboard")
                    rm = raw.getresponse()
                    assert rm.status == 405 and json.loads(rm.read())["error"]["code"] == "method_not_allowed"
                    raw.request("GET", "/health")
                    hr = raw.getresponse()
                    assert hr.status == 200 and json.loads(hr.read()) == {"status": "ok"}
            finally:
                raw.close()

            # Seed multi-day Stage-3 data with requires/via/cycle/54 exposures
            cli = Client(s3_port)
            try:
                deps = [
                    {"deployment_id": f"d{i:02d}", "team_id": "t1", "criticality": 1, "windows": [0]}
                    for i in range(51)
                ]
                st, _ = cli.request(
                    "POST",
                    "/_test/reset",
                    {
                        "teams": [{"team_id": "t1", "token": "t1-tok"}],
                        "deployments": deps,
                        "feed_token": "feed-tok",
                        "scanner_token": "scan-tok",
                        "ops_token": "ops-tok",
                    },
                )
                assert st == 204

                # Day 1 releases (with requires + 2-cycle)
                rels = [
                    ("plain", "libz", "1.0.0", [], "r-p1"),
                    ("heron", "top-heron", "1.0", [], "r-h1"),
                    ("wren", "libz", "1.0.0", [], "r-wl1"),
                    (
                        "wren",
                        "api",
                        "1.0.0",
                        [{"package": "libz", "range": {"introduced": None, "fixed": None}}],
                        "r-wa1",
                    ),
                    (
                        "wren",
                        "worker",
                        "1.0.0",
                        [{"package": "libz", "range": {"introduced": None, "fixed": None}}],
                        "r-ww1",
                    ),
                    (
                        "wren",
                        "cyc-a",
                        "1.0.0",
                        [{"package": "cyc-b", "range": {"introduced": None, "fixed": None}}],
                        "r-ca1",
                    ),
                    (
                        "wren",
                        "cyc-b",
                        "1.0.0",
                        [{"package": "cyc-a", "range": {"introduced": None, "fixed": None}}],
                        "r-cb1",
                    ),
                ]
                for eco, pkg, ver, req, ik in rels:
                    st, _ = cli.request(
                        "POST",
                        "/releases",
                        {"ecosystem": eco, "package": pkg, "version": ver, "day": 1, "requires": req},
                        token="feed-tok",
                        idem_key=ik,
                    )
                    assert st == 201

                # Day 1 scans: d00 runs wren (api, worker, libz, cyc-a, cyc-b), heron top-heron, plain libz; d01..d50 run plain libz
                st, _ = cli.request(
                    "POST",
                    "/deployments/d00/scans",
                    {
                        "day": 1,
                        "packages": [
                            {"ecosystem": "plain", "package": "libz", "version": "1.0.0"},
                            {"ecosystem": "heron", "package": "top-heron", "version": "1.0"},
                            {"ecosystem": "wren", "package": "api", "version": "1.0.0"},
                            {"ecosystem": "wren", "package": "worker", "version": "1.0.0"},
                            {"ecosystem": "wren", "package": "libz", "version": "1.0.0"},
                            {"ecosystem": "wren", "package": "cyc-a", "version": "1.0.0"},
                            {"ecosystem": "wren", "package": "cyc-b", "version": "1.0.0"},
                        ],
                    },
                    token="scan-tok",
                    idem_key="s-d00-1",
                )
                assert st == 200
                for i in range(1, 51):
                    st, _ = cli.request(
                        "POST",
                        f"/deployments/d{i:02d}/scans",
                        {"day": 1, "packages": [{"ecosystem": "plain", "package": "libz", "version": "1.0.0"}]},
                        token="scan-tok",
                        idem_key=f"s-d{i:02d}-1",
                    )
                    assert st == 200

                # Day 1 advisories -> 51 plain + 1 heron + 2 wren (libz, cyc-a) = 54 exposures
                for aid, eco, pkg, sev, ik in (
                    ("A-WREN", "wren", "libz", 95, "a-w"),
                    ("A-CYC", "wren", "cyc-a", 50, "a-c"),
                    ("A-HERON", "heron", "top-heron", 95, "a-h"),
                    ("A-PLAIN", "plain", "libz", 50, "a-p"),
                ):
                    st, _ = cli.request(
                        "POST",
                        "/advisories",
                        {
                            "advisory_id": aid,
                            "ecosystem": eco,
                            "package": pkg,
                            "ranges": [{"introduced": None, "fixed": None}],
                            "severity": sev,
                            "likelihood": 100,
                            "day": 1,
                        },
                        token="feed-tok",
                        idem_key=ik,
                    )
                    assert st == 201

                # Day 5: release worker 2.0.0 with NO requires, rescan d00, raise d00 criticality to 5, exploit A-WREN
                st, _ = cli.request(
                    "POST",
                    "/releases",
                    {"ecosystem": "wren", "package": "worker", "version": "2.0.0", "day": 5, "requires": []},
                    token="feed-tok",
                    idem_key="r-ww2",
                )
                assert st == 201
                st, _ = cli.request(
                    "POST",
                    "/deployments/d00/scans",
                    {
                        "day": 5,
                        "packages": [
                            {"ecosystem": "plain", "package": "libz", "version": "1.0.0"},
                            {"ecosystem": "heron", "package": "top-heron", "version": "1.0"},
                            {"ecosystem": "wren", "package": "api", "version": "1.0.0"},
                            {"ecosystem": "wren", "package": "worker", "version": "2.0.0"},
                            {"ecosystem": "wren", "package": "libz", "version": "1.0.0"},
                            {"ecosystem": "wren", "package": "cyc-a", "version": "1.0.0"},
                            {"ecosystem": "wren", "package": "cyc-b", "version": "1.0.0"},
                        ],
                    },
                    token="scan-tok",
                    idem_key="s-d00-5",
                )
                assert st == 200
                st, _ = cli.request(
                    "POST",
                    "/deployments/d00/changes",
                    {"day": 5, "criticality": 5},
                    token="ops-tok",
                    idem_key="chg-d00-5",
                )
                assert st == 200
                st, _ = cli.request(
                    "POST",
                    "/advisories/A-WREN/exploited",
                    {"day": 5},
                    token="feed-tok",
                    idem_key="exp-w-5",
                )
                assert st == 200

                # Day 10: advance day to 10 (A-HERON fix_by=8 is now overdue)
                st, _ = cli.request(
                    "POST",
                    "/releases",
                    {"ecosystem": "crane", "package": "marker", "version": "1.0", "day": 10},
                    token="feed-tok",
                    idem_key="r-day10",
                )
                assert st == 201
            finally:
                cli.close()

            env = os.environ.copy()
            env["BASE_URL"] = f"http://127.0.0.1:{s3_port}"
            env["S2_EXPORT_B64"] = base64.b64encode(s2_export_bytes).decode("ascii")
            res = subprocess.run(
                ["node", "-e", NODE_STAGE3_DASHBOARD_HARNESS],
                env=env,
                capture_output=True,
                text=True,
                timeout=30,
            )
            assert res.returncode == 0, (
                f"Stage-3 Node dashboard E2E failed:\nSTDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}"
            )
            m = re.search(r"NODE_S3_DASHBOARD_OK:(\d+)", res.stdout)
            assert m, f"missing marker: {res.stdout}"
            stderr = stop_server(s3_proc)
            assert "Traceback" not in stderr, f"dashboard stderr traceback:\n{stderr}"
            return int(m.group(1))
        finally:
            stop_server(s3_proc)


# --------------------------------------------------------------------------- Group B: Full Lifecycle E2E


def test_group_b_full_lifecycle_e2e() -> None:
    """Live stage-2/ -> stage-3/ upgrade, Stage-3 continuation, v3 transfer, SIGKILL recovery."""
    with tempfile.TemporaryDirectory(prefix="exp-s3-4-life-") as tmp:
        d_s2 = os.path.join(tmp, "s2")
        d_s3a = os.path.join(tmp, "s3a")
        d_s3b = os.path.join(tmp, "s3b")
        for d in (d_s2, d_s3a, d_s3b):
            os.makedirs(d)

        # 1. Run live Stage-2 server up to H=5
        p_s2 = find_free_port()
        proc_s2, _ = start_server(STAGE2_DIR, p_s2, d_s2)
        try:
            c2 = Client(p_s2)
            try:
                st, _ = c2.request(
                    "POST",
                    "/_test/reset",
                    {
                        "teams": [{"team_id": "t1", "token": "t1-old"}],
                        "deployments": [
                            {"deployment_id": "d1", "team_id": "t1", "criticality": 4, "windows": [0, 1, 2, 3, 4, 5, 6]},
                            {"deployment_id": "d2", "team_id": "t1", "criticality": 2, "windows": [0, 1, 2, 3, 4, 5, 6]},
                        ],
                        "feed_token": "feed-tok",
                        "scanner_token": "scan-tok",
                        "ops_token": "ops-tok",
                    },
                )
                assert st == 204
                # Rotate t1 token on day 1
                st, rot_s2 = c2.request(
                    "POST",
                    "/tokens",
                    {"day": 1, "team_id": "t1", "token": "t1-new"},
                    token="ops-tok",
                    idem_key="s2-rot",
                )
                assert st == 200
                # Releases on day 2
                st, rel_s2 = c2.request(
                    "POST",
                    "/releases",
                    {"ecosystem": "wren", "package": "libz", "version": "1.0.0", "day": 2},
                    token="feed-tok",
                    idem_key="s2-rel-libz1",
                )
                assert st == 201 and "requires" not in rel_s2["release"]
                for pkg in ("api", "worker"):
                    st, _ = c2.request(
                        "POST",
                        "/releases",
                        {"ecosystem": "wren", "package": pkg, "version": "1.0.0", "day": 2},
                        token="feed-tok",
                        idem_key=f"s2-rel-{pkg}1",
                    )
                    assert st == 201
                # Scan on day 3
                st, _ = c2.request(
                    "POST",
                    "/deployments/d1/scans",
                    {
                        "day": 3,
                        "packages": [
                            {"ecosystem": "wren", "package": "api", "version": "1.0.0"},
                            {"ecosystem": "wren", "package": "worker", "version": "1.0.0"},
                            {"ecosystem": "wren", "package": "libz", "version": "1.0.0"},
                        ],
                    },
                    token="scan-tok",
                    idem_key="s2-sc-d1",
                )
                assert st == 200
                # Freeze d2 on day 4 for [7..9]
                st, _ = c2.request(
                    "POST",
                    "/freezes",
                    {"deployment_id": "d2", "from": 7, "until": 9, "day": 4},
                    token="t1-new",
                    idem_key="s2-frz-d2",
                )
                assert st == 201
                # Advisory on day 5
                st, _ = c2.request(
                    "POST",
                    "/advisories",
                    {
                        "advisory_id": "ADV-LIBZ",
                        "ecosystem": "wren",
                        "package": "libz",
                        "ranges": [{"introduced": None, "fixed": "1.1.0"}],
                        "severity": 80,
                        "likelihood": 200,
                        "day": 5,
                    },
                    token="feed-tok",
                    idem_key="s2-adv",
                )
                assert st == 201
                st, s2_export = c2.request_raw("GET", "/_test/export")
                assert st == 200
            finally:
                c2.close()
        finally:
            stop_server(proc_s2)

        # 2. Import live Stage-2 export into Stage-3 server A & continue quarter
        p_s3a = find_free_port()
        proc_s3a, _ = start_server(STAGE3_DIR, p_s3a, d_s3a)
        try:
            ca = Client(p_s3a)
            try:
                st, _ = ca.request_raw("POST", "/_test/import", raw_body=s2_export)
                assert st == 204

                # Verbatim Stage-2 replay (without `requires` key!)
                st, rep_rel = ca.request(
                    "POST",
                    "/releases",
                    {"ecosystem": "wren", "package": "libz", "version": "1.0.0", "day": 2},
                    token="feed-tok",
                    idem_key="s2-rel-libz1",
                )
                assert st == 201 and rep_rel == rel_s2

                # min_as_of_day == 5 enforcement
                st, err4 = ca.request("GET", "/summary?as_of=4", token="ops-tok")
                assert st == 422 and err4["error"]["code"] == "validation_failed"
                st, sum5 = ca.request("GET", "/summary?as_of=5", token="ops-tok")
                assert st == 200 and sum5["day"] == 5 and sum5["open_exposures"] == 1

                # Day 6: publish Stage-3 releases with requires + scan d1 onto coupled versions
                for pkg, ver, req, ik in (
                    ("api", "1.1.0", [{"package": "libz", "range": {"introduced": None, "fixed": "1.1.0"}}], "s3-api11"),
                    ("worker", "1.1.0", [{"package": "libz", "range": {"introduced": None, "fixed": "1.1.0"}}], "s3-wrk11"),
                    ("libz", "1.1.0", [], "s3-libz11"),
                    ("libz", "2.0.0", [], "s3-libz20"),
                    ("api", "2.0.0", [{"package": "libz", "range": {"introduced": "1.1.0", "fixed": None}}], "s3-api20"),
                    ("worker", "2.0.0", [{"package": "libz", "range": {"introduced": "1.1.0", "fixed": "2.0.0"}}], "s3-wrk20"),
                ):
                    st, _ = ca.request(
                        "POST",
                        "/releases",
                        {"ecosystem": "wren", "package": pkg, "version": ver, "day": 6, "requires": req},
                        token="feed-tok",
                        idem_key=ik,
                    )
                    assert st == 201

                st, _ = ca.request(
                    "POST",
                    "/deployments/d1/scans",
                    {
                        "day": 6,
                        "packages": [
                            {"ecosystem": "wren", "package": "api", "version": "1.1.0"},
                            {"ecosystem": "wren", "package": "worker", "version": "1.1.0"},
                            {"ecosystem": "wren", "package": "libz", "version": "1.0.0"},
                        ],
                    },
                    token="scan-tok",
                    idem_key="s3-sc-d1-6",
                )
                assert st == 200
                st, _ = ca.request(
                    "POST",
                    "/deployments/d2/scans",
                    {"day": 6, "packages": [{"ecosystem": "wren", "package": "libz", "version": "1.0.0"}]},
                    token="scan-tok",
                    idem_key="s3-sc-d2-6",
                )
                assert st == 200

                # Check via on day 6
                st, ex6 = ca.request("GET", "/exposures", token="ops-tok")
                assert st == 200
                by_dep6 = {e["deployment_id"]: e for e in ex6["exposures"]}
                assert by_dep6["d1"]["via"] == ["api", "worker"]
                assert by_dep6["d2"]["via"] == ["libz"]

                # Day 7: d2 is FROZEN ([7..9]), d1 needs 3-slot coordinated bundle; with slots=2 nothing fits (Rule 3 & 4)
                st, p7 = ca.request("POST", "/plans", {"day": 7, "slots": 2}, token="ops-tok", idem_key="s3-p7")
                assert st == 201 and p7["plan"]["upgrades"] == []

                # Day 8: d2 still frozen, slots=3 -> coordinated upgrade of d1 (api 2.0.0, worker 2.0.0, libz 1.1.0 — NOT 2.0.0!)
                st, p8 = ca.request("POST", "/plans", {"day": 8, "slots": 3}, token="ops-tok", idem_key="s3-p8")
                assert st == 201
                up8 = {(u["deployment_id"], u["package"]): u["version"] for u in p8["plan"]["upgrades"]}
                assert up8 == {("d1", "api"): "2.0.0", ("d1", "worker"): "2.0.0", ("d1", "libz"): "1.1.0"}

                # Day 10: apply d1 upgrades via scan, yank libz 2.0.0, d2 is unfrozen now -> slots=1 upgrades d2 to libz 1.1.0
                st, _ = ca.request(
                    "POST",
                    "/deployments/d1/scans",
                    {
                        "day": 10,
                        "packages": [
                            {"ecosystem": "wren", "package": "api", "version": "2.0.0"},
                            {"ecosystem": "wren", "package": "worker", "version": "2.0.0"},
                            {"ecosystem": "wren", "package": "libz", "version": "1.1.0"},
                        ],
                    },
                    token="scan-tok",
                    idem_key="s3-sc-d1-10",
                )
                assert st == 200
                st, _ = ca.request(
                    "POST",
                    "/yanks",
                    {"ecosystem": "wren", "package": "libz", "version": "2.0.0", "day": 10},
                    token="feed-tok",
                    idem_key="s3-yank-20",
                )
                assert st == 200
                st, p10 = ca.request("POST", "/plans", {"day": 10, "slots": 1}, token="ops-tok", idem_key="s3-p10")
                assert st == 201
                assert p10["plan"]["upgrades"] == [
                    {"deployment_id": "d2", "ecosystem": "wren", "package": "libz", "version": "1.1.0"}
                ]

                # Capture ground-truth as_of snapshots for days 5..10 and v3 export
                snap_sums = {}
                snap_exps = {}
                snap_deps = {}
                for d in (5, 6, 8, 10):
                    st, snap_sums[d] = ca.request("GET", f"/summary?as_of={d}", token="ops-tok")
                    assert st == 200
                    st, snap_exps[d] = ca.request("GET", f"/exposures?as_of={d}", token="ops-tok")
                    assert st == 200
                    st, snap_deps[d] = ca.request("GET", f"/deployments/d1?as_of={d}", token="ops-tok")
                    assert st == 200
                assert snap_sums[6]["open_exposures"] == 2
                assert snap_sums[10]["open_exposures"] == 1
                assert snap_exps[6]["exposures"][0]["via"] == ["api", "worker"]

                st, v3_export = ca.request_raw("GET", "/_test/export")
                assert st == 200
            finally:
                ca.close()
        finally:
            stop_server(proc_s3a)

        # 3. Import v3 export into fresh Stage-3 server B -> byte-identical re-export -> SIGKILL -> verify
        p_s3b = find_free_port()
        proc_s3b, _ = start_server(STAGE3_DIR, p_s3b, d_s3b)
        try:
            cb = Client(p_s3b)
            try:
                st, _ = cb.request_raw("POST", "/_test/import", raw_body=v3_export)
                assert st == 204
                st, v3_reexport = cb.request_raw("GET", "/_test/export")
                assert st == 200 and v3_reexport == v3_export
            finally:
                cb.close()
            # Abrupt SIGKILL & restart
            stop_server(proc_s3b, sig=signal.SIGKILL)
            proc_s3b, _ = start_server(STAGE3_DIR, p_s3b, d_s3b)
            cb = Client(p_s3b)
            try:
                # min_as_of_day == 5 survived v3 transfer + SIGKILL
                st, _ = cb.request("GET", "/summary?as_of=4", token="ops-tok")
                assert st == 422
                # Verbatim Stage-2 and Stage-3 replays survived
                st, rep2 = cb.request(
                    "POST",
                    "/releases",
                    {"ecosystem": "wren", "package": "libz", "version": "1.0.0", "day": 2},
                    token="feed-tok",
                    idem_key="s2-rel-libz1",
                )
                assert st == 201 and rep2 == rel_s2
                st, rep3 = cb.request(
                    "POST",
                    "/plans",
                    {"day": 8, "slots": 3},
                    token="ops-tok",
                    idem_key="s3-p8",
                )
                assert st == 201 and rep3 == p8
                # Exact historical as_of snapshots survived
                for d in (5, 6, 8, 10):
                    st, s = cb.request("GET", f"/summary?as_of={d}", token="ops-tok")
                    assert st == 200 and s == snap_sums[d]
                    st, e = cb.request("GET", f"/exposures?as_of={d}", token="ops-tok")
                    assert st == 200 and e == snap_exps[d]
                    st, dp = cb.request("GET", f"/deployments/d1?as_of={d}", token="ops-tok")
                    assert st == 200 and dp == snap_deps[d]
            finally:
                cb.close()
            stderr = stop_server(proc_s3b)
            assert "Traceback" not in stderr
        finally:
            stop_server(proc_s3b)


# --------------------------------------------------------------------------- Group C: Polish & Concurrency


def test_group_c_planner_polish_regressions() -> None:
    """Verify (C1) exact Python int(fix_by) > MAX_INT64 deferral scoring and (C2) uncoupled 0-slot piggyback."""
    with tempfile.TemporaryDirectory(prefix="exp-s3-4-polish-") as tmp:
        port = find_free_port()
        proc, _ = start_server(STAGE3_DIR, port, tmp)
        try:
            c = Client(port)
            try:
                # --- C1: fix_by > MAX_INT64 exact deferral scoring ---
                # Plan on day = MAX_INT64, gap = 7 (windows=[day % 7]).
                # d_z (lexicographically AFTER d_a) opens sev=95 (SLA 7) on MAX_INT64 - 5 -> fix_by = MAX_INT64 + 2 (4 overdue days in gap).
                # d_a opens sev=95 (SLA 7) on MAX_INT64 - 3 -> fix_by = MAX_INT64 + 4 (2 overdue days in gap).
                # Clamping fix_by to MAX_INT64 would make both look equally overdue and tie-break to d_a;
                # exact Python int(fix_by) MUST pick d_z!
                plan_day = MAX_INT64
                dow = plan_day % 7
                st, _ = c.request(
                    "POST",
                    "/_test/reset",
                    {
                        "teams": [{"team_id": "t1", "token": "t1-tok"}],
                        "deployments": [
                            {"deployment_id": "d_a", "team_id": "t1", "criticality": 1, "windows": [dow]},
                            {"deployment_id": "d_z", "team_id": "t1", "criticality": 1, "windows": [dow]},
                        ],
                        "feed_token": "f-tok",
                        "scanner_token": "s-tok",
                        "ops_token": "o-tok",
                    },
                )
                assert st == 204
                for pkg, ver, ik in (
                    ("pkg-a", "1.0.0", "r1"),
                    ("pkg-a", "2.0.0", "r2"),
                    ("pkg-z", "1.0.0", "r3"),
                    ("pkg-z", "2.0.0", "r4"),
                ):
                    st, _ = c.request(
                        "POST",
                        "/releases",
                        {"ecosystem": "plain", "package": pkg, "version": ver, "day": MAX_INT64 - 10},
                        token="f-tok",
                        idem_key=ik,
                    )
                    assert st == 201
                st, _ = c.request(
                    "POST",
                    "/deployments/d_z/scans",
                    {"day": MAX_INT64 - 6, "packages": [{"ecosystem": "plain", "package": "pkg-z", "version": "1.0.0"}]},
                    token="s-tok",
                    idem_key="sz",
                )
                assert st == 200
                st, _ = c.request(
                    "POST",
                    "/deployments/d_a/scans",
                    {"day": MAX_INT64 - 6, "packages": [{"ecosystem": "plain", "package": "pkg-a", "version": "1.0.0"}]},
                    token="s-tok",
                    idem_key="sa",
                )
                assert st == 200
                # d_z exposure opened day MAX_INT64 - 5 -> fix_by = MAX_INT64 + 2
                st, _ = c.request(
                    "POST",
                    "/advisories",
                    {
                        "advisory_id": "ADV-Z",
                        "ecosystem": "plain",
                        "package": "pkg-z",
                        "ranges": [{"introduced": None, "fixed": "2.0.0"}],
                        "severity": 95,
                        "likelihood": 100,
                        "day": MAX_INT64 - 5,
                    },
                    token="f-tok",
                    idem_key="az",
                )
                assert st == 201
                # d_a exposure opened day MAX_INT64 - 3 -> fix_by = MAX_INT64 + 4
                st, _ = c.request(
                    "POST",
                    "/advisories",
                    {
                        "advisory_id": "ADV-A",
                        "ecosystem": "plain",
                        "package": "pkg-a",
                        "ranges": [{"introduced": None, "fixed": "2.0.0"}],
                        "severity": 95,
                        "likelihood": 100,
                        "day": MAX_INT64 - 3,
                    },
                    token="f-tok",
                    idem_key="aa",
                )
                assert st == 201

                st, p_max = c.request(
                    "POST",
                    "/plans",
                    {"day": plan_day, "slots": 1},
                    token="o-tok",
                    idem_key="p-max",
                )
                assert st == 201
                assert p_max["plan"]["upgrades"] == [
                    {"deployment_id": "d_z", "ecosystem": "plain", "package": "pkg-z", "version": "2.0.0"}
                ], f"expected d_z (fix_by=MAX_INT64+2) to beat d_a (fix_by=MAX_INT64+4), got: {p_max}"

                # --- C2a: Uncoupled singleton 0-slot piggyback onto coupled 1-slot older same-mask version ---
                st, _ = c.request(
                    "POST",
                    "/_test/reset",
                    {
                        "teams": [{"team_id": "t1", "token": "t1-tok"}],
                        "deployments": [
                            {"deployment_id": "d_coupled", "team_id": "t1", "criticality": 5, "windows": [0, 1, 2, 3, 4, 5, 6]},
                            {"deployment_id": "d_uncoupled", "team_id": "t1", "criticality": 1, "windows": [0, 1, 2, 3, 4, 5, 6]},
                        ],
                        "feed_token": "f-tok",
                        "scanner_token": "s-tok",
                        "ops_token": "o-tok",
                    },
                )
                assert st == 204
                for pkg, ver, req, ik in (
                    ("lib", "1.0.0", [], "p-l10"),
                    ("lib", "1.1.0", [], "p-l11"),
                    ("lib", "2.0.0", [], "p-l20"),
                    ("app", "1.0.0", [{"package": "lib", "range": {"introduced": "1.0.0", "fixed": "2.0.0"}}], "p-a10"),
                ):
                    st, _ = c.request(
                        "POST",
                        "/releases",
                        {"ecosystem": "wren", "package": pkg, "version": ver, "day": 1, "requires": req},
                        token="f-tok",
                        idem_key=ik,
                    )
                    assert st == 201
                st, _ = c.request(
                    "POST",
                    "/deployments/d_coupled/scans",
                    {
                        "day": 1,
                        "packages": [
                            {"ecosystem": "wren", "package": "app", "version": "1.0.0"},
                            {"ecosystem": "wren", "package": "lib", "version": "1.0.0"},
                        ],
                    },
                    token="s-tok",
                    idem_key="p-sc1",
                )
                assert st == 200
                st, _ = c.request(
                    "POST",
                    "/deployments/d_uncoupled/scans",
                    {"day": 1, "packages": [{"ecosystem": "wren", "package": "lib", "version": "1.0.0"}]},
                    token="s-tok",
                    idem_key="p-sc2",
                )
                assert st == 200
                st, _ = c.request(
                    "POST",
                    "/advisories",
                    {
                        "advisory_id": "ADV-PIGGY",
                        "ecosystem": "wren",
                        "package": "lib",
                        "ranges": [{"introduced": None, "fixed": "1.1.0"}],
                        "severity": 90,
                        "likelihood": 100,
                        "day": 1,
                    },
                    token="f-tok",
                    idem_key="p-adv",
                )
                assert st == 201
                st, p_piggy1 = c.request(
                    "POST", "/plans", {"day": 1, "slots": 1}, token="o-tok", idem_key="p-pig1"
                )
                assert st == 201
                assert p_piggy1["plan"]["upgrades"] == [
                    {"deployment_id": "d_coupled", "ecosystem": "wren", "package": "lib", "version": "1.1.0"},
                    {"deployment_id": "d_uncoupled", "ecosystem": "wren", "package": "lib", "version": "1.1.0"},
                ], f"uncoupled must piggyback on coupled lib 1.1.0 for 0 extra slots: {p_piggy1}"

                # --- C2b: Uncoupled 0-slot piggyback even when coupled 2-slot bundle exhausts slots (used_slots == slots) ---
                st, _ = c.request(
                    "POST",
                    "/_test/reset",
                    {
                        "teams": [{"team_id": "t1", "token": "t1-tok"}],
                        "deployments": [
                            {"deployment_id": "d_coupled", "team_id": "t1", "criticality": 5, "windows": [0, 1, 2, 3, 4, 5, 6]},
                            {"deployment_id": "d_uncoupled", "team_id": "t1", "criticality": 1, "windows": [0, 1, 2, 3, 4, 5, 6]},
                        ],
                        "feed_token": "f-tok",
                        "scanner_token": "s-tok",
                        "ops_token": "o-tok",
                    },
                )
                assert st == 204
                for pkg, ver, req, ik in (
                    ("lib", "1.0.0", [], "b-l10"),
                    ("lib", "1.1.0", [], "b-l11"),
                    ("lib", "2.0.0", [], "b-l20"),
                    ("app", "1.0.0", [{"package": "lib", "range": {"introduced": None, "fixed": "1.1.0"}}], "b-a10"),
                    ("app", "2.0.0", [{"package": "lib", "range": {"introduced": "1.1.0", "fixed": "2.0.0"}}], "b-a20"),
                ):
                    st, _ = c.request(
                        "POST",
                        "/releases",
                        {"ecosystem": "wren", "package": pkg, "version": ver, "day": 1, "requires": req},
                        token="f-tok",
                        idem_key=ik,
                    )
                    assert st == 201
                st, _ = c.request(
                    "POST",
                    "/deployments/d_coupled/scans",
                    {
                        "day": 1,
                        "packages": [
                            {"ecosystem": "wren", "package": "app", "version": "1.0.0"},
                            {"ecosystem": "wren", "package": "lib", "version": "1.0.0"},
                        ],
                    },
                    token="s-tok",
                    idem_key="b-sc1",
                )
                assert st == 200
                st, _ = c.request(
                    "POST",
                    "/deployments/d_uncoupled/scans",
                    {"day": 1, "packages": [{"ecosystem": "wren", "package": "lib", "version": "1.0.0"}]},
                    token="s-tok",
                    idem_key="b-sc2",
                )
                assert st == 200
                st, _ = c.request(
                    "POST",
                    "/advisories",
                    {
                        "advisory_id": "ADV-PIGGY2",
                        "ecosystem": "wren",
                        "package": "lib",
                        "ranges": [{"introduced": None, "fixed": "1.1.0"}],
                        "severity": 90,
                        "likelihood": 100,
                        "day": 1,
                    },
                    token="f-tok",
                    idem_key="b-adv",
                )
                assert st == 201
                st, p_piggy2 = c.request(
                    "POST", "/plans", {"day": 1, "slots": 2}, token="o-tok", idem_key="p-pig2"
                )
                assert st == 201
                up2 = {(u["deployment_id"], u["package"]): u["version"] for u in p_piggy2["plan"]["upgrades"]}
                assert up2 == {
                    ("d_coupled", "app"): "2.0.0",
                    ("d_coupled", "lib"): "1.1.0",
                    ("d_uncoupled", "lib"): "1.1.0",
                }, f"expected 2-slot bundle + 0-slot piggyback on lib 1.1.0, got: {p_piggy2}"
            finally:
                c.close()
        finally:
            stop_server(proc)


def _count_fds(pid: int) -> int:
    fd_dir = Path(f"/proc/{pid}/fd")
    return len(list(fd_dir.iterdir())) if fd_dir.is_dir() else -1


def test_group_c_concurrency_rst_and_sigkill() -> tuple[float, int, int, int]:
    """50-in-flight mixed Stage-3 workload + 60 TCP RSTs + mid-workload SIGKILL durability."""
    with tempfile.TemporaryDirectory(prefix="exp-s3-4-conc-") as tmp:
        port = find_free_port()
        proc, _ = start_server(STAGE3_DIR, port, tmp)
        try:
            c = Client(port)
            try:
                teams = [{"team_id": f"t{i}", "token": f"t{i}-tok"} for i in range(10)]
                deps = [
                    {"deployment_id": f"d{i:03d}", "team_id": f"t{i % 10}", "criticality": (i % 5) + 1, "windows": [i % 7]}
                    for i in range(80)
                ]
                st, _ = c.request(
                    "POST",
                    "/_test/reset",
                    {
                        "teams": teams,
                        "deployments": deps,
                        "feed_token": "feed-tok",
                        "scanner_token": "scan-tok",
                        "ops_token": "ops-tok",
                    },
                )
                assert st == 204
                # Releases with requires across ecosystems over days 1..5
                st, _ = c.request(
                    "POST",
                    "/releases",
                    {"ecosystem": "wren", "package": "libz", "version": "1.0.0", "day": 1},
                    token="feed-tok",
                    idem_key="cr-wl1",
                )
                assert st == 201
                st, _ = c.request(
                    "POST",
                    "/releases",
                    {
                        "ecosystem": "wren",
                        "package": "svc",
                        "version": "1.0.0",
                        "day": 1,
                        "requires": [{"package": "libz", "range": {"introduced": None, "fixed": None}}],
                    },
                    token="feed-tok",
                    idem_key="cr-ws1",
                )
                assert st == 201
                st, _ = c.request(
                    "POST",
                    "/releases",
                    {"ecosystem": "heron", "package": "core", "version": "1.0", "day": 1},
                    token="feed-tok",
                    idem_key="cr-hc1",
                )
                assert st == 201
                for i in range(80):
                    st, _ = c.request(
                        "POST",
                        f"/deployments/d{i:03d}/scans",
                        {
                            "day": 2,
                            "packages": [
                                {"ecosystem": "wren", "package": "svc", "version": "1.0.0"},
                                {"ecosystem": "wren", "package": "libz", "version": "1.0.0"},
                                {"ecosystem": "heron", "package": "core", "version": "1.0"},
                            ],
                        },
                        token="scan-tok",
                        idem_key=f"cs-{i}",
                    )
                    assert st == 200
                st, _ = c.request(
                    "POST",
                    "/advisories",
                    {
                        "advisory_id": "C-ADV1",
                        "ecosystem": "wren",
                        "package": "libz",
                        "ranges": [{"introduced": None, "fixed": "2.0.0"}],
                        "severity": 85,
                        "likelihood": 200,
                        "day": 3,
                    },
                    token="feed-tok",
                    idem_key="ca1",
                )
                assert st == 201
                for i in range(0, 80, 4):
                    st, _ = c.request(
                        "POST",
                        f"/deployments/d{i:03d}/changes",
                        {"day": 5, "criticality": ((i + 2) % 5) + 1},
                        token="ops-tok",
                        idem_key=f"cc-{i}",
                    )
                    assert st == 200
            finally:
                c.close()

            time.sleep(0.05)
            fds_before = _count_fds(proc.pid)

            # 60 abrupt SO_LINGER TCP RST disconnects
            linger = struct.pack("ii", 1, 0)
            for i in range(60):
                s = socket.create_connection(("127.0.0.1", port), timeout=2.0)
                s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, linger)
                if i % 3 == 0:
                    s.sendall(b"GET /dashboard HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
                elif i % 3 == 1:
                    s.sendall(b"GET /summary?as_of=3 HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer ops-tok\r\n\r\n")
                else:
                    s.sendall(b"POST /_test/import HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 4096\r\n\r\n{")
                s.close()

            # 50-in-flight mixed Stage-3 read/write/as_of wave
            n_workers = 50
            barrier = threading.Barrier(n_workers)
            latencies_ms: list[float] = []
            errors: list[str] = []
            lock = threading.Lock()

            def worker(idx: int) -> None:
                conn = http.client.HTTPConnection("127.0.0.1", port, timeout=15.0)
                try:
                    barrier.wait(timeout=10.0)
                    for step in range(4):
                        t0 = time.monotonic()
                        kind = (idx + step) % 10
                        if kind == 0:
                            conn.request("GET", "/summary", headers={"Authorization": "Bearer ops-tok"})
                            r = conn.getresponse()
                            r.read()
                            ok = r.status == 200
                        elif kind == 1:
                            conn.request("GET", "/summary?as_of=3", headers={"Authorization": "Bearer ops-tok"})
                            r = conn.getresponse()
                            b = json.loads(r.read())
                            ok = r.status == 200 and b["day"] == 3 and b["open_exposures"] == 80
                        elif kind == 2:
                            conn.request("GET", "/exposures?ecosystem=wren&limit=50", headers={"Authorization": "Bearer ops-tok"})
                            r = conn.getresponse()
                            b = json.loads(r.read())
                            ok = r.status == 200 and len(b["exposures"]) == 50 and b["exposures"][0]["via"] == ["svc"]
                        elif kind == 3:
                            conn.request("GET", "/exposures?as_of=3&limit=50", headers={"Authorization": "Bearer ops-tok"})
                            r = conn.getresponse()
                            b = json.loads(r.read())
                            ok = r.status == 200 and len(b["exposures"]) == 50
                        elif kind == 4:
                            conn.request("GET", f"/deployments/d{idx % 80:03d}?as_of=3", headers={"Authorization": "Bearer ops-tok"})
                            r = conn.getresponse()
                            r.read()
                            ok = r.status == 200
                        elif kind == 5:
                            conn.request("GET", "/dashboard")
                            r = conn.getresponse()
                            r.read()
                            ok = r.status == 200
                        elif kind == 6:
                            body = json.dumps(
                                {
                                    "ecosystem": "wren",
                                    "package": "extra",
                                    "version": f"1.{idx}.{step}",
                                    "day": 6,
                                    "requires": [{"package": "libz", "range": {"introduced": None, "fixed": None}}],
                                }
                            ).encode("utf-8")
                            conn.request(
                                "POST",
                                "/releases",
                                body=body,
                                headers={
                                    "Authorization": "Bearer feed-tok",
                                    "Idempotency-Key": f"m-rel-{idx}-{step}",
                                    "Content-Type": "application/json",
                                },
                            )
                            r = conn.getresponse()
                            r.read()
                            ok = r.status == 201
                        elif kind == 7:
                            body = json.dumps(
                                {"deployment_id": f"d{idx % 80:03d}", "from": 10, "until": 12, "day": 6}
                            ).encode("utf-8")
                            conn.request(
                                "POST",
                                "/freezes",
                                body=body,
                                headers={
                                    "Authorization": "Bearer ops-tok",
                                    "Idempotency-Key": f"m-frz-{idx}-{step}",
                                    "Content-Type": "application/json",
                                },
                            )
                            r = conn.getresponse()
                            r.read()
                            ok = r.status == 201
                        elif kind == 8:
                            body = json.dumps({"day": 6, "criticality": (idx % 5) + 1}).encode("utf-8")
                            conn.request(
                                "POST",
                                f"/deployments/d{idx % 80:03d}/changes",
                                body=body,
                                headers={
                                    "Authorization": "Bearer ops-tok",
                                    "Idempotency-Key": f"m-chg-{idx}-{step}",
                                    "Content-Type": "application/json",
                                },
                            )
                            r = conn.getresponse()
                            r.read()
                            ok = r.status == 200
                        else:
                            conn.request("GET", "/health")
                            r = conn.getresponse()
                            r.read()
                            ok = r.status == 200
                        dt = (time.monotonic() - t0) * 1000.0
                        with lock:
                            latencies_ms.append(dt)
                            if not ok or r.status >= 500:
                                errors.append(f"w{idx}/s{step}/k{kind}: status={r.status}")
                except Exception as exc:
                    with lock:
                        errors.append(f"w{idx}: {exc!r}")
                finally:
                    conn.close()

            with ThreadPoolExecutor(max_workers=n_workers) as pool:
                list(pool.map(worker, range(n_workers)))

            assert not errors, f"50-in-flight Stage-3 errors: {errors[:5]}"
            max_ms = max(latencies_ms)
            assert max_ms < 2500.0, f"50-in-flight Stage-3 max latency too high: {max_ms:.1f}ms"

            time.sleep(0.15)
            fds_after = _count_fds(proc.pid)
            assert fds_after <= fds_before + 2, f"FD leak: before={fds_before}, after={fds_after}"

            # Mid-workload SIGKILL durability test
            acked: list[tuple[str, dict[str, Any]]] = []
            ack_lock = threading.Lock()
            stop_flag = threading.Event()

            def kill_writer(wid: int) -> None:
                wc = http.client.HTTPConnection("127.0.0.1", port, timeout=3.0)
                try:
                    for j in range(40):
                        if stop_flag.is_set():
                            break
                        ik = f"sigk-{wid}-{j}"
                        payload = {
                            "ecosystem": "crane",
                            "package": f"kpkg{wid}",
                            "version": f"1.{j}",
                            "day": 7,
                        }
                        try:
                            wc.request(
                                "POST",
                                "/releases",
                                body=json.dumps(payload).encode("utf-8"),
                                headers={
                                    "Authorization": "Bearer feed-tok",
                                    "Idempotency-Key": ik,
                                    "Content-Type": "application/json",
                                },
                            )
                            resp = wc.getresponse()
                            body_bytes = resp.read()
                            if resp.status == 201:
                                with ack_lock:
                                    acked.append((ik, payload))
                        except OSError:
                            break
                        except http.client.HTTPException:
                            break
                finally:
                    wc.close()

            threads = [threading.Thread(target=kill_writer, args=(w,)) for w in range(6)]
            for t in threads:
                t.start()
            # Wait until at least a few writes are acknowledged, then SIGKILL mid-flight
            t_wait = time.monotonic()
            while len(acked) < 8 and time.monotonic() - t_wait < 3.0:
                time.sleep(0.01)
            stderr_before_kill = stop_server(proc, sig=signal.SIGKILL)
            stop_flag.set()
            for t in threads:
                t.join(timeout=3.0)
            assert "Traceback" not in stderr_before_kill, f"Traceback before SIGKILL:\n{stderr_before_kill}"
            assert len(acked) > 0, "expected acknowledged writes before SIGKILL"

            # Verify SQLite PRAGMA integrity_check and restart cleanly
            db_conn = sqlite3.connect(os.path.join(tmp, "exposure.db"))
            try:
                ic = db_conn.execute("PRAGMA integrity_check").fetchall()
                assert ic == [("ok",)], f"SQLite integrity_check failed: {ic}"
            finally:
                db_conn.close()

            proc, _ = start_server(STAGE3_DIR, port, tmp)
            c2 = Client(port)
            try:
                # Every acknowledged write MUST replay 201 cleanly after SIGKILL!
                for ik, payload in acked:
                    st, body = c2.request(
                        "POST", "/releases", payload, token="feed-tok", idem_key=ik
                    )
                    assert st == 201 and body["release"]["version"] == payload["version"]
                st, s3 = c2.request("GET", "/summary?as_of=3", token="ops-tok")
                assert st == 200 and s3["open_exposures"] == 80
            finally:
                c2.close()
            stderr_after = stop_server(proc)
            assert "Traceback" not in stderr_after, f"Traceback after SIGKILL restart:\n{stderr_after}"
            return max_ms, fds_before, fds_after, len(acked)
        finally:
            stop_server(proc)


# --------------------------------------------------------------------------- Group D: Container Layout & Docs


def test_group_d_container_layout_and_docs() -> float:
    dockerfile = STAGE3_DIR / "Dockerfile"
    dockerignore = STAGE3_DIR / ".dockerignore"
    run_md = STAGE3_DIR / "RUN.md"

    assert dockerfile.is_file(), "stage-3/Dockerfile missing"
    assert dockerignore.is_file(), "stage-3/.dockerignore missing"
    assert run_md.is_file(), "stage-3/RUN.md missing"

    df_text = dockerfile.read_text(encoding="utf-8")
    for req in (
        "FROM python:3.12-slim",
        "WORKDIR /app",
        "HOST=0.0.0.0",
        "PORT=8080",
        "DATA_DIR=/data",
        "COPY exposure /app/exposure",
        "EXPOSE 8080",
        'CMD ["python3", "-m", "exposure"]',
    ):
        assert req in df_text, f"Dockerfile missing: {req}"

    di_lines = {ln.strip() for ln in dockerignore.read_text(encoding="utf-8").splitlines()}
    for req in ("__pycache__/", "*.pyc", "data/", "checks/"):
        assert req in di_lines, f".dockerignore missing: {req}"

    run_text = run_md.read_text(encoding="utf-8")
    for req in (
        "docker build",
        "docker run",
        "-e PORT=",
        "python3 -m exposure",
        "/health",
        "/dashboard",
        "requires",
        "via",
        "as_of",
        "check_s3_1.py",
        "check_s3_2.py",
        "check_s3_3.py",
        "check_s3_4.py",
        "check_s2_1.py",
        "check_s2_2.py",
        "check_s2_3.py",
        "check_s2_4.py",
    ):
        assert req in run_text, f"RUN.md missing: {req}"

    with tempfile.TemporaryDirectory(prefix="exp-s3-4-container-") as tmp:
        app_dir = Path(tmp) / "app"
        data_dir = Path(tmp) / "data"
        app_dir.mkdir()
        data_dir.mkdir()
        shutil.copytree(
            STAGE3_DIR / "exposure",
            app_dir / "exposure",
            ignore=shutil.ignore_patterns("__pycache__", "*.pyc"),
        )
        port = find_free_port()
        proc, boot_ms = start_server(
            app_dir, port, str(data_dir), cwd=app_dir, set_pythonpath=False
        )
        try:
            assert boot_ms < 1000.0, f"container-layout boot took {boot_ms:.1f}ms >= 1000ms"
            c = Client(port)
            try:
                st, dash = c.request_raw("GET", "/dashboard")
                assert st == 200 and b'data-testid="dashboard-as-of"' in dash
                st, _ = c.request(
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
                st, _ = c.request(
                    "POST",
                    "/releases",
                    {"ecosystem": "wren", "package": "libz", "version": "1.0.0", "day": 1},
                    token="f-tok",
                    idem_key="d-r1",
                )
                assert st == 201
                st, _ = c.request(
                    "POST",
                    "/releases",
                    {
                        "ecosystem": "wren",
                        "package": "app",
                        "version": "1.0.0",
                        "day": 1,
                        "requires": [{"package": "libz", "range": {"introduced": None, "fixed": None}}],
                    },
                    token="f-tok",
                    idem_key="d-r2",
                )
                assert st == 201
                st, _ = c.request(
                    "POST",
                    "/deployments/d1/scans",
                    {
                        "day": 1,
                        "packages": [
                            {"ecosystem": "wren", "package": "app", "version": "1.0.0"},
                            {"ecosystem": "wren", "package": "libz", "version": "1.0.0"},
                        ],
                    },
                    token="s-tok",
                    idem_key="d-sc1",
                )
                assert st == 200
                st, _ = c.request(
                    "POST",
                    "/advisories",
                    {
                        "advisory_id": "D-A1",
                        "ecosystem": "wren",
                        "package": "libz",
                        "ranges": [{"introduced": None, "fixed": None}],
                        "severity": 50,
                        "likelihood": 100,
                        "day": 1,
                    },
                    token="f-tok",
                    idem_key="d-a1",
                )
                assert st == 201
                st, ex = c.request("GET", "/exposures", token="o-tok")
                assert st == 200 and ex["exposures"][0]["via"] == ["app"]
            finally:
                c.close()

            stop_server(proc, sig=signal.SIGKILL)
            proc, _ = start_server(
                app_dir, port, str(data_dir), cwd=app_dir, set_pythonpath=False
            )
            c = Client(port)
            try:
                st, ex2 = c.request("GET", "/exposures?as_of=1", token="o-tok")
                assert st == 200 and ex2["exposures"][0]["via"] == ["app"]
            finally:
                c.close()
            stderr = stop_server(proc)
            assert "Traceback" not in stderr
        finally:
            stop_server(proc)
        return boot_ms


def run_checks() -> None:
    t0 = time.monotonic()
    dash_fetches = test_group_a_dashboard_e2e()
    print(f"  A Stage-3 dashboard E2E ok ({dash_fetches} same-origin fetches, via/as_of/min_as_of_day/MAX_INT64/XSS)")
    test_group_b_full_lifecycle_e2e()
    print("  B full Stage-3 lifecycle E2E ok (live stage-2->stage-3, requires/via/plans/as_of, v3 transfer + SIGKILL)")
    test_group_c_planner_polish_regressions()
    print("  C1/C2 planner polish regressions ok (fix_by > MAX_INT64 + uncoupled 0-slot piggyback)")
    max_ms, fds_b, fds_a, n_acked = test_group_c_concurrency_rst_and_sigkill()
    print(
        f"  C3 50-in-flight concurrency + 60 RSTs + mid-workload SIGKILL ok "
        f"(max={max_ms:.1f}ms, FDs {fds_b}->{fds_a}, acked={n_acked}, integrity=ok)"
    )
    boot_ms = test_group_d_container_layout_and_docs()
    print(f"  D container-layout python3 -S boot & delivery docs ok (boot={boot_ms:.1f}ms < 1000ms)")
    dt = time.monotonic() - t0
    print(
        f"S3.4 CHECK PASSED in {dt:.1f}s: dashboard E2E ({dash_fetches} fetches), "
        f"live stage-2->stage-3 lifecycle + v3 + SIGKILL, planner polish (MAX_INT64 fix_by & 0-slot piggyback), "
        f"50-in-flight concurrency (max={max_ms:.1f}ms, FDs {fds_b}->{fds_a}, mid-workload SIGKILL acked={n_acked}), "
        f"container-layout boot={boot_ms:.1f}ms + Dockerfile/.dockerignore/RUN.md verified."
    )


if __name__ == "__main__":
    run_checks()

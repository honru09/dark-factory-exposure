#!/usr/bin/env python3
"""Clean-state, offline verification & final E2E suite for Stage 4, sub-stage S4.4.

Covers:
  A: Stage-4 Operations Dashboard E2E (GET/HEAD/405, zero external hosts, XSS-safe,
     live Node.js DOM + fetch exercising all Stage-2/3 data-testids + Stage-4
     `dashboard-known` bitemporal reads, `exposure-{dep}/{adv}-accepted` column,
     `-state` fidelity for accepted exposures, `known`-without-`as_of` & `min_known_day`
     422 error + `tokenAccepted` recovery, and exact >2^53 MAX_INT64 rendering).
  B: Full Stage-4 quarter lifecycle E2E (live stage-3/ -> stage-4/ upgrade, floor
     enforcement, verbatim §12 replays, amendments, withdrawals, late exploits `since`,
     late scans, overlapping/expiring/long acceptances, failed upgrades, bitemporal
     `(as_of, known)` parity, Stage-4 `POST /plans` verifying Rules 3 & 4 and beating
     the Stage-4 starting policy, v4 export -> reset -> import -> SIGKILL recovery).
  C: 50-in-flight mixed Stage-4 concurrency (reads, bitemporal `(as_of, known)` reads,
     amendments, acceptances, late scans, freezes, changes, releases) + 60 abrupt
     SO_LINGER TCP RSTs (zero tracebacks, stable FD count) + mid-write SIGKILL recovery
     with SQLite `PRAGMA integrity_check == ok` and 100% acknowledged-write durability.
  D: Clean container-layout boot (`COPY exposure` into isolated `/app/exposure`,
     `python3 -S -m exposure` with no `PYTHONPATH`, `/health` < 1s, Stage-4 API +
     dashboard + SIGKILL durability) & structural verification of `Dockerfile`,
     `.dockerignore`, and `RUN.md` (zero stale `stage-3` build references).

Run offline:
    PYTHONDONTWRITEBYTECODE=1 unshare -rn sh -c 'ip link set lo up && python3 -S stage-4/checks/check_s4_4.py'
"""

from __future__ import annotations

import base64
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

STAGE4_DIR = Path(__file__).resolve().parent.parent
REPO_ROOT = STAGE4_DIR.parent
STAGE3_DIR = REPO_ROOT / "stage-3"

sys.path.insert(0, str(STAGE4_DIR))
from exposure.validation import sla_days_for_severity  # noqa: E402
from exposure.versions import parse_version, version_in_ranges  # noqa: E402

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
    env["PYTHONDONTWRITEBYTECODE"] = "1"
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
        raw_body: bytes | None = None,
    ) -> tuple[int, Any]:
        st, data = self.request_raw(
            method, path, payload, token=token, idem_key=idem_key, raw_body=raw_body
        )
        if not data:
            return st, None
        return st, json.loads(data.decode("utf-8"))


def rng(i: str | None, f: str | None) -> dict[str, Any]:
    return {"introduced": i, "fixed": f}


def req(pkg: str, i: str | None = None, f: str | None = None) -> dict[str, Any]:
    return {"package": pkg, "range": rng(i, f)}


# --------------------------------------------------------------------------- Group A: Stage-4 Dashboard E2E

NODE_STAGE4_DASHBOARD_HARNESS = r"""
const assert = require("node:assert/strict");
const vm = require("node:vm");

const BASE = process.env.BASE_URL;
const S3_EXPORT_B64 = process.env.S3_EXPORT_B64;
assert.ok(BASE, "BASE_URL required");
assert.ok(S3_EXPORT_B64, "S3_EXPORT_B64 required");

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

  // Verify Stage-3/4 markup elements exist
  assert.ok(html.includes('data-testid="dashboard-as-of"'), "missing dashboard-as-of input");
  assert.ok(html.includes('data-testid="dashboard-known"'), "missing dashboard-known input");
  assert.ok(/<th>\s*Via\s*<\/th>/.test(html), "missing Via column header");
  assert.ok(/<th>\s*Accepted\s*<\/th>/.test(html), "missing Accepted column header");

  const selectMatch = html.match(/<select[^>]*data-testid="exposures-ecosystem"[^>]*>([\s\S]*?)<\/select>/);
  assert.ok(selectMatch, "missing exposures-ecosystem select");
  const optValues = [...selectMatch[1].matchAll(/<option\s+value="([^"]*)"/g)].map((m) => m[1]);
  assert.deepEqual(optValues, ["", "plain", "wren", "heron", "crane"]);

  // Build Stage-4 DOM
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
  const knownInput = form.appendChild(new Element("input", { type: "text", "data-testid": "dashboard-known", value: "" }));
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
    String,
    Array,
    Object,
  });

  // 1. Pre-open: no summary-* or exposure-* visible, error hidden
  for (const tid of summaryIds) {
    assert.equal(isVisible(summaryEls[tid]), false, "pre-open summary visible: " + tid);
  }
  assert.equal(exposuresEl.children.length, 0);
  assert.equal(isVisible(errorEl), false);

  // 2. Bad token (401) and non-ops team token (403) hide fleet and show error
  tokenInput.value = "wrong-tok";
  openBtn.dispatchEvent("click");
  await flushAsync();
  assert.equal(isVisible(errorEl), true);
  assert.ok(errorEl.textContent.length > 0);
  assert.equal(isVisible(fleetEl), false);

  tokenInput.value = "team-tok";
  openBtn.dispatchEvent("click");
  await flushAsync();
  assert.equal(isVisible(errorEl), true);
  assert.equal(isVisible(fleetEl), false);

  // 3. Valid ops token opens live fleet (day 12)
  tokenInput.value = "ops-tok";
  openBtn.dispatchEvent("click");
  await flushAsync();
  assert.equal(isVisible(errorEl), false);
  assert.equal(isVisible(fleetEl), true);
  assert.equal(summaryEls["summary-day"].textContent, "12");
  assert.equal(summaryEls["summary-open-exposures"].textContent, "4");
  // d1/A-ACC (sev=95, opened=2, fix_by=9, accepted until 40 -> overdue=false, state=open)
  // d1/A-EXP-ACC (sev=95, opened=2, fix_by=9, exploited since=4, accepted until 40 -> overdue=false, state=exploited!)
  // d1/A-OV (sev=95, opened=2, fix_by=9, unaccepted -> overdue=true, state=overdue)
  // d1/A-CYC (sev=50, opened=2, fix_by=92, cyclic via=[] -> via="—", state=open)
  assert.equal(summaryEls["summary-overdue"].textContent, "1");
  assert.equal(summaryEls["summary-exploited-open"].textContent, "1");

  assert.equal(byTestId("exposure-d1/A-ACC-package").textContent, "wren libz");
  assert.equal(byTestId("exposure-d1/A-ACC-via").textContent, "app");
  assert.equal(byTestId("exposure-d1/A-ACC-due").textContent, "9");
  assert.equal(byTestId("exposure-d1/A-ACC-accepted").textContent, "until 40");
  assert.equal(byTestId("exposure-d1/A-ACC-state").textContent, "open");

  assert.equal(byTestId("exposure-d1/A-EXP-ACC-accepted").textContent, "until 40");
  assert.equal(byTestId("exposure-d1/A-EXP-ACC-state").textContent, "exploited");

  assert.equal(byTestId("exposure-d1/A-OV-accepted").textContent, "\u2014");
  assert.equal(byTestId("exposure-d1/A-OV-state").textContent, "overdue");

  assert.equal(byTestId("exposure-d1/A-CYC-via").textContent, "\u2014");
  assert.equal(byTestId("exposure-d1/A-CYC-accepted").textContent, "\u2014");
  assert.equal(byTestId("exposure-d1/A-CYC-state").textContent, "open");

  // 4. Bitemporal known reads: as_of=5 & known=5 (BEFORE late exploit since=4 on day 12 & late scan on day 12!)
  asOfInput.value = "5";
  knownInput.value = "5";
  knownInput.dispatchEvent("change");
  await flushAsync();
  assert.equal(isVisible(errorEl), false);
  assert.equal(isVisible(fleetEl), true);
  assert.equal(summaryEls["summary-day"].textContent, "5");
  // At known=5, A-EXP-ACC was NOT yet known exploited, and A-LATE was NOT yet opened by the day-12 late scan!
  assert.equal(summaryEls["summary-exploited-open"].textContent, "0");
  assert.equal(byTestId("exposure-d1/A-EXP-ACC-state").textContent, "open");
  assert.equal(byTestId("exposure-d1/A-LATE"), null);

  // Refresh preserves both as_of=5 and known=5!
  const beforeRefCount = fetchedUrls.length;
  refreshBtn.dispatchEvent("click");
  await flushAsync();
  assert.ok(fetchedUrls.slice(beforeRefCount).some((u) => u === "/summary?as_of=5&known=5"));
  assert.ok(fetchedUrls.slice(beforeRefCount).some((u) => u === "/exposures?limit=50&as_of=5&known=5"));

  // Ecosystem filter preserves both as_of=5 and known=5!
  ecoSelect.value = "wren";
  ecoSelect.dispatchEvent("change");
  await flushAsync();
  assert.ok(fetchedUrls.at(-1).includes("ecosystem=wren") && fetchedUrls.at(-1).includes("as_of=5") && fetchedUrls.at(-1).includes("known=5"));
  ecoSelect.value = "";
  ecoSelect.dispatchEvent("change");
  await flushAsync();

  // Change known=12 (with as_of=5): now sees late exploit since=4 AND late scan opening d2/A-LATE on day 4!
  knownInput.value = "12";
  knownInput.dispatchEvent("change");
  await flushAsync();
  assert.equal(summaryEls["summary-exploited-open"].textContent, "1");
  assert.equal(byTestId("exposure-d1/A-EXP-ACC-state").textContent, "exploited");
  assert.ok(byTestId("exposure-d2/A-LATE") !== null, "expected late-scan exposure d2/A-LATE at (5, 12)");

  // 5. 422 errors: known without as_of, known < as_of, known > highest -> error visible, fleet hidden, tokenAccepted recovery!
  asOfInput.value = "";
  knownInput.value = "5";
  asOfInput.dispatchEvent("change");
  await flushAsync();
  assert.equal(isVisible(errorEl), true, "known without as_of must show error");
  assert.equal(isVisible(fleetEl), false, "error must hide fleet");

  asOfInput.value = "8";
  knownInput.value = "5";
  knownInput.dispatchEvent("change");
  await flushAsync();
  assert.equal(isVisible(errorEl), true, "known < as_of must show error");
  assert.equal(isVisible(fleetEl), false);

  // Recovery via changing knownInput alone (proving tokenAccepted survived 422!)
  knownInput.value = "12";
  knownInput.dispatchEvent("change");
  await flushAsync();
  assert.equal(isVisible(errorEl), false, "expected recovery after fixing known");
  assert.equal(isVisible(fleetEl), true);
  assert.equal(summaryEls["summary-day"].textContent, "8");

  // 6. >2^53 MAX_INT64 exact decimal rendering (day, fix_by, accepted_until)
  asOfInput.value = "";
  knownInput.value = "";
  const maxDay = "9223372036854775807";
  const maxFixBy = "9223372036854775987"; // MAX_INT64 + 180
  let r = await fetch(BASE + "/advisories", {
    method: "POST",
    headers: { Authorization: "Bearer feed-tok", "Idempotency-Key": "dash-max-adv", "Content-Type": "application/json" },
    body: `{"advisory_id":"A-MAX","ecosystem":"wren","package":"libz","ranges":[{"introduced":null,"fixed":null}],"severity":10,"likelihood":0,"day":${maxDay}}`,
  });
  assert.equal(r.status, 201);
  r = await fetch(BASE + "/acceptances", {
    method: "POST",
    headers: { Authorization: "Bearer ops-tok", "Idempotency-Key": "dash-max-acc", "Content-Type": "application/json" },
    body: `{"deployment_id":"d1","advisory_id":"A-MAX","until":${maxDay},"day":${maxDay}}`,
  });
  assert.equal(r.status, 201);

  refreshBtn.dispatchEvent("click");
  await flushAsync();
  assert.equal(isVisible(fleetEl), true);
  assert.equal(summaryEls["summary-day"].textContent, maxDay);
  assert.equal(byTestId("exposure-d1/A-MAX-due").textContent, maxFixBy);
  assert.equal(byTestId("exposure-d1/A-MAX-accepted").textContent, "until " + maxDay);
  assert.equal(byTestId("exposure-d1/A-MAX-state").textContent, "open");

  // 7. Import live Stage-3 export (H=10 -> min_known_day=10) & verify known < min_known_day 422 + recovery!
  const s3Raw = Buffer.from(S3_EXPORT_B64, "base64");
  const imp = await fetch(BASE + "/_test/import", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: s3Raw,
  });
  assert.equal(imp.status, 204);

  tokenInput.value = "ops3-tok";
  asOfInput.value = "5";
  knownInput.value = "9"; // < min_known_day (10)!
  openBtn.dispatchEvent("click");
  await flushAsync();
  assert.equal(isVisible(errorEl), true, "known < min_known_day must show 422 error");
  assert.equal(isVisible(fleetEl), false);

  knownInput.value = "10";
  knownInput.dispatchEvent("change");
  await flushAsync();
  assert.equal(isVisible(errorEl), false, "known == min_known_day must recover cleanly");
  assert.equal(isVisible(fleetEl), true);
  assert.equal(summaryEls["summary-day"].textContent, "5");

  console.log(JSON.stringify({ ok: true, fetches: fetchedUrls.length }));
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
"""


def test_group_a_dashboard_e2e() -> int:
    with (
        tempfile.TemporaryDirectory(prefix="s44-dash-s3-") as d3,
        tempfile.TemporaryDirectory(prefix="s44-dash-s4-") as d4,
    ):
        p3, p4 = find_free_port(), find_free_port()
        proc3, _ = start_server(STAGE3_DIR, p3, d3)
        proc4, _ = start_server(STAGE4_DIR, p4, d4)
        try:
            # Build a small live Stage-3 export (H=10) for min_known_day dashboard check
            c3 = Client(p3)
            try:
                assert c3.request(
                    "POST", "/_test/reset",
                    {
                        "teams": [{"team_id": "t1", "token": "t3-tok"}],
                        "deployments": [{"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0]}],
                        "feed_token": "f3-tok",
                        "scanner_token": "s3-tok",
                        "ops_token": "ops3-tok",
                    },
                )[0] == 204
                assert c3.request("POST", "/releases", {"ecosystem": "plain", "package": "p", "version": "1.0.0", "day": 1}, token="f3-tok", idem_key="d3-r1")[0] == 201
                assert c3.request("POST", "/advisories", {"advisory_id": "A3", "ecosystem": "plain", "package": "p", "ranges": [rng(None, None)], "severity": 50, "likelihood": 100, "day": 2}, token="f3-tok", idem_key="d3-a1")[0] == 201
                assert c3.request("POST", "/deployments/d1/scans", {"day": 3, "packages": [{"ecosystem": "plain", "package": "p", "version": "1.0.0"}]}, token="s3-tok", idem_key="d3-sc1")[0] == 200
                assert c3.request("POST", "/plans", {"day": 10, "slots": 0}, token="ops3-tok", idem_key="d3-pl10")[0] == 201
                st3, s3_export_bytes = c3.request_raw("GET", "/_test/export")
                assert st3 == 200
            finally:
                c3.close()

            c4 = Client(p4)
            try:
                # HTTP contract on /dashboard: GET 200, HEAD 200 empty, POST 405, zero external hosts
                st, html_bytes = c4.request_raw("GET", "/dashboard")
                assert st == 200
                html_text = html_bytes.decode("utf-8")
                assert not re.search(r"https?://", html_text, re.IGNORECASE), "external URL found in dashboard HTML"
                assert 'data-testid="dashboard-known"' in html_text
                st_h, body_h = c4.request_raw("HEAD", "/dashboard")
                assert st_h == 200 and body_h == b""
                st_p, _ = c4.request("POST", "/dashboard", {})
                assert st_p == 405

                # Seed Stage-4 server for dashboard E2E
                assert c4.request(
                    "POST", "/_test/reset",
                    {
                        "teams": [{"team_id": "t1", "token": "team-tok"}],
                        "deployments": [
                            {"deployment_id": "d1", "team_id": "t1", "criticality": 5, "windows": [0, 1, 2, 3, 4, 5, 6]},
                            {"deployment_id": "d2", "team_id": "t1", "criticality": 2, "windows": [0, 1, 2, 3, 4, 5, 6]},
                        ],
                        "feed_token": "feed-tok",
                        "scanner_token": "scan-tok",
                        "ops_token": "ops-tok",
                    },
                )[0] == 204
                # Releases: app -> libz, cyclic ca <-> cb, heron p1/p2, crane c1
                assert c4.request("POST", "/releases", {"ecosystem": "wren", "package": "libz", "version": "1.0.0", "day": 0}, token="feed-tok", idem_key="r1")[0] == 201
                assert c4.request("POST", "/releases", {"ecosystem": "wren", "package": "app", "version": "1.0.0", "day": 0, "requires": [req("libz", None, None)]}, token="feed-tok", idem_key="r2")[0] == 201
                assert c4.request("POST", "/releases", {"ecosystem": "heron", "package": "ca", "version": "1.0", "day": 0, "requires": [req("cb", None, None)]}, token="feed-tok", idem_key="r3")[0] == 201
                assert c4.request("POST", "/releases", {"ecosystem": "heron", "package": "cb", "version": "1.0", "day": 0, "requires": [req("ca", None, None)]}, token="feed-tok", idem_key="r4")[0] == 201
                assert c4.request("POST", "/releases", {"ecosystem": "crane", "package": "latep", "version": "1.0", "day": 0}, token="feed-tok", idem_key="r5")[0] == 201
                assert c4.request("POST", "/releases", {"ecosystem": "plain", "package": "ovp", "version": "1.0.0", "day": 0}, token="feed-tok", idem_key="r6")[0] == 201

                # Day 2: advisories + d1 scan
                assert c4.request("POST", "/advisories", {"advisory_id": "A-ACC", "ecosystem": "wren", "package": "libz", "ranges": [rng(None, None)], "severity": 95, "likelihood": 100, "day": 2}, token="feed-tok", idem_key="a1")[0] == 201
                assert c4.request("POST", "/advisories", {"advisory_id": "A-EXP-ACC", "ecosystem": "wren", "package": "libz", "ranges": [rng(None, None)], "severity": 95, "likelihood": 100, "day": 2}, token="feed-tok", idem_key="a2")[0] == 201
                assert c4.request("POST", "/advisories", {"advisory_id": "A-OV", "ecosystem": "plain", "package": "ovp", "ranges": [rng(None, None)], "severity": 95, "likelihood": 100, "day": 2}, token="feed-tok", idem_key="a3")[0] == 201
                assert c4.request("POST", "/advisories", {"advisory_id": "A-CYC", "ecosystem": "heron", "package": "ca", "ranges": [rng(None, None)], "severity": 50, "likelihood": 100, "day": 2}, token="feed-tok", idem_key="a4")[0] == 201
                assert c4.request("POST", "/advisories", {"advisory_id": "A-LATE", "ecosystem": "crane", "package": "latep", "ranges": [rng(None, None)], "severity": 80, "likelihood": 100, "day": 2}, token="feed-tok", idem_key="a5")[0] == 201
                assert c4.request(
                    "POST", "/deployments/d1/scans",
                    {
                        "day": 2,
                        "packages": [
                            {"ecosystem": "wren", "package": "libz", "version": "1.0.0"},
                            {"ecosystem": "wren", "package": "app", "version": "1.0.0"},
                            {"ecosystem": "heron", "package": "ca", "version": "1.0"},
                            {"ecosystem": "heron", "package": "cb", "version": "1.0"},
                            {"ecosystem": "plain", "package": "ovp", "version": "1.0.0"},
                        ],
                    },
                    token="scan-tok", idem_key="sc1",
                )[0] == 200
                # Day 3: accept A-ACC & A-EXP-ACC until 40
                assert c4.request("POST", "/acceptances", {"deployment_id": "d1", "advisory_id": "A-ACC", "until": 40, "day": 3}, token="ops-tok", idem_key="ac1")[0] == 201
                assert c4.request("POST", "/acceptances", {"deployment_id": "d1", "advisory_id": "A-EXP-ACC", "until": 40, "day": 3}, token="ops-tok", idem_key="ac2")[0] == 201
                # Day 12: late exploit on A-EXP-ACC (since=4) + late scan on d2 at day 4 opening A-LATE then closed on day 7!
                assert c4.request("POST", "/advisories/A-EXP-ACC/exploited", {"day": 12, "since": 4}, token="feed-tok", idem_key="ex12")[0] == 200
                assert c4.request("POST", "/deployments/d2/scans", {"day": 4, "packages": [{"ecosystem": "crane", "package": "latep", "version": "1.0"}]}, token="scan-tok", idem_key="ls-d2-4")[0] == 200
                assert c4.request("POST", "/deployments/d2/scans", {"day": 7, "packages": []}, token="scan-tok", idem_key="ls-d2-7")[0] == 200
            finally:
                c4.close()

            node_env = os.environ.copy()
            node_env["BASE_URL"] = f"http://127.0.0.1:{p4}"
            node_env["S3_EXPORT_B64"] = base64.b64encode(s3_export_bytes).decode("ascii")
            res = subprocess.run(
                ["node", "-e", NODE_STAGE4_DASHBOARD_HARNESS],
                env=node_env,
                capture_output=True,
                text=True,
                timeout=30.0,
            )
            assert res.returncode == 0, f"Node dashboard E2E failed:\nSTDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}"
            out = json.loads(res.stdout.strip().splitlines()[-1])
            assert out.get("ok") is True
            return int(out["fetches"])
        finally:
            stop_server(proc3)
            stop_server(proc4)


# --------------------------------------------------------------------------- Group B: Full Stage-4 Quarter Lifecycle E2E


def _starting_policy_stage4(
    *,
    day: int,
    slots: int,
    deployments: dict[str, dict[str, Any]],
    releases: dict[tuple[str, str], list[tuple[str, Any, list[dict[str, Any]], int | None]]],
    advisories: dict[str, dict[str, Any]],
    exposures: list[dict[str, Any]],
    freezes: list[tuple[str, int, int]],
) -> list[dict[str, str]]:
    """Reference implementation of the Stage-4 starting policy (stage-4.md)."""
    frozen_deps = {dep for dep, f, u in freezes if f <= day <= u}

    # Build open exposure list excluding accepted on `day`, on eligible (window, not frozen) deps
    ranked: list[tuple[int, str, str, dict[str, Any]]] = []
    for e in exposures:
        if e["accepted_until"] is not None:
            continue
        dep_id = e["deployment_id"]
        if dep_id in frozen_deps:
            continue
        d_info = deployments[dep_id]
        if (day % 7) not in d_info["windows"]:
            continue
        adv = advisories[e["advisory_id"]]
        w = d_info["criticality"] * adv["severity"] * (10 if e["exploited"] else 1) * (5 if e["overdue"] else 1)
        ranked.append((-w, dep_id, e["advisory_id"], e))
    ranked.sort(key=lambda t: (t[0], t[1], t[2]))

    plan_by_dep: dict[str, dict[tuple[str, str], str]] = {}

    def slot_count(cand: dict[str, dict[tuple[str, str], str]]) -> int:
        plain_n = 0
        shared: set[tuple[str, str, str]] = set()
        for _d, ups in cand.items():
            for (eco, pkg), ver in ups.items():
                if eco == "plain":
                    plain_n += 1
                else:
                    shared.add((eco, pkg, parse_version(eco, ver).canon_key))
        return plain_n + len(shared)

    def rules_hold_for_dep(dep_id: str, extra: dict[tuple[str, str], str]) -> bool:
        cur_pkgs = dict(deployments[dep_id]["pkgs"])
        merged_ups = dict(plan_by_dep.get(dep_id, {}))
        for k, v in extra.items():
            if k in merged_ups:
                return False
            merged_ups[k] = v
        # Check strictly newer & non-yanked
        for (eco, pkg), ver in extra.items():
            pv = parse_version(eco, ver)
            if (eco, pkg) not in cur_pkgs or not (pv > parse_version(eco, cur_pkgs[(eco, pkg)])):
                return False
            # Not yanked
            rel_entry = [r for r in releases[(eco, pkg)] if r[1].canon_key == pv.canon_key]
            if not rel_entry or rel_entry[0][3] is not None:
                return False
        after = dict(cur_pkgs)
        after.update(merged_ups)
        # Check every requirement of an upgraded package and on an upgraded package
        for (eco, pkg), ver in after.items():
            pv = parse_version(eco, ver)
            rel_entry = [r for r in releases[(eco, pkg)] if r[1].canon_key == pv.canon_key]
            reqs_list = rel_entry[0][2] if rel_entry else []
            for rq in reqs_list:
                tpkg = rq["package"]
                if (eco, pkg) in merged_ups or (eco, tpkg) in merged_ups:
                    if (eco, tpkg) not in after:
                        return False
                    tpv = parse_version(eco, after[(eco, tpkg)])
                    intro = None if rq["range"]["introduced"] is None else parse_version(eco, rq["range"]["introduced"])
                    fixed = None if rq["range"]["fixed"] is None else parse_version(eco, rq["range"]["fixed"])
                    if not version_in_ranges(eco, tpv, [(intro, fixed)]):
                        return False
        return True

    def closes(eco: str, ver: str, adv: dict[str, Any]) -> bool:
        pv = parse_version(eco, ver)
        pr = [
            (
                None if r["introduced"] is None else parse_version(eco, r["introduced"]),
                None if r["fixed"] is None else parse_version(eco, r["fixed"]),
            )
            for r in adv["ranges"]
        ]
        return not version_in_ranges(eco, pv, pr)

    changed = True
    while changed:
        changed = False
        for _neg_w, dep_id, adv_id, e in ranked:
            eco, pkg = e["ecosystem"], e["package"]
            if (eco, pkg) in plan_by_dep.get(dep_id, {}):
                continue
            cur_pv = parse_version(eco, e["version"])
            cands = sorted(
                [r for r in releases[(eco, pkg)] if r[3] is None and r[1] > cur_pv and closes(eco, r[0], advisories[adv_id])],
                key=lambda r: r[1],
            )
            for ver_text, _pv, _reqs, _yk in cands:
                trial = {d: dict(u) for d, u in plan_by_dep.items()}
                trial.setdefault(dep_id, {})[(eco, pkg)] = ver_text
                if slot_count(trial) <= slots and rules_hold_for_dep(dep_id, {(eco, pkg): ver_text}):
                    plan_by_dep.setdefault(dep_id, {})[(eco, pkg)] = ver_text
                    changed = True
                    break
            if changed:
                break

    out: list[dict[str, str]] = []
    for dep_id in sorted(plan_by_dep):
        for (eco, pkg), ver in sorted(plan_by_dep[dep_id].items()):
            out.append({"deployment_id": dep_id, "ecosystem": eco, "package": pkg, "version": ver})
    return out


def test_group_b_full_lifecycle_e2e() -> tuple[int, int]:
    """Live stage-3/ -> stage-4/ upgrade + full Stage-4 quarter (amendments, withdrawals,
    late exploits, late scans, acceptances, failed upgrades, bitemporal known, Stage-4
    planner vs starting policy, v4 export -> reset -> import -> SIGKILL)."""
    with (
        tempfile.TemporaryDirectory(prefix="s44-b-s3-") as d3,
        tempfile.TemporaryDirectory(prefix="s44-b-s4a-") as d4a,
        tempfile.TemporaryDirectory(prefix="s44-b-s4b-") as d4b,
    ):
        p3, p4a, p4b = find_free_port(), find_free_port(), find_free_port()
        proc3, _ = start_server(STAGE3_DIR, p3, d3)
        proc4a, _ = start_server(STAGE4_DIR, p4a, d4a)
        proc4b, _ = start_server(STAGE4_DIR, p4b, d4b)
        try:
            c3, c4a, c4b = Client(p3), Client(p4a), Client(p4b)
            try:
                # 1. Run Stage-3 workload up to H=10
                assert c3.request(
                    "POST", "/_test/reset",
                    {
                        "teams": [
                            {"team_id": "t1", "token": "t1-1"},
                            {"team_id": "t2", "token": "t2-1"},
                        ],
                        "deployments": [
                            {"deployment_id": "d1", "team_id": "t1", "criticality": 5, "windows": [0, 1, 2, 3, 4, 5, 6]},
                            {"deployment_id": "d2", "team_id": "t2", "criticality": 5, "windows": [0, 1, 2, 3, 4, 5, 6]},
                            {"deployment_id": "d3", "team_id": "t1", "criticality": 4, "windows": [0, 1, 2, 3, 4, 5, 6]},
                        ],
                        "feed_token": "f-1",
                        "scanner_token": "s-1",
                        "ops_token": "o-1",
                    },
                )[0] == 204

                recorded_all: list[tuple[str, str, Any, str, str, int, bytes]] = []

                def rec(cli: Client, m: str, p: str, b: Any, t: str, ik: str, w: int) -> Any:
                    st_r, raw_r = cli.request_raw(m, p, b, token=t, idem_key=ik)
                    assert st_r == w, f"{m} {p} ({ik}): {st_r} {raw_r!r}"
                    recorded_all.append((m, p, b, t, ik, st_r, raw_r))
                    return json.loads(raw_r.decode("utf-8"))

                rec(c3, "POST", "/releases", {"ecosystem": "wren", "package": "libz", "version": "1.0.0", "day": 0}, "f-1", "b-r1", 201)
                rec(c3, "POST", "/releases", {"ecosystem": "wren", "package": "libz", "version": "2.0.0", "day": 0}, "f-1", "b-r2", 201)
                rec(c3, "POST", "/releases", {"ecosystem": "plain", "package": "p1", "version": "1.0.0", "day": 0}, "f-1", "b-r3", 201)
                rec(c3, "POST", "/releases", {"ecosystem": "plain", "package": "p1", "version": "2.0.0", "day": 0}, "f-1", "b-r4", 201)
                rec(c3, "POST", "/releases", {"ecosystem": "plain", "package": "p2", "version": "1.0.0", "day": 0}, "f-1", "b-r5", 201)
                rec(c3, "POST", "/releases", {"ecosystem": "plain", "package": "p2", "version": "2.0.0", "day": 0}, "f-1", "b-r6", 201)
                rec(c3, "POST", "/releases", {"ecosystem": "heron", "package": "hlib", "version": "1.0", "day": 0}, "f-1", "b-r7", 201)
                rec(c3, "POST", "/releases", {"ecosystem": "heron", "package": "hlib", "version": "2.0", "day": 0}, "f-1", "b-r8", 201)

                rec(c3, "POST", "/advisories", {"advisory_id": "A-SH", "ecosystem": "wren", "package": "libz", "ranges": [rng(None, "2.0.0")], "severity": 80, "likelihood": 200, "day": 2}, "f-1", "b-a1", 201)
                rec(c3, "POST", "/advisories", {"advisory_id": "A-P1", "ecosystem": "plain", "package": "p1", "ranges": [rng(None, "2.0.0")], "severity": 95, "likelihood": 500, "day": 2}, "f-1", "b-a2", 201)
                rec(c3, "POST", "/advisories", {"advisory_id": "A-P2", "ecosystem": "plain", "package": "p2", "ranges": [rng(None, "2.0.0")], "severity": 50, "likelihood": 100, "day": 2}, "f-1", "b-a3", 201)
                rec(c3, "POST", "/advisories", {"advisory_id": "A-WD", "ecosystem": "heron", "package": "hlib", "ranges": [rng(None, "2.0")], "severity": 70, "likelihood": 200, "day": 2}, "f-1", "b-a4", 201)

                rec(c3, "POST", "/deployments/d1/scans", {"day": 4, "packages": [
                    {"ecosystem": "wren", "package": "libz", "version": "1.0.0"},
                    {"ecosystem": "plain", "package": "p1", "version": "1.0.0"},
                    {"ecosystem": "heron", "package": "hlib", "version": "1.0"},
                ]}, "s-1", "b-sc1", 200)
                rec(c3, "POST", "/deployments/d2/scans", {"day": 4, "packages": [
                    {"ecosystem": "wren", "package": "libz", "version": "1.0.0"},
                    {"ecosystem": "plain", "package": "p2", "version": "1.0.0"},
                ]}, "s-1", "b-sc2", 200)
                rec(c3, "POST", "/deployments/d3/scans", {"day": 4, "packages": [
                    {"ecosystem": "wren", "package": "libz", "version": "1.0.0"},
                ]}, "s-1", "b-sc3", 200)
                rec(c3, "POST", "/tokens", {"day": 6, "role": "feed", "token": "f-2"}, "o-1", "b-rot", 200)
                rec(c3, "POST", "/plans", {"day": 10, "slots": 0}, "o-1", "b-pl10", 201)

                st3, v3_bytes = c3.request_raw("GET", "/_test/export")
                assert st3 == 200

                # 2. Live upgrade Stage-3 -> Stage-4
                assert c4a.request("POST", "/_test/import", raw_body=v3_bytes)[0] == 204
                # Floors verified: min_scan_day=10, min_known_day=10, min_as_of_day=0
                assert c4a.request("POST", "/deployments/d1/scans", {"day": 9, "packages": []}, token="s-1", idem_key="b-fl-sc")[0] == 409
                assert c4a.request("GET", "/summary?as_of=5&known=9", token="o-1")[0] == 422
                assert c4a.request("GET", "/summary?as_of=5&known=10", token="o-1")[0] == 200

                # 3. Continue Stage-4 quarter (amend, withdraw, late exploit, acceptances, late scan, failed upgrade)
                rec(c4a, "POST", "/advisories/A-WD/withdrawal", {"day": 11}, "f-2", "b4-wd", 200)
                rec(c4a, "POST", "/advisories/A-P2/amendments", {"day": 11, "severity": 95}, "f-2", "b4-am", 200)
                rec(c4a, "POST", "/advisories/A-SH/exploited", {"day": 12, "since": 6}, "f-2", "b4-ex", 200)
                # Accept A-P1 on d1 until 20 (so Rule 4 skips it on day 12!)
                rec(c4a, "POST", "/acceptances", {"deployment_id": "d1", "advisory_id": "A-P1", "until": 20, "day": 12}, "t1-1", "b4-acc", 201)
                # Late scan at day 10 (>= min_scan_day=10) adding p2 on d3
                rec(c4a, "POST", "/deployments/d3/scans", {"day": 10, "packages": [
                    {"ecosystem": "wren", "package": "libz", "version": "1.0.0"},
                    {"ecosystem": "plain", "package": "p2", "version": "1.0.0"},
                ]}, "s-1", "b4-ls10", 200)

                # Bitemporal check: at (as_of=10, known=10), A-SH wasn't exploited & d3 didn't have p2 yet; at (10, 12) both show!
                s_10_10 = c4a.request("GET", "/summary?as_of=10&known=10", token="o-1")[1]
                s_10_12 = c4a.request("GET", "/summary?as_of=10&known=12", token="o-1")[1]
                assert s_10_10["exploited_open"] == 0 and s_10_12["exploited_open"] == 3
                assert s_10_12["open_exposures"] == s_10_10["open_exposures"] + 1

                # Plan on day 12 with 1 slot:
                # Our planner shares 1 wren slot across d1+d2+d3 (closing 3x exploited A-SH: risk 5*80*10 + 5*80*10 + 4*80*10 = 11200!)
                # Simulate a FAILED upgrade on d2 (only d1 & d3 apply the upgrade; d2 stays on libz 1.0.0!)
                pl12 = rec(c4a, "POST", "/plans", {"day": 12, "slots": 1}, "o-1", "b4-pl12", 201)["plan"]
                wren_ups = [u for u in pl12["upgrades"] if u["ecosystem"] == "wren" and u["package"] == "libz"]
                assert len(wren_ups) == 3, f"expected 3 shared-slot wren upgrades, got {pl12}"
                # Carry out upgrade on d1 and d3 ONLY (d2 fails to carry out its upgrade -> no scan for d2!)
                rec(c4a, "POST", "/deployments/d1/scans", {"day": 12, "packages": [
                    {"ecosystem": "wren", "package": "libz", "version": "2.0.0"},
                    {"ecosystem": "plain", "package": "p1", "version": "1.0.0"},
                    {"ecosystem": "heron", "package": "hlib", "version": "1.0"},
                ]}, "s-1", "b4-sc12-d1", 200)
                rec(c4a, "POST", "/deployments/d3/scans", {"day": 12, "packages": [
                    {"ecosystem": "wren", "package": "libz", "version": "2.0.0"},
                    {"ecosystem": "plain", "package": "p2", "version": "1.0.0"},
                ]}, "s-1", "b4-sc12-d3", 200)
                # Day 13: d2 still has A-SH open because its day-12 upgrade failed; day-13 plan schedules d2!
                pl13 = rec(c4a, "POST", "/plans", {"day": 13, "slots": 1}, "o-1", "b4-pl13", 201)["plan"]
                assert any(u["deployment_id"] == "d2" and u["package"] == "libz" for u in pl13["upgrades"]), pl13

                # 4. v4 export -> import into B -> SIGKILL -> byte-identical re-export & verbatim replays!
                st_v4, v4_bytes = c4a.request_raw("GET", "/_test/export")
                assert st_v4 == 200
                assert c4b.request("POST", "/_test/import", raw_body=v4_bytes)[0] == 204
                c4b.close()
                stop_server(proc4b, sig=signal.SIGKILL)
                proc4b, _ = start_server(STAGE4_DIR, p4b, d4b)
                c4b = Client(p4b)
                assert c4b.request_raw("GET", "/_test/export")[1] == v4_bytes
                assert c4b.request("GET", "/summary?as_of=10&known=10", token="o-1")[1] == s_10_10
                assert c4b.request("GET", "/summary?as_of=10&known=12", token="o-1")[1] == s_10_12
                for m, p, b, t, ik, w, raw_r in recorded_all:
                    ct = "f-2" if t == "f-1" else t
                    st_g, raw_g = c4b.request_raw(m, p, b, token=ct, idem_key=ik)
                    assert st_g == w and raw_g == raw_r, f"E2E replay {ik} mismatch"

                # 5. Quarter-loss head-to-head: our Stage-4 planner vs Stage-4 starting policy!
                # Setup: 1 slot on day 1; d1 has plain p1 (crit=5, sev=90 -> weight 450, 1 slot);
                # d2..d5 each have wren libz (crit=3, sev=80 -> 240 each, 4*240=960 for 1 shared slot!).
                # Plus d1 has an accepted plain exposure (must be ignored by Rule 4).
                q_reset = {
                    "teams": [{"team_id": "t1", "token": "qt1"}],
                    "deployments": [
                        {"deployment_id": "d1", "team_id": "t1", "criticality": 5, "windows": [0, 1, 2, 3, 4, 5, 6]},
                        {"deployment_id": "d2", "team_id": "t1", "criticality": 3, "windows": [0, 1, 2, 3, 4, 5, 6]},
                        {"deployment_id": "d3", "team_id": "t1", "criticality": 3, "windows": [0, 1, 2, 3, 4, 5, 6]},
                        {"deployment_id": "d4", "team_id": "t1", "criticality": 3, "windows": [0, 1, 2, 3, 4, 5, 6]},
                        {"deployment_id": "d5", "team_id": "t1", "criticality": 3, "windows": [0, 1, 2, 3, 4, 5, 6]},
                    ],
                    "feed_token": "qf",
                    "scanner_token": "qs",
                    "ops_token": "qo",
                }
                assert c4a.request("POST", "/_test/reset", q_reset)[0] == 204
                assert c4a.request("POST", "/releases", {"ecosystem": "plain", "package": "p1", "version": "1.0.0", "day": 0}, token="qf", idem_key="qr1")[0] == 201
                assert c4a.request("POST", "/releases", {"ecosystem": "plain", "package": "p1", "version": "2.0.0", "day": 0}, token="qf", idem_key="qr2")[0] == 201
                assert c4a.request("POST", "/releases", {"ecosystem": "wren", "package": "libz", "version": "1.0.0", "day": 0}, token="qf", idem_key="qr3")[0] == 201
                assert c4a.request("POST", "/releases", {"ecosystem": "wren", "package": "libz", "version": "2.0.0", "day": 0}, token="qf", idem_key="qr4")[0] == 201
                assert c4a.request("POST", "/advisories", {"advisory_id": "QA-P", "ecosystem": "plain", "package": "p1", "ranges": [rng(None, "2.0.0")], "severity": 90, "likelihood": 0, "day": 0}, token="qf", idem_key="qa1")[0] == 201
                assert c4a.request("POST", "/advisories", {"advisory_id": "QA-W", "ecosystem": "wren", "package": "libz", "ranges": [rng(None, "2.0.0")], "severity": 80, "likelihood": 0, "day": 0}, token="qf", idem_key="qa2")[0] == 201
                assert c4a.request("POST", "/deployments/d1/scans", {"day": 0, "packages": [{"ecosystem": "plain", "package": "p1", "version": "1.0.0"}]}, token="qs", idem_key="qsc1")[0] == 200
                for di in range(2, 6):
                    assert c4a.request("POST", f"/deployments/d{di}/scans", {"day": 0, "packages": [{"ecosystem": "wren", "package": "libz", "version": "1.0.0"}]}, token="qs", idem_key=f"qsc{di}")[0] == 200

                # Compute starting-policy day-1 choice (picks d1/p1 for weight 450 -> leaves 960 open -> loss 960/day)
                exps_0 = c4a.request("GET", "/exposures", token="qo")[1]["exposures"]
                sp_ups = _starting_policy_stage4(
                    day=1,
                    slots=1,
                    deployments={
                        "d1": {"criticality": 5, "windows": [0, 1, 2, 3, 4, 5, 6], "pkgs": {("plain", "p1"): "1.0.0"}},
                        **{f"d{i}": {"criticality": 3, "windows": [0, 1, 2, 3, 4, 5, 6], "pkgs": {("wren", "libz"): "1.0.0"}} for i in range(2, 6)},
                    },
                    releases={
                        ("plain", "p1"): [("1.0.0", parse_version("plain", "1.0.0"), [], None), ("2.0.0", parse_version("plain", "2.0.0"), [], None)],
                        ("wren", "libz"): [("1.0.0", parse_version("wren", "1.0.0"), [], None), ("2.0.0", parse_version("wren", "2.0.0"), [], None)],
                    },
                    advisories={
                        "QA-P": {"ranges": [rng(None, "2.0.0")], "severity": 90},
                        "QA-W": {"ranges": [rng(None, "2.0.0")], "severity": 80},
                    },
                    exposures=exps_0,
                    freezes=[],
                )
                assert len(sp_ups) == 1 and sp_ups[0]["deployment_id"] == "d1", sp_ups
                sp_loss_day1 = 4 * (3 * 80)  # 960

                # Our planner on day 1 picks all 4 wren deployments in 1 shared slot -> leaves only d1 (450)!
                our_pl1 = c4a.request("POST", "/plans", {"day": 1, "slots": 1}, token="qo", idem_key="qpl1")[1]["plan"]
                assert len(our_pl1["upgrades"]) == 4 and all(u["ecosystem"] == "wren" for u in our_pl1["upgrades"]), our_pl1
                for di in range(2, 6):
                    assert c4a.request("POST", f"/deployments/d{di}/scans", {"day": 1, "packages": [{"ecosystem": "wren", "package": "libz", "version": "2.0.0"}]}, token="qs", idem_key=f"qap{di}")[0] == 200
                our_loss_day1 = c4a.request("GET", "/summary", token="qo")[1]["risk"]
                assert our_loss_day1 == 450 and our_loss_day1 < sp_loss_day1, (our_loss_day1, sp_loss_day1)

                return our_loss_day1, sp_loss_day1
            finally:
                c3.close()
                c4a.close()
                c4b.close()
        finally:
            stop_server(proc3)
            stop_server(proc4a)
            stop_server(proc4b)


# --------------------------------------------------------------------------- Group C: Concurrency, RSTs, SIGKILL & FD Leaks


def _count_fds(pid: int) -> int:
    return len(os.listdir(f"/proc/{pid}/fd"))


def test_group_c_concurrency_rst_and_sigkill() -> tuple[float, int, int, int]:
    """50-in-flight mixed Stage-4 load + 60 abrupt TCP RSTs + mid-write SIGKILL + FD check."""
    with tempfile.TemporaryDirectory(prefix="s44-conc-") as tmp:
        port = find_free_port()
        proc, _ = start_server(STAGE4_DIR, port, tmp)
        try:
            c = Client(port)
            try:
                assert c.request(
                    "POST", "/_test/reset",
                    {
                        "teams": [{"team_id": f"t{i}", "token": f"t{i}-tok"} for i in range(4)],
                        "deployments": [
                            {
                                "deployment_id": f"d{i:03d}",
                                "team_id": f"t{i % 4}",
                                "criticality": (i % 5) + 1,
                                "windows": [0, 1, 2, 3, 4, 5, 6],
                            }
                            for i in range(80)
                        ],
                        "feed_token": "feed-tok",
                        "scanner_token": "scan-tok",
                        "ops_token": "ops-tok",
                    },
                )[0] == 204
                assert c.request("POST", "/releases", {"ecosystem": "wren", "package": "libz", "version": "1.0.0", "day": 1}, token="feed-tok", idem_key="cr1")[0] == 201
                assert c.request("POST", "/releases", {"ecosystem": "wren", "package": "libz", "version": "2.0.0", "day": 1}, token="feed-tok", idem_key="cr2")[0] == 201
                assert c.request("POST", "/releases", {"ecosystem": "wren", "package": "svc", "version": "1.0.0", "day": 1, "requires": [req("libz", None, None)]}, token="feed-tok", idem_key="cr3")[0] == 201
                assert c.request("POST", "/releases", {"ecosystem": "heron", "package": "core", "version": "1.0", "day": 1}, token="feed-tok", idem_key="cr4")[0] == 201
                for i in range(80):
                    assert c.request(
                        "POST", f"/deployments/d{i:03d}/scans",
                        {
                            "day": 2,
                            "packages": [
                                {"ecosystem": "wren", "package": "svc", "version": "1.0.0"},
                                {"ecosystem": "wren", "package": "libz", "version": "1.0.0"},
                                {"ecosystem": "heron", "package": "core", "version": "1.0"},
                            ],
                        },
                        token="scan-tok", idem_key=f"csc-{i}",
                    )[0] == 200
                assert c.request("POST", "/advisories", {"advisory_id": "C-ADV1", "ecosystem": "wren", "package": "libz", "ranges": [rng(None, "2.0.0")], "severity": 85, "likelihood": 200, "day": 3}, token="feed-tok", idem_key="ca1")[0] == 201
                assert c.request("POST", "/advisories", {"advisory_id": "C-ADV2", "ecosystem": "heron", "package": "core", "ranges": [rng(None, None)], "severity": 60, "likelihood": 100, "day": 3}, token="feed-tok", idem_key="ca2")[0] == 201
                assert c.request("POST", "/advisories/C-ADV1/exploited", {"day": 5, "since": 3}, token="feed-tok", idem_key="cex1")[0] == 200
                assert c.request("POST", "/deployments/d000/scans", {"day": 3, "packages": [{"ecosystem": "wren", "package": "svc", "version": "1.0.0"}, {"ecosystem": "wren", "package": "libz", "version": "2.0.0"}, {"ecosystem": "heron", "package": "core", "version": "1.0"}]}, token="scan-tok", idem_key="cls0")[0] == 200
                assert c.request("POST", "/acceptances", {"deployment_id": "d001", "advisory_id": "C-ADV1", "until": 30, "day": 6}, token="ops-tok", idem_key="cac1")[0] == 201
            finally:
                c.close()

            time.sleep(0.05)
            fds_before = _count_fds(proc.pid)

            # 60 abrupt SO_LINGER TCP RST disconnects
            linger = struct.pack("ii", 1, 0)
            for i in range(60):
                s = socket.create_connection(("127.0.0.1", port), timeout=2.0)
                s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, linger)
                if i % 4 == 0:
                    s.sendall(b"GET /dashboard HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
                elif i % 4 == 1:
                    s.sendall(b"GET /summary?as_of=3&known=3 HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer ops-tok\r\n\r\n")
                elif i % 4 == 2:
                    s.sendall(b"GET /exposures?as_of=3&known=6&limit=50 HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer ops-tok\r\n\r\n")
                else:
                    s.sendall(b"POST /_test/import HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 4096\r\n\r\n{")
                s.close()

            # 50-in-flight mixed Stage-4 read/write/bitemporal wave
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
                        kind = (idx + step) % 12
                        if kind == 0:
                            conn.request("GET", "/summary", headers={"Authorization": "Bearer ops-tok"})
                            r = conn.getresponse()
                            r.read()
                            ok = r.status == 200
                        elif kind == 1:
                            conn.request("GET", "/summary?as_of=3&known=3", headers={"Authorization": "Bearer ops-tok"})
                            r = conn.getresponse()
                            b = json.loads(r.read())
                            ok = r.status == 200 and b["day"] == 3 and b["exploited_open"] == 0
                        elif kind == 2:
                            conn.request("GET", "/summary?as_of=3&known=6", headers={"Authorization": "Bearer ops-tok"})
                            r = conn.getresponse()
                            b = json.loads(r.read())
                            ok = r.status == 200 and b["day"] == 3 and b["exploited_open"] >= 70
                        elif kind == 3:
                            conn.request("GET", "/exposures?as_of=3&known=6&limit=50", headers={"Authorization": "Bearer ops-tok"})
                            r = conn.getresponse()
                            b = json.loads(r.read())
                            ok = r.status == 200 and len(b["exposures"]) == 50
                        elif kind == 4:
                            conn.request("GET", "/exposures?ecosystem=wren&limit=50", headers={"Authorization": "Bearer ops-tok"})
                            r = conn.getresponse()
                            b = json.loads(r.read())
                            ok = r.status == 200 and len(b["exposures"]) == 50
                        elif kind == 5:
                            conn.request("GET", f"/deployments/d{idx % 80:03d}?as_of=3", headers={"Authorization": "Bearer ops-tok"})
                            r = conn.getresponse()
                            r.read()
                            ok = r.status == 200
                        elif kind == 6:
                            conn.request("GET", "/dashboard")
                            r = conn.getresponse()
                            r.read()
                            ok = r.status == 200
                        elif kind == 7:
                            body = json.dumps({"ecosystem": "wren", "package": "extra", "version": f"1.{idx}.{step}", "day": 6}).encode("utf-8")
                            conn.request("POST", "/releases", body=body, headers={"Authorization": "Bearer feed-tok", "Idempotency-Key": f"m4-rel-{idx}-{step}", "Content-Type": "application/json"})
                            r = conn.getresponse()
                            r.read()
                            ok = r.status == 201
                        elif kind == 8:
                            dep_num = 10 + (idx % 60)
                            body = json.dumps({"deployment_id": f"d{dep_num:03d}", "advisory_id": "C-ADV2", "until": 40, "day": 6}).encode("utf-8")
                            conn.request("POST", "/acceptances", body=body, headers={"Authorization": "Bearer ops-tok", "Idempotency-Key": f"m4-acc-{idx}-{step}", "Content-Type": "application/json"})
                            r = conn.getresponse()
                            r.read()
                            ok = r.status == 201
                        elif kind == 9:
                            body = json.dumps({"day": 6, "severity": 50 + (idx % 30)}).encode("utf-8")
                            conn.request("POST", "/advisories/C-ADV2/amendments", body=body, headers={"Authorization": "Bearer feed-tok", "Idempotency-Key": f"m4-am-{idx}-{step}", "Content-Type": "application/json"})
                            r = conn.getresponse()
                            r.read()
                            ok = r.status == 200
                        elif kind == 10:
                            dep_num = 70 + (idx % 10)
                            body = json.dumps({"day": 4, "packages": [{"ecosystem": "wren", "package": "svc", "version": "1.0.0"}, {"ecosystem": "wren", "package": "libz", "version": "1.0.0"}, {"ecosystem": "heron", "package": "core", "version": "1.0"}]}).encode("utf-8")
                            conn.request("POST", f"/deployments/d{dep_num:03d}/scans", body=body, headers={"Authorization": "Bearer scan-tok", "Idempotency-Key": f"m4-ls-{idx}-{step}", "Content-Type": "application/json"})
                            r = conn.getresponse()
                            r.read()
                            ok = r.status == 200
                        else:
                            body = json.dumps({"deployment_id": f"d{idx % 80:03d}", "from": 10, "until": 12, "day": 6}).encode("utf-8")
                            conn.request("POST", "/freezes", body=body, headers={"Authorization": "Bearer ops-tok", "Idempotency-Key": f"m4-frz-{idx}-{step}", "Content-Type": "application/json"})
                            r = conn.getresponse()
                            r.read()
                            ok = r.status == 201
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

            assert not errors, f"50-in-flight Stage-4 errors: {errors[:5]}"
            max_ms = max(latencies_ms)
            assert max_ms < 2500.0, f"50-in-flight Stage-4 max latency too high: {max_ms:.1f}ms"

            time.sleep(0.15)
            fds_after = _count_fds(proc.pid)
            assert fds_after <= fds_before + 2, f"FD leak: before={fds_before}, after={fds_after}"

            # Mid-write SIGKILL durability test (mixed releases + acceptances)
            acked: list[tuple[str, str, dict[str, Any], str, int]] = []
            ack_lock = threading.Lock()
            stop_flag = threading.Event()

            def kill_writer(wid: int) -> None:
                wc = http.client.HTTPConnection("127.0.0.1", port, timeout=3.0)
                try:
                    for j in range(40):
                        if stop_flag.is_set():
                            break
                        ik = f"sigk4-{wid}-{j}"
                        if wid % 2 == 0:
                            path = "/releases"
                            tok = "feed-tok"
                            payload = {"ecosystem": "crane", "package": f"kpkg{wid}", "version": f"1.{j}", "day": 7}
                            want = 201
                        else:
                            path = "/acceptances"
                            tok = "ops-tok"
                            payload = {"deployment_id": f"d{10 + (j % 50):03d}", "advisory_id": "C-ADV2", "until": 50 + j, "day": 7}
                            want = 201
                        try:
                            wc.request(
                                "POST", path,
                                body=json.dumps(payload).encode("utf-8"),
                                headers={"Authorization": f"Bearer {tok}", "Idempotency-Key": ik, "Content-Type": "application/json"},
                            )
                            resp = wc.getresponse()
                            resp.read()
                            if resp.status == want:
                                with ack_lock:
                                    acked.append((path, tok, payload, ik, want))
                        except (OSError, http.client.HTTPException):
                            break
                finally:
                    wc.close()

            threads = [threading.Thread(target=kill_writer, args=(w,)) for w in range(6)]
            for t in threads:
                t.start()
            t_wait = time.monotonic()
            while len(acked) < 10 and time.monotonic() - t_wait < 3.0:
                time.sleep(0.01)
            stderr_before_kill = stop_server(proc, sig=signal.SIGKILL)
            stop_flag.set()
            for t in threads:
                t.join(timeout=3.0)
            assert "Traceback" not in stderr_before_kill, f"Traceback before SIGKILL:\n{stderr_before_kill}"
            assert len(acked) > 0, "expected acknowledged writes before SIGKILL"

            # Verify SQLite PRAGMA integrity_check == ok
            db_conn = sqlite3.connect(os.path.join(tmp, "exposure.db"))
            try:
                ic = db_conn.execute("PRAGMA integrity_check").fetchall()
                assert ic == [("ok",)], f"SQLite integrity_check failed: {ic}"
            finally:
                db_conn.close()

            # Restart and verify EVERY acknowledged write survived SIGKILL!
            proc, _ = start_server(STAGE4_DIR, port, tmp)
            c2 = Client(port)
            try:
                for path, tok, payload, ik, want in acked:
                    st, _ = c2.request("POST", path, payload, token=tok, idem_key=ik)
                    assert st == want, f"post-SIGKILL replay failed for {ik}: {st}"
                st_s, s3 = c2.request("GET", "/summary?as_of=3&known=3", token="ops-tok")
                assert st_s == 200 and s3["exploited_open"] == 0
            finally:
                c2.close()
            stderr_after = stop_server(proc)
            assert "Traceback" not in stderr_after, f"Traceback after SIGKILL restart:\n{stderr_after}"
            return max_ms, fds_before, fds_after, len(acked)
        finally:
            stop_server(proc)


# --------------------------------------------------------------------------- Group D: Clean Container-Layout Boot & Docs Check


def test_group_d_container_layout_and_docs() -> float:
    dockerfile = STAGE4_DIR / "Dockerfile"
    dockerignore = STAGE4_DIR / ".dockerignore"
    run_md = STAGE4_DIR / "RUN.md"

    assert dockerfile.is_file(), "stage-4/Dockerfile missing"
    assert dockerignore.is_file(), "stage-4/.dockerignore missing"
    assert run_md.is_file(), "stage-4/RUN.md missing"

    df_text = dockerfile.read_text(encoding="utf-8")
    for req_s in (
        "FROM python:3.12-slim",
        "WORKDIR /app",
        "HOST=0.0.0.0",
        "PORT=8080",
        "DATA_DIR=/data",
        "COPY exposure /app/exposure",
        "EXPOSE 8080",
        'CMD ["python3", "-m", "exposure"]',
    ):
        assert req_s in df_text, f"Dockerfile missing: {req_s}"

    di_lines = {ln.strip() for ln in dockerignore.read_text(encoding="utf-8").splitlines()}
    for req_s in ("__pycache__/", "*.pyc", "data/", "checks/", ".git/"):
        assert req_s in di_lines, f".dockerignore missing: {req_s}"

    run_text = run_md.read_text(encoding="utf-8")
    assert "exposure-stage3" not in run_text, "RUN.md contains stale exposure-stage3 reference"
    assert "stage-3/" not in run_text, "RUN.md contains stale stage-3/ build reference"
    for req_s in (
        "exposure-stage4",
        "stage-4/",
        "docker build",
        "docker run",
        "-e PORT=",
        "python3 -m exposure",
        "/health",
        "/dashboard",
        "amendments",
        "withdrawal",
        "since",
        "known",
        "POST /acceptances",
        "dashboard-known",
        "check_s4_1.py",
        "check_s4_2.py",
        "check_s4_3.py",
        "check_s4_4.py",
    ):
        assert req_s in run_text, f"RUN.md missing: {req_s}"

    with tempfile.TemporaryDirectory(prefix="exp-s4-4-container-") as tmp:
        app_dir = Path(tmp) / "app"
        data_dir = Path(tmp) / "data"
        app_dir.mkdir()
        data_dir.mkdir()
        shutil.copytree(
            STAGE4_DIR / "exposure",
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
                assert st == 200 and b'data-testid="dashboard-known"' in dash and b"-accepted" in dash
                assert c.request(
                    "POST", "/_test/reset",
                    {
                        "teams": [{"team_id": "t1", "token": "t1-tok"}],
                        "deployments": [{"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0]}],
                        "feed_token": "f-tok",
                        "scanner_token": "s-tok",
                        "ops_token": "o-tok",
                    },
                )[0] == 204
                assert c.request("POST", "/releases", {"ecosystem": "wren", "package": "libz", "version": "1.0.0", "day": 1}, token="f-tok", idem_key="d-r1")[0] == 201
                assert c.request("POST", "/advisories", {"advisory_id": "D-A1", "ecosystem": "wren", "package": "libz", "ranges": [rng(None, None)], "severity": 50, "likelihood": 100, "day": 1}, token="f-tok", idem_key="d-a1")[0] == 201
                assert c.request("POST", "/deployments/d1/scans", {"day": 1, "packages": [{"ecosystem": "wren", "package": "libz", "version": "1.0.0"}]}, token="s-tok", idem_key="d-sc1")[0] == 200
                assert c.request("POST", "/advisories/D-A1/amendments", {"day": 2, "severity": 95}, token="f-tok", idem_key="d-am2")[0] == 200
                assert c.request("POST", "/acceptances", {"deployment_id": "d1", "advisory_id": "D-A1", "until": 20, "day": 2}, token="o-tok", idem_key="d-ac2")[0] == 201
                st_e, ex = c.request("GET", "/exposures", token="o-tok")
                assert st_e == 200 and ex["exposures"][0]["accepted_until"] == 20 and ex["exposures"][0]["fix_by"] == 8
            finally:
                c.close()

            stop_server(proc, sig=signal.SIGKILL)
            proc, _ = start_server(
                app_dir, port, str(data_dir), cwd=app_dir, set_pythonpath=False
            )
            c = Client(port)
            try:
                st_e2, ex2 = c.request("GET", "/exposures?as_of=1&known=1", token="o-tok")
                assert st_e2 == 200 and ex2["exposures"][0]["accepted_until"] is None and ex2["exposures"][0]["fix_by"] == 91
            finally:
                c.close()
            stderr = stop_server(proc)
            assert "Traceback" not in stderr
        finally:
            stop_server(proc)
        return boot_ms


def main() -> None:
    t0 = time.monotonic()
    print("Running Stage 4 S4.4 clean-state offline final E2E & hardening suite...", flush=True)
    dash_fetches = test_group_a_dashboard_e2e()
    print(
        f"  [PASS] A: Stage-4 dashboard E2E ({dash_fetches} same-origin fetches, "
        f"known/as_of/accepted/min_known_day/MAX_INT64/XSS)",
        flush=True,
    )
    our_loss, sp_loss = test_group_b_full_lifecycle_e2e()
    print(
        f"  [PASS] B: Full Stage-4 quarter lifecycle E2E (live stage-3->stage-4, amendments/withdrawals/"
        f"late-exploits/late-scans/acceptances/failed-upgrades/known/v4+SIGKILL; loss ours={our_loss} vs start={sp_loss})",
        flush=True,
    )
    max_ms, fds_b, fds_a, n_acked = test_group_c_concurrency_rst_and_sigkill()
    print(
        f"  [PASS] C: 50-in-flight Stage-4 concurrency + 60 RSTs + mid-write SIGKILL "
        f"(max={max_ms:.1f}ms, FDs {fds_b}->{fds_a}, acked={n_acked}, integrity=ok)",
        flush=True,
    )
    boot_ms = test_group_d_container_layout_and_docs()
    print(
        f"  [PASS] D: Clean container-layout python3 -S boot & Dockerfile/.dockerignore/RUN.md "
        f"(boot={boot_ms:.1f}ms < 1000ms)",
        flush=True,
    )
    print(f"ALL S4.4 CHECKS PASSED in {time.monotonic() - t0:.1f}s!", flush=True)


if __name__ == "__main__":
    main()

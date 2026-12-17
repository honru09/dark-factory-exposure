#!/usr/bin/env python3
"""Clean-state verification & final E2E suite for Stage 2, sub-stage S2.4."""

from __future__ import annotations

import http.client
import json
import os
import re
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

STAGE2_DIR = Path(__file__).resolve().parent.parent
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
        env["PYTHONPATH"] = str(STAGE2_DIR)
    else:
        env.pop("PYTHONPATH", None)
    cmd = [sys.executable]
    if use_minus_s:
        cmd.append("-S")
    cmd.extend(["-m", "exposure"])
    proc = subprocess.Popen(
        cmd,
        cwd=str(cwd if cwd is not None else STAGE2_DIR),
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


def stop_server(proc: subprocess.Popen[bytes], sig: int = signal.SIGTERM) -> str:
    if proc.poll() is None:
        proc.send_signal(sig)
        try:
            proc.wait(timeout=5.0)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5.0)
    stderr_text = ""
    if proc.stderr is not None:
        try:
            stderr_text = proc.stderr.read().decode("utf-8", errors="replace")
        except Exception:
            pass
    return stderr_text


class Client:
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
    ) -> tuple[int, Any]:
        headers: dict[str, str] = {}
        if token is not None:
            headers["Authorization"] = f"Bearer {token}"
        if idem_key is not None:
            headers["Idempotency-Key"] = idem_key
        body: bytes | None = None
        if payload is not None:
            headers["Content-Type"] = "application/json"
            body = json.dumps(payload).encode("utf-8")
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


NODE_DASHBOARD_HARNESS = r"""
const assert = require("node:assert/strict");
const vm = require("node:vm");

const BASE = process.env.BASE_URL;
assert.ok(BASE, "BASE_URL required");

// Minimal faithful DOM model for exercising the real embedded <script> from GET /dashboard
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
  // 1. Fetch live GET /dashboard HTML
  const dashResp = await fetch(BASE + "/dashboard");
  assert.equal(dashResp.status, 200);
  const ct = dashResp.headers.get("content-type") || "";
  assert.ok(ct.toLowerCase().includes("text/html"), "expected text/html, got " + ct);
  const html = await dashResp.text();

  // Verify embedded <script> exists and extract it verbatim
  const scriptMatches = [...html.matchAll(/<script>([\s\S]*?)<\/script>/g)];
  assert.equal(scriptMatches.length, 1, "expected exactly 1 inline <script>");
  const scriptSource = scriptMatches[0][1];

  // Parse the exact <option value="..."> elements inside exposures-ecosystem select
  const selectMatch = html.match(/<select[^>]*data-testid="exposures-ecosystem"[^>]*>([\s\S]*?)<\/select>/);
  assert.ok(selectMatch, "missing exposures-ecosystem select");
  const optValues = [...selectMatch[1].matchAll(/<option\s+value="([^"]*)"/g)].map((m) => m[1]);
  assert.deepEqual(optValues, ["", "plain", "wren", "heron", "crane"]);

  // Verify initial hidden flags in actual HTML markup
  assert.ok(/<div[^>]*data-testid="dashboard-error"[^>]*\bhidden\b/.test(html), "dashboard-error must start hidden");
  assert.ok(/<section[^>]*id="fleet-view"[^>]*\bhidden\b/.test(html), "fleet-view must start hidden");

  // Construct DOM mirroring the exact HTML structure
  const root = new Element("body");
  const form = root.appendChild(new Element("form", { id: "dashboard-form" }));
  const tokenInput = form.appendChild(new Element("input", { type: "text", "data-testid": "dashboard-token" }));
  const openBtn = form.appendChild(new Element("button", { type: "submit", "data-testid": "dashboard-open" }));
  const refreshBtn = form.appendChild(new Element("button", { type: "button", "data-testid": "dashboard-refresh" }));
  const ecoSelect = form.appendChild(new Element("select", { "data-testid": "exposures-ecosystem", value: "" }));
  for (const val of optValues) {
    ecoSelect.appendChild(new Element("option", { value: val }));
  }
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
      assert.ok(m, "unsupported selector in dashboard script: " + sel);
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

  function byTestId(tid) {
    return documentObj.querySelector(`[data-testid="${tid}"]`);
  }

  // Track every fetch call to verify zero external hosts!
  const fetchedUrls = [];
  async function trackedFetch(url, opts) {
    assert.equal(typeof url, "string");
    assert.ok(url.startsWith("/"), "dashboard must only fetch relative same-origin paths, got: " + url);
    fetchedUrls.push(url);
    return fetch(BASE + url, opts);
  }

  const sandbox = {
    document: documentObj,
    fetch: trackedFetch,
    encodeURIComponent,
    Promise,
    JSON,
    Array,
    String,
  };
  vm.runInNewContext(scriptSource, sandbox);

  // --- Phase 1: Initial load (before dashboard-open succeeds) ---
  assert.equal(isVisible(errorEl), false, "error must be hidden initially");
  for (const tid of summaryIds) {
    assert.equal(isVisible(summaryEls[tid]), false, tid + " must be hidden before open");
  }
  assert.equal(isVisible(exposuresEl), false, "exposures must be hidden before open");
  assert.equal(exposuresEl.children.length, 0);

  // Changing ecosystem before open must NOT reveal fleet or call fetch
  ecoSelect.value = "heron";
  ecoSelect.dispatchEvent("change");
  await flushAsync();
  assert.equal(isVisible(fleetEl), false, "changing ecosystem before open must not reveal fleet");
  assert.equal(fetchedUrls.length, 0);
  ecoSelect.value = "";

  // --- Phase 2: Empty / 401 / 403 tokens show dashboard-error & hide all fleet ---
  for (const badTok of ["", "wrong-token", "t1-tok", "feed-tok", "scan-tok"]) {
    tokenInput.value = badTok;
    openBtn.dispatchEvent("click");
    await flushAsync();
    assert.equal(isVisible(errorEl), true, `error must be visible for token=${badTok}`);
    assert.ok(errorEl.textContent.trim().length > 0, `error must have non-empty text for token=${badTok}`);
    for (const tid of summaryIds) {
      assert.equal(isVisible(summaryEls[tid]), false, `fleet ${tid} must be hidden on error`);
    }
    assert.equal(isVisible(exposuresEl), false, "exposures must be hidden on error");
    assert.equal(exposuresEl.children.length, 0, "exposures must be empty on error");
  }

  // --- Phase 3: Valid ops token shows exact summary + first 50 of 55 exposures ---
  tokenInput.value = "ops-tok";
  openBtn.dispatchEvent("click");
  await flushAsync();
  assert.equal(isVisible(errorEl), false, "error must be hidden after valid ops open");
  assert.equal(isVisible(fleetEl), true, "fleet must be visible after valid ops open");

  // Compare summary-* against live GET /summary (exact plain decimal integers!)
  const liveSum = await (await fetch(BASE + "/summary", { headers: { Authorization: "Bearer ops-tok" } })).json();
  assert.equal(summaryEls["summary-day"].textContent, String(liveSum.day));
  assert.equal(summaryEls["summary-open-exposures"].textContent, String(liveSum.open_exposures));
  assert.equal(summaryEls["summary-overdue"].textContent, String(liveSum.overdue));
  assert.equal(summaryEls["summary-exploited-open"].textContent, String(liveSum.exploited_open));
  assert.equal(summaryEls["summary-risk"].textContent, String(liveSum.risk));
  for (const tid of summaryIds) {
    assert.match(summaryEls[tid].textContent, /^\d+$/, tid + " must be plain decimal integer");
  }
  assert.equal(liveSum.open_exposures, 55, "expected 55 seeded exposures");

  // Direct children of [data-testid="exposures"] must be EXACTLY the first 50 in order
  const live50 = await (await fetch(BASE + "/exposures?limit=50", { headers: { Authorization: "Bearer ops-tok" } })).json();
  assert.equal(live50.exposures.length, 50);
  assert.equal(live50.has_more, true);
  assert.equal(exposuresEl.children.length, 50, "must render exactly 50 exposure rows");
  for (let i = 0; i < 50; i++) {
    const exp = live50.exposures[i];
    const key = `${exp.deployment_id}/${exp.advisory_id}`;
    const row = exposuresEl.children[i];
    assert.equal(row.getAttribute("data-testid"), `exposure-${key}`);
    assert.equal(byTestId(`exposure-${key}-package`).textContent, `${exp.ecosystem} ${exp.package}`);
    assert.equal(byTestId(`exposure-${key}-version`).textContent, exp.version);
    assert.equal(byTestId(`exposure-${key}-due`).textContent, String(exp.fix_by));
    const expectedState = exp.exploited ? "exploited" : (exp.overdue ? "overdue" : "open");
    assert.equal(byTestId(`exposure-${key}-state`).textContent, expectedState);
  }

  // --- Phase 4: Ecosystem filter changes (wren exploited+overdue -> "exploited", heron overdue, crane open) ---
  ecoSelect.value = "wren";
  ecoSelect.dispatchEvent("change");
  await flushAsync();
  assert.equal(exposuresEl.children.length, 1);
  assert.equal(byTestId("exposure-d00/A-WREN-package").textContent, "wren libz");
  assert.equal(byTestId("exposure-d00/A-WREN-version").textContent, "1.0.0-alpha+scan");
  assert.equal(byTestId("exposure-d00/A-WREN-state").textContent, "exploited");

  ecoSelect.value = "heron";
  ecoSelect.dispatchEvent("change");
  await flushAsync();
  assert.equal(exposuresEl.children.length, 2);
  assert.equal(byTestId("exposure-d00/A-HERON-1-package").textContent, "heron libz");
  assert.equal(byTestId("exposure-d00/A-HERON-1-state").textContent, "overdue");
  assert.equal(byTestId("exposure-d00/A-HERON-2-state").textContent, "open");

  ecoSelect.value = "crane";
  ecoSelect.dispatchEvent("change");
  await flushAsync();
  assert.equal(exposuresEl.children.length, 1);
  assert.equal(byTestId("exposure-d00/A-CRANE-package").textContent, "crane libz");
  assert.equal(byTestId("exposure-d00/A-CRANE-state").textContent, "open");

  // --- Phase 5: Close crane exposure via API, edit tokenInput WITHOUT clicking Open, click Refresh ---
  // Refresh MUST keep activeToken ("ops-tok") AND selected ecosystem ("crane"), yielding 0 direct children!
  const scanResp = await fetch(BASE + "/deployments/d00/scans", {
    method: "POST",
    headers: {
      Authorization: "Bearer scan-tok",
      "Idempotency-Key": "dash-close-crane",
      "Content-Type": "application/json",
    },
    body: JSON.stringify({
      day: 12,
      packages: [
        { ecosystem: "wren", package: "libz", version: "1.0.0-alpha+scan" },
        { ecosystem: "heron", package: "libz", version: "2.0" },
        { ecosystem: "plain", package: "libz", version: "1.0.0" },
      ],
    }),
  });
  assert.equal(scanResp.status, 200);

  tokenInput.value = "unsaved-edit-ignored-by-refresh";
  refreshBtn.dispatchEvent("click");
  await flushAsync();
  assert.equal(isVisible(errorEl), false, "refresh must keep active ops token");
  assert.equal(ecoSelect.value, "crane", "refresh must keep ecosystem filter");
  assert.equal(summaryEls["summary-open-exposures"].textContent, "54");
  assert.equal(exposuresEl.children.length, 0, "empty ecosystem must have 0 direct children in exposures");
  assert.equal(emptyNoteEl.hidden, false);

  // --- Phase 6: Exact > 2^53 - 1 (MAX_INT64) precision in JS summary-day and exposure-due ---
  const maxAdvResp = await fetch(BASE + "/advisories", {
    method: "POST",
    headers: {
      Authorization: "Bearer feed-tok",
      "Idempotency-Key": "dash-max64",
      "Content-Type": "application/json",
    },
    body: '{"advisory_id":"A-HERON-MAX","ecosystem":"heron","package":"libz","ranges":[{"introduced":null,"fixed":null}],"severity":10,"likelihood":0,"day":9223372036854775807}',
  });
  assert.equal(maxAdvResp.status, 201);

  ecoSelect.value = "heron";
  ecoSelect.dispatchEvent("change");
  await flushAsync();
  assert.equal(summaryEls["summary-day"].textContent, "9223372036854775807", "exact MAX_INT64 summary-day");
  assert.equal(byTestId("exposure-d00/A-HERON-MAX-due").textContent, "9223372036854775987", "exact MAX_INT64+180 due");
  assert.equal(byTestId("exposure-d00/A-HERON-MAX-state").textContent, "open");

  // --- Phase 7: Ops token invalidated (via reset) -> Refresh hides fleet & shows dashboard-error ---
  const resetResp = await fetch(BASE + "/_test/reset", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      teams: [],
      deployments: [],
      feed_token: "f2",
      scanner_token: "s2",
      ops_token: "ops-tok-new",
    }),
  });
  assert.equal(resetResp.status, 204);

  refreshBtn.dispatchEvent("click");
  await flushAsync();
  assert.equal(isVisible(errorEl), true, "invalidated ops token on refresh must show error");
  assert.equal(isVisible(fleetEl), false, "invalidated ops token on refresh must hide fleet");
  assert.equal(exposuresEl.children.length, 0, "exposures must be cleared on error");

  console.log("NODE_DASHBOARD_E2E_OK:" + fetchedUrls.length);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
"""


def test_dashboard_http_and_live_node() -> int:
    """Verify GET/HEAD/405 /dashboard HTTP contract, zero external hosts, and live Node.js embedded-JS E2E."""
    with tempfile.TemporaryDirectory(prefix="exp-s2-4-dash-") as tmpdir:
        port = find_free_port()
        proc, _ = start_server(port, tmpdir)
        try:
            # 1. HTTP contract: GET 200, HEAD 200, 405 keep-alive, zero external hosts
            raw = http.client.HTTPConnection("127.0.0.1", port, timeout=5.0)
            try:
                raw.request("GET", "/dashboard")
                r = raw.getresponse()
                html_bytes = r.read()
                assert r.status == 200
                ct = (r.getheader("Content-Type") or "").lower()
                assert "text/html" in ct and "utf-8" in ct, f"bad Content-Type: {ct}"
                html = html_bytes.decode("utf-8")

                # Zero external hosts / assets
                for forbidden_pat in ("http://", "https://", "<script src", "<link ", "<img ", "url("):
                    assert forbidden_pat not in html.lower(), f"dashboard must not contain {forbidden_pat!r}"

                raw.request("HEAD", "/dashboard")
                rh = raw.getresponse()
                hb = rh.read()
                assert rh.status == 200 and hb == b"" and int(rh.getheader("Content-Length") or "0") == len(html_bytes)

                for m in ("POST", "PUT", "DELETE", "PATCH", "OPTIONS"):
                    raw.request(
                        m,
                        "/dashboard",
                        body=b'{"x":1}' if m in ("POST", "PUT", "PATCH") else None,
                        headers={"Content-Type": "application/json"} if m in ("POST", "PUT", "PATCH") else {},
                    )
                    rm = raw.getresponse()
                    bm = json.loads(rm.read())
                    assert rm.status == 405 and bm["error"]["code"] == "method_not_allowed"
                    raw.request("GET", "/health")
                    hr = raw.getresponse()
                    assert hr.status == 200 and json.loads(hr.read()) == {"status": "ok"}
            finally:
                raw.close()

            # 2. Seed rich multi-ecosystem state with 55 open exposures covering all states
            cli = Client(port)
            try:
                deps = [
                    {"deployment_id": f"d{i:02d}", "team_id": "t1", "criticality": (i % 5) + 1, "windows": [0]}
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

                for eco, pkg, ver, k in (
                    ("plain", "libz", "1.0.0", "r-p"),
                    ("wren", "libz", "1.0.0-alpha", "r-w"),
                    ("heron", "libz", "2.0", "r-h"),
                    ("crane", "libz", "1.2~rc1", "r-c"),
                ):
                    st, _ = cli.request(
                        "POST",
                        "/releases",
                        {"ecosystem": eco, "package": pkg, "version": ver, "day": 1},
                        token="feed-tok",
                        idem_key=k,
                    )
                    assert st == 201

                # d00 runs all 4 ecosystems; d01..d50 run plain libz 1.0.0 -> 51 plain + 1 wren + 2 heron + 1 crane = 55 exposures!
                st, _ = cli.request(
                    "POST",
                    "/deployments/d00/scans",
                    {
                        "day": 1,
                        "packages": [
                            {"ecosystem": "plain", "package": "libz", "version": "1.0.0"},
                            {"ecosystem": "wren", "package": "libz", "version": "1.0.0-alpha+scan"},
                            {"ecosystem": "heron", "package": "libz", "version": "2.0"},
                            {"ecosystem": "crane", "package": "libz", "version": "1.2~rc1"},
                        ],
                    },
                    token="scan-tok",
                    idem_key="s-d00",
                )
                assert st == 200
                for i in range(1, 51):
                    st, _ = cli.request(
                        "POST",
                        f"/deployments/d{i:02d}/scans",
                        {"day": 1, "packages": [{"ecosystem": "plain", "package": "libz", "version": "1.0.0"}]},
                        token="scan-tok",
                        idem_key=f"s-d{i:02d}",
                    )
                    assert st == 200

                # Advisories on day 1:
                # A-WREN: sev=95 (fix_by=8), will be exploited on day 10 -> BOTH exploited AND overdue (must display "exploited"!)
                # A-HERON-1: sev=95 (fix_by=8), NOT exploited -> overdue on day 10 ("overdue")
                # A-HERON-2: sev=50 (fix_by=91), NOT exploited -> open on day 10 ("open")
                # A-CRANE: sev=50 (fix_by=91), NOT exploited -> open on day 10 ("open")
                # A-PLAIN: sev=50 (fix_by=91), opens 51 exposures on d00..d50 ("open")
                for aid, eco, sev, k in (
                    ("A-WREN", "wren", 95, "a-w"),
                    ("A-HERON-1", "heron", 95, "a-h1"),
                    ("A-HERON-2", "heron", 50, "a-h2"),
                    ("A-CRANE", "crane", 50, "a-c"),
                    ("A-PLAIN", "plain", 50, "a-p"),
                ):
                    st, _ = cli.request(
                        "POST",
                        "/advisories",
                        {
                            "advisory_id": aid,
                            "ecosystem": eco,
                            "package": "libz",
                            "ranges": [{"introduced": None, "fixed": None}],
                            "severity": sev,
                            "likelihood": 100,
                            "day": 1,
                        },
                        token="feed-tok",
                        idem_key=k,
                    )
                    assert st == 201

                # Advance highest_accepted_day to 10 by exploiting A-WREN (so fix_by=8 is overdue!)
                st, _ = cli.request(
                    "POST",
                    "/advisories/A-WREN/exploited",
                    {"day": 10},
                    token="feed-tok",
                    idem_key="exp-wren",
                )
                assert st == 200
            finally:
                cli.close()

            # 3. Run live Node.js embedded-script E2E harness against running HTTP server
            env = os.environ.copy()
            env["BASE_URL"] = f"http://127.0.0.1:{port}"
            res = subprocess.run(
                ["node", "-e", NODE_DASHBOARD_HARNESS],
                env=env,
                capture_output=True,
                text=True,
                timeout=30,
            )
            assert res.returncode == 0, (
                f"Node dashboard E2E failed (rc={res.returncode}):\nSTDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}"
            )
            m = re.search(r"NODE_DASHBOARD_E2E_OK:(\d+)", res.stdout)
            assert m, f"missing NODE_DASHBOARD_E2E_OK marker: {res.stdout}"
            return int(m.group(1))
        finally:
            stop_server(proc)


def _count_fds(pid: int) -> int:
    fd_dir = Path(f"/proc/{pid}/fd")
    if fd_dir.is_dir():
        return len(list(fd_dir.iterdir()))
    return -1


def test_concurrency_and_rst_disconnects() -> tuple[float, int, int]:
    """Verify 50-in-flight mixed Stage-2 concurrency (< 1s, 0 5xx) + 60 SO_LINGER RST disconnects (0 tracebacks, 0 FD leaks)."""
    with tempfile.TemporaryDirectory(prefix="exp-s2-4-conc-") as tmpdir:
        port = find_free_port()
        proc, _ = start_server(port, tmpdir)
        try:
            cli = Client(port)
            try:
                teams = [{"team_id": f"t{i}", "token": f"t{i}-tok"} for i in range(10)]
                deps = [
                    {"deployment_id": f"d{i:02d}", "team_id": f"t{i % 10}", "criticality": (i % 5) + 1, "windows": [0, 3]}
                    for i in range(40)
                ]
                st, _ = cli.request(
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
                for eco, pkg, ver, k in (
                    ("plain", "libz", "1.0.0", "cr1"),
                    ("wren", "libz", "1.0.0-alpha", "cr2"),
                    ("heron", "libz", "2.0", "cr3"),
                    ("crane", "libz", "1.2", "cr4"),
                ):
                    st, _ = cli.request(
                        "POST", "/releases", {"ecosystem": eco, "package": pkg, "version": ver, "day": 1}, token="feed-tok", idem_key=k
                    )
                    assert st == 201
                for i in range(40):
                    st, _ = cli.request(
                        "POST",
                        f"/deployments/d{i:02d}/scans",
                        {
                            "day": 1,
                            "packages": [
                                {"ecosystem": "wren", "package": "libz", "version": "1.0.0-alpha"},
                                {"ecosystem": "heron", "package": "libz", "version": "2.0"},
                            ],
                        },
                        token="scan-tok",
                        idem_key=f"cs-{i}",
                    )
                    assert st == 200
                st, _ = cli.request(
                    "POST",
                    "/advisories",
                    {
                        "advisory_id": "CA1",
                        "ecosystem": "wren",
                        "package": "libz",
                        "ranges": [{"introduced": None, "fixed": None}],
                        "severity": 80,
                        "likelihood": 300,
                        "day": 1,
                    },
                    token="feed-tok",
                    idem_key="ca1",
                )
                assert st == 201
            finally:
                cli.close()

            time.sleep(0.05)
            fds_before = _count_fds(proc.pid)

            # 60 abrupt SO_LINGER RST disconnects
            linger = struct.pack("ii", 1, 0)
            for i in range(60):
                s = socket.create_connection(("127.0.0.1", port), timeout=2.0)
                s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, linger)
                if i % 2 == 0:
                    s.sendall(b"GET /dashboard HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
                else:
                    s.sendall(b"POST /_test/import HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 4096\r\n\r\n{")
                s.close()

            # 50-in-flight mixed Stage-2 read/write wave
            n_workers = 50
            barrier = threading.Barrier(n_workers)
            latencies_ms: list[float] = []
            errors: list[str] = []
            lock = threading.Lock()

            def worker(idx: int) -> None:
                c = http.client.HTTPConnection("127.0.0.1", port, timeout=10.0)
                try:
                    barrier.wait(timeout=10.0)
                    for step in range(4):
                        t0 = time.monotonic()
                        kind = (idx + step) % 8
                        if kind == 0:
                            c.request("GET", "/summary", headers={"Authorization": "Bearer ops-tok"})
                            r = c.getresponse()
                            r.read()
                            ok = r.status == 200
                        elif kind == 1:
                            c.request("GET", "/exposures?ecosystem=wren&limit=50", headers={"Authorization": "Bearer ops-tok"})
                            r = c.getresponse()
                            r.read()
                            ok = r.status == 200
                        elif kind == 2:
                            c.request("GET", "/dashboard")
                            r = c.getresponse()
                            r.read()
                            ok = r.status == 200
                        elif kind == 3:
                            c.request("GET", "/_test/export")
                            r = c.getresponse()
                            r.read()
                            ok = r.status == 200
                        elif kind == 4:
                            body = json.dumps(
                                {"ecosystem": "crane", "package": "libz", "version": f"2.{idx}.{step}", "day": 2}
                            ).encode("utf-8")
                            c.request(
                                "POST",
                                "/releases",
                                body=body,
                                headers={
                                    "Authorization": "Bearer feed-tok",
                                    "Idempotency-Key": f"c-rel-{idx}-{step}",
                                    "Content-Type": "application/json",
                                },
                            )
                            r = c.getresponse()
                            r.read()
                            ok = r.status == 201
                        elif kind == 5:
                            body = json.dumps(
                                {"deployment_id": f"d{idx % 40:02d}", "from": 5, "until": 7, "day": 2}
                            ).encode("utf-8")
                            c.request(
                                "POST",
                                "/freezes",
                                body=body,
                                headers={
                                    "Authorization": "Bearer ops-tok",
                                    "Idempotency-Key": f"c-frz-{idx}-{step}",
                                    "Content-Type": "application/json",
                                },
                            )
                            r = c.getresponse()
                            r.read()
                            ok = r.status == 201
                        elif kind == 6:
                            body = json.dumps({"day": 2, "criticality": (idx % 5) + 1}).encode("utf-8")
                            c.request(
                                "POST",
                                f"/deployments/d{idx % 40:02d}/changes",
                                body=body,
                                headers={
                                    "Authorization": "Bearer ops-tok",
                                    "Idempotency-Key": f"c-chg-{idx}-{step}",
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
                        dt = (time.monotonic() - t0) * 1000.0
                        with lock:
                            latencies_ms.append(dt)
                            if not ok or r.status >= 500:
                                errors.append(f"worker {idx} step {step} kind {kind}: status={r.status}")
                except Exception as exc:
                    with lock:
                        errors.append(f"worker {idx} exception: {exc!r}")
                finally:
                    c.close()

            with ThreadPoolExecutor(max_workers=n_workers) as pool:
                list(pool.map(worker, range(n_workers)))

            assert not errors, f"50-in-flight concurrency errors: {errors[:5]}"
            max_ms = max(latencies_ms)
            assert max_ms < 1000.0, f"50-in-flight max latency {max_ms:.1f}ms >= 1000ms"

            time.sleep(0.15)
            fds_after = _count_fds(proc.pid)
            assert fds_after <= fds_before + 2, f"FD leak detected: before={fds_before}, after={fds_after}"

            stderr_text = stop_server(proc)
            assert "Traceback" not in stderr_text, f"Unexpected traceback in server stderr:\n{stderr_text}"
            return max_ms, fds_before, fds_after
        finally:
            stop_server(proc)


def test_container_layout_and_delivery_files() -> float:
    """Verify Dockerfile, .dockerignore, RUN.md structurally and boot clean container layout with python3 -S."""
    dockerfile = STAGE2_DIR / "Dockerfile"
    dockerignore = STAGE2_DIR / ".dockerignore"
    run_md = STAGE2_DIR / "RUN.md"

    assert dockerfile.is_file(), "stage-2/Dockerfile is missing"
    assert dockerignore.is_file(), "stage-2/.dockerignore is missing"
    assert run_md.is_file(), "stage-2/RUN.md is missing"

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
    for required in (
        "docker build",
        "docker run",
        "-e PORT=",
        "python3 -m exposure",
        "/health",
        "/dashboard",
        "check_s2_4.py",
    ):
        assert required in run_text, f"RUN.md missing required section/command: {required}"

    # Simulate exact container layout: COPY exposure -> /app/exposure, DATA_DIR=/data, python3 -S -m exposure
    with tempfile.TemporaryDirectory(prefix="exp-s2-4-container-") as tmp:
        app_dir = Path(tmp) / "app"
        data_dir = Path(tmp) / "data"
        app_dir.mkdir()
        data_dir.mkdir()
        shutil.copytree(
            STAGE2_DIR / "exposure",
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
                    {"ecosystem": "heron", "package": "libz", "version": "2.0", "day": 1},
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
                    {"ecosystem": "heron", "package": "libz", "version": "2.0", "day": 1},
                    token="f-tok",
                    idem_key="c-r1",
                )
                assert st == 201 and b["release"]["ecosystem"] == "heron"
            finally:
                cli.close()
        finally:
            stop_server(proc)
        return boot_ms


def run_checks() -> None:
    dash_fetches = test_dashboard_http_and_live_node()
    max_conc_ms, fds_before, fds_after = test_concurrency_and_rst_disconnects()
    boot_ms = test_container_layout_and_delivery_files()
    print(
        f"S2.4 CHECK PASSED: all assertions green "
        f"(GET/HEAD/405 /dashboard zero-external-hosts + live Node.js embedded-JS E2E [{dash_fetches} same-origin fetches, "
        f"all 14 data-testids, MAX_INT64 exact precision, 50-row cap, ecosystem filter, refresh & rotation], "
        f"50-in-flight concurrency max={max_conc_ms:.1f}ms < 1000ms + 60 RSTs [0 tracebacks, FDs {fds_before}->{fds_after}], "
        f"container-layout python3 -S boot={boot_ms:.1f}ms < 60000ms + Dockerfile/.dockerignore/RUN.md verified)."
    )


if __name__ == "__main__":
    run_checks()

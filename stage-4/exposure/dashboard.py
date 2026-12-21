"""Self-contained Operations Dashboard HTML page (GET /dashboard, zero external hosts)."""

from __future__ import annotations

DASHBOARD_HTML = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Exposure Operations Dashboard</title>
<style>
  [hidden] { display: none !important; }
  :root {
    --bg: #0f172a;
    --panel: #1e293b;
    --panel-alt: #0b1220;
    --border: #334155;
    --text: #e2e8f0;
    --muted: #94a3b8;
    --accent: #38bdf8;
    --accent-hover: #0ea5e9;
    --danger: #f87171;
    --danger-bg: #450a0a;
    --warn: #fbbf24;
    --ok: #34d399;
  }
  * { box-sizing: border-box; }
  body {
    margin: 0;
    padding: 24px;
    font-family: ui-sans-serif, system-ui, -apple-system, Segoe UI, Roboto, sans-serif;
    background: var(--bg);
    color: var(--text);
    line-height: 1.45;
  }
  .container {
    max-width: 1120px;
    margin: 0 auto;
  }
  header {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    margin-bottom: 20px;
    padding-bottom: 16px;
    border-bottom: 1px solid var(--border);
  }
  h1 {
    margin: 0;
    font-size: 1.35rem;
    font-weight: 600;
    letter-spacing: -0.01em;
  }
  .controls {
    display: flex;
    flex-wrap: wrap;
    gap: 10px;
    align-items: center;
    background: var(--panel);
    border: 1px solid var(--border);
    border-radius: 10px;
    padding: 14px;
    margin-bottom: 18px;
  }
  label {
    font-size: 0.85rem;
    color: var(--muted);
    display: flex;
    align-items: center;
    gap: 6px;
  }
  input[type="text"], select {
    background: var(--panel-alt);
    color: var(--text);
    border: 1px solid var(--border);
    border-radius: 6px;
    padding: 8px 10px;
    font-size: 0.9rem;
  }
  input[type="text"] {
    min-width: 240px;
    font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  }
  input[type="text"].as-of-input {
    min-width: 130px;
    width: 150px;
  }
  button {
    background: var(--accent);
    color: #082f49;
    border: none;
    border-radius: 6px;
    padding: 8px 14px;
    font-size: 0.9rem;
    font-weight: 600;
    cursor: pointer;
  }
  button:hover { background: var(--accent-hover); }
  button.secondary {
    background: transparent;
    color: var(--text);
    border: 1px solid var(--border);
  }
  button.secondary:hover {
    background: var(--panel-alt);
  }
  .error-box {
    background: var(--danger-bg);
    border: 1px solid var(--danger);
    color: #fecaca;
    border-radius: 8px;
    padding: 12px 14px;
    margin-bottom: 18px;
    font-size: 0.92rem;
  }
  .summary-grid {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(175px, 1fr));
    gap: 12px;
    margin-bottom: 20px;
  }
  .card {
    background: var(--panel);
    border: 1px solid var(--border);
    border-radius: 10px;
    padding: 14px 16px;
  }
  .card-label {
    font-size: 0.78rem;
    text-transform: uppercase;
    letter-spacing: 0.05em;
    color: var(--muted);
    margin-bottom: 6px;
  }
  .card-value {
    font-size: 1.5rem;
    font-weight: 700;
    font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
    word-break: break-all;
  }
  .table-wrap {
    background: var(--panel);
    border: 1px solid var(--border);
    border-radius: 10px;
    overflow-x: auto;
  }
  table {
    width: 100%;
    border-collapse: collapse;
    font-size: 0.9rem;
  }
  th, td {
    text-align: left;
    padding: 10px 14px;
    border-bottom: 1px solid var(--border);
  }
  th {
    font-size: 0.78rem;
    text-transform: uppercase;
    letter-spacing: 0.05em;
    color: var(--muted);
    background: var(--panel-alt);
  }
  tbody tr:last-child td { border-bottom: none; }
  .mono {
    font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  }
  .state-exploited { color: var(--danger); font-weight: 700; }
  .state-overdue { color: var(--warn); font-weight: 600; }
  .state-open { color: var(--ok); }
  .empty-note {
    padding: 16px;
    color: var(--muted);
    font-size: 0.9rem;
    margin: 0;
  }
</style>
</head>
<body>
  <div class="container">
    <header>
      <h1>Exposure Operations Dashboard</h1>
    </header>

    <form id="dashboard-form" class="controls" novalidate>
      <label>
        Ops token
        <input type="text" data-testid="dashboard-token" autocomplete="off" placeholder="Enter ops token">
      </label>
      <button type="submit" data-testid="dashboard-open">Open</button>
      <button type="button" class="secondary" data-testid="dashboard-refresh">Refresh</button>
      <label>
        Ecosystem
        <select data-testid="exposures-ecosystem">
          <option value="">All ecosystems</option>
          <option value="plain">plain</option>
          <option value="wren">wren</option>
          <option value="heron">heron</option>
          <option value="crane">crane</option>
        </select>
      </label>
      <label>
        As of day
        <input type="text" class="as-of-input" data-testid="dashboard-as-of" autocomplete="off" placeholder="Live (day)">
      </label>
      <label>
        Known day
        <input type="text" class="as-of-input" data-testid="dashboard-known" autocomplete="off" placeholder="Latest (day)">
      </label>
    </form>

    <div data-testid="dashboard-error" class="error-box" role="alert" hidden></div>

    <section id="fleet-view" hidden>
      <div class="summary-grid">
        <div class="card">
          <div class="card-label">Day</div>
          <div class="card-value" data-testid="summary-day"></div>
        </div>
        <div class="card">
          <div class="card-label">Open Exposures</div>
          <div class="card-value" data-testid="summary-open-exposures"></div>
        </div>
        <div class="card">
          <div class="card-label">Overdue</div>
          <div class="card-value" data-testid="summary-overdue"></div>
        </div>
        <div class="card">
          <div class="card-label">Exploited Open</div>
          <div class="card-value" data-testid="summary-exploited-open"></div>
        </div>
        <div class="card">
          <div class="card-label">Risk</div>
          <div class="card-value" data-testid="summary-risk"></div>
        </div>
      </div>

      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th>Exposure</th>
              <th>Package</th>
              <th>Version</th>
              <th>Via</th>
              <th>Due</th>
              <th>Accepted</th>
              <th>State</th>
            </tr>
          </thead>
          <tbody data-testid="exposures"></tbody>
        </table>
        <p id="exposures-empty-note" class="empty-note" hidden>No open exposures in the selected ecosystem.</p>
      </div>
    </section>
  </div>

<script>
(function () {
  "use strict";

  var formEl = document.getElementById("dashboard-form");
  var tokenInput = document.querySelector('[data-testid="dashboard-token"]');
  var openBtn = document.querySelector('[data-testid="dashboard-open"]');
  var refreshBtn = document.querySelector('[data-testid="dashboard-refresh"]');
  var ecoSelect = document.querySelector('[data-testid="exposures-ecosystem"]');
  var asOfInput = document.querySelector('[data-testid="dashboard-as-of"]');
  var knownInput = document.querySelector('[data-testid="dashboard-known"]');
  var errorEl = document.querySelector('[data-testid="dashboard-error"]');
  var fleetEl = document.getElementById("fleet-view");
  var summaryDayEl = document.querySelector('[data-testid="summary-day"]');
  var summaryOpenEl = document.querySelector('[data-testid="summary-open-exposures"]');
  var summaryOverdueEl = document.querySelector('[data-testid="summary-overdue"]');
  var summaryExploitedEl = document.querySelector('[data-testid="summary-exploited-open"]');
  var summaryRiskEl = document.querySelector('[data-testid="summary-risk"]');
  var exposuresEl = document.querySelector('[data-testid="exposures"]');
  var emptyNoteEl = document.getElementById("exposures-empty-note");

  var activeToken = "";
  var isFleetOpen = false;
  var tokenAccepted = false;
  var requestSeq = 0;

  function parseJsonExactInts(text) {
    // Preserve exact decimal integers beyond Number.MAX_SAFE_INTEGER (2^53 - 1).
    var safe = text.replace(
      /"(?:\\.|[^"\\])*"|(-?\d{16,})(?![0-9.eE])/g,
      function (match, bigIntToken) {
        return bigIntToken !== undefined ? '"' + bigIntToken + '"' : match;
      }
    );
    return JSON.parse(safe);
  }

  function clearFleet() {
    isFleetOpen = false;
    fleetEl.hidden = true;
    exposuresEl.textContent = "";
    summaryDayEl.textContent = "";
    summaryOpenEl.textContent = "";
    summaryOverdueEl.textContent = "";
    summaryExploitedEl.textContent = "";
    summaryRiskEl.textContent = "";
    emptyNoteEl.hidden = true;
  }

  function showError(message) {
    clearFleet();
    errorEl.textContent = message;
    errorEl.hidden = false;
  }

  function hideError() {
    errorEl.textContent = "";
    errorEl.hidden = true;
  }

  function renderFleet(summary, exposures) {
    hideError();
    summaryDayEl.textContent = String(summary.day);
    summaryOpenEl.textContent = String(summary.open_exposures);
    summaryOverdueEl.textContent = String(summary.overdue);
    summaryExploitedEl.textContent = String(summary.exploited_open);
    summaryRiskEl.textContent = String(summary.risk);

    exposuresEl.textContent = "";
    for (var i = 0; i < exposures.length; i++) {
      var exp = exposures[i];
      var key = exp.deployment_id + "/" + exp.advisory_id;
      var tr = document.createElement("tr");
      tr.setAttribute("data-testid", "exposure-" + key);

      var tdId = document.createElement("td");
      tdId.className = "mono";
      tdId.textContent = key;

      var tdPkg = document.createElement("td");
      tdPkg.className = "mono";
      tdPkg.setAttribute("data-testid", "exposure-" + key + "-package");
      tdPkg.textContent = exp.ecosystem + " " + exp.package;

      var tdVer = document.createElement("td");
      tdVer.className = "mono";
      tdVer.setAttribute("data-testid", "exposure-" + key + "-version");
      tdVer.textContent = exp.version;

      var tdVia = document.createElement("td");
      tdVia.className = "mono";
      tdVia.setAttribute("data-testid", "exposure-" + key + "-via");
      tdVia.textContent =
        Array.isArray(exp.via) && exp.via.length > 0 ? exp.via.join(", ") : "\u2014";

      var tdDue = document.createElement("td");
      tdDue.className = "mono";
      tdDue.setAttribute("data-testid", "exposure-" + key + "-due");
      tdDue.textContent = String(exp.fix_by);

      var tdAcc = document.createElement("td");
      tdAcc.className = "mono";
      tdAcc.setAttribute("data-testid", "exposure-" + key + "-accepted");
      tdAcc.textContent =
        exp.accepted_until !== null && exp.accepted_until !== undefined
          ? "until " + String(exp.accepted_until)
          : "\u2014";

      var stateText = exp.exploited ? "exploited" : (exp.overdue ? "overdue" : "open");
      var tdState = document.createElement("td");
      tdState.className = "state-" + stateText;
      tdState.setAttribute("data-testid", "exposure-" + key + "-state");
      tdState.textContent = stateText;

      tr.appendChild(tdId);
      tr.appendChild(tdPkg);
      tr.appendChild(tdVer);
      tr.appendChild(tdVia);
      tr.appendChild(tdDue);
      tr.appendChild(tdAcc);
      tr.appendChild(tdState);
      exposuresEl.appendChild(tr);
    }

    emptyNoteEl.hidden = exposures.length !== 0;
    fleetEl.hidden = false;
    isFleetOpen = true;
    tokenAccepted = true;
  }

  function extractApiError(text, fallback) {
    try {
      var parsed = JSON.parse(text);
      if (parsed && parsed.error && parsed.error.message) {
        return String(parsed.error.message);
      }
    } catch (_err) {}
    return fallback;
  }

  async function loadFleet(token) {
    var seq = ++requestSeq;
    if (!token) {
      tokenAccepted = false;
      showError("An ops token is required.");
      return;
    }

    var eco = ecoSelect.value || "";
    var asOfRaw = asOfInput ? String(asOfInput.value || "").trim() : "";
    var knownRaw = knownInput ? String(knownInput.value || "").trim() : "";
    var summaryParams = [];
    if (asOfRaw) {
      summaryParams.push("as_of=" + encodeURIComponent(asOfRaw));
    }
    if (knownRaw) {
      summaryParams.push("known=" + encodeURIComponent(knownRaw));
    }
    var summaryUrl = summaryParams.length > 0
      ? "/summary?" + summaryParams.join("&")
      : "/summary";

    var expParams = ["limit=50"];
    if (eco) {
      expParams.push("ecosystem=" + encodeURIComponent(eco));
    }
    if (asOfRaw) {
      expParams.push("as_of=" + encodeURIComponent(asOfRaw));
    }
    if (knownRaw) {
      expParams.push("known=" + encodeURIComponent(knownRaw));
    }
    var exposuresUrl = "/exposures?" + expParams.join("&");
    var headers = { Authorization: "Bearer " + token };

    try {
      var responses = await Promise.all([
        fetch(summaryUrl, { headers: headers }),
        fetch(exposuresUrl, { headers: headers })
      ]);
      if (seq !== requestSeq) {
        return;
      }
      var sumResp = responses[0];
      var expResp = responses[1];

      if (sumResp.status === 401 || expResp.status === 401) {
        tokenAccepted = false;
        showError("Authentication failed: invalid or unknown ops token.");
        return;
      }
      if (sumResp.status === 403 || expResp.status === 403) {
        tokenAccepted = false;
        showError("Access denied: an ops token is required to view the dashboard.");
        return;
      }
      if (sumResp.status === 422 || expResp.status === 422) {
        tokenAccepted = true;
        var errResp = sumResp.status === 422 ? sumResp : expResp;
        var errText = await errResp.text();
        if (seq !== requestSeq) {
          return;
        }
        showError(extractApiError(errText, "Invalid as_of or known day."));
        return;
      }
      if (!sumResp.ok || !expResp.ok) {
        showError("Failed to load fleet data (HTTP " + sumResp.status + "/" + expResp.status + ").");
        return;
      }

      var texts = await Promise.all([sumResp.text(), expResp.text()]);
      if (seq !== requestSeq) {
        return;
      }
      var summaryData = parseJsonExactInts(texts[0]);
      var exposuresData = parseJsonExactInts(texts[1]);
      var rows = Array.isArray(exposuresData.exposures)
        ? exposuresData.exposures.slice(0, 50)
        : [];
      renderFleet(summaryData, rows);
    } catch (err) {
      if (seq !== requestSeq) {
        return;
      }
      showError("Unable to reach the Exposure service.");
    }
  }

  function handleOpen() {
    activeToken = tokenInput.value;
    return loadFleet(activeToken);
  }

  formEl.addEventListener("submit", function (ev) {
    ev.preventDefault();
    handleOpen();
  });

  openBtn.addEventListener("click", function (ev) {
    ev.preventDefault();
    handleOpen();
  });

  refreshBtn.addEventListener("click", function () {
    if (!activeToken && !isFleetOpen) {
      return;
    }
    loadFleet(activeToken);
  });

  ecoSelect.addEventListener("change", function () {
    if (!isFleetOpen) {
      return;
    }
    loadFleet(activeToken);
  });

  if (asOfInput) {
    asOfInput.addEventListener("change", function () {
      if (!tokenAccepted && !isFleetOpen) {
        return;
      }
      loadFleet(activeToken);
    });
  }

  if (knownInput) {
    knownInput.addEventListener("change", function () {
      if (!tokenAccepted && !isFleetOpen) {
        return;
      }
      loadFleet(activeToken);
    });
  }
})();
</script>
</body>
</html>
"""

DASHBOARD_BYTES: bytes = DASHBOARD_HTML.encode("utf-8")

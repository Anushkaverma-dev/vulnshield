(function () {
  const root = document.getElementById("progress-root");
  const scanId = root.dataset.scanId;
  const POLL_MS = 1500;
  const FINAL_STATES = ["completed", "failed", "cancelled"];

  const el = {
    target: document.getElementById("scan-target"),
    badge: document.getElementById("status-badge"),
    current: document.getElementById("current-module"),
    bar: document.getElementById("progress-bar"),
    text: document.getElementById("progress-text"),
    error: document.getElementById("progress-error"),
    cancel: document.getElementById("cancel-btn"),
    summary: document.getElementById("summary"),
    score: document.getElementById("score"),
    scoreLabel: document.getElementById("score-label"),
    findingsEmpty: document.getElementById("findings-empty"),
    table: document.getElementById("findings-table"),
    body: document.getElementById("findings-body"),
  };

  const SEVERITY_ORDER = { Critical: 1, High: 2, Medium: 3, Low: 4, Informational: 5 };
  let timer = null;

  function scoreLabel(score) {
    if (score >= 90) return "Excellent";
    if (score >= 75) return "Good";
    if (score >= 50) return "Needs Improvement";
    if (score >= 25) return "Poor";
    return "Critical Risk";
  }

  function setBadge(status) {
    el.badge.textContent = status.charAt(0).toUpperCase() + status.slice(1);
    el.badge.className = "badge badge-" + status;
  }

  function renderFindings(findings) {
    el.body.textContent = "";
    if (!findings.length) {
      el.findingsEmpty.hidden = false;
      el.table.hidden = true;
      return;
    }
    el.findingsEmpty.hidden = true;
    el.table.hidden = false;

    findings
      .slice()
      .sort((a, b) => (SEVERITY_ORDER[a.severity] || 9) - (SEVERITY_ORDER[b.severity] || 9))
      .forEach((f) => {
        const tr = document.createElement("tr");

        const sev = document.createElement("td");
        const sevBadge = document.createElement("span");
        sevBadge.className = "sev sev-" + f.severity.toLowerCase();
        sevBadge.textContent = f.severity;
        sev.appendChild(sevBadge);

        const name = document.createElement("td");
        name.textContent = f.vuln_type;

        const endpoint = document.createElement("td");
        endpoint.className = "endpoint";
        endpoint.textContent = f.endpoint;

        const conf = document.createElement("td");
        conf.textContent = f.confidence;

        tr.append(sev, name, endpoint, conf);
        el.body.appendChild(tr);
      });
  }

  function render(data) {
    const scan = data.scan;
    const progress = data.progress;

    el.target.textContent = scan.target_url;
    setBadge(scan.status);

    const pct = progress ? progress.progress : 0;
    el.current.textContent = progress && progress.current_module
      ? progress.current_module
      : "Waiting for the scanner to start";
    el.bar.style.width = pct + "%";
    el.text.textContent = pct + "%";

    const isFinal = FINAL_STATES.includes(scan.status);
    el.cancel.disabled = isFinal;

    if (scan.status === "completed" && scan.security_score !== null) {
      el.summary.hidden = false;
      el.score.textContent = scan.security_score;
      el.scoreLabel.textContent = scoreLabel(scan.security_score);
    }

    renderFindings(data.findings || []);
    return isFinal;
  }

  async function poll() {
    try {
      const resp = await fetch("/api/scans/" + scanId, { headers: { Accept: "application/json" } });
      if (!resp.ok) throw new Error("Server returned " + resp.status);
      const data = await resp.json();
      const isFinal = render(data);
      el.error.hidden = true;
      if (isFinal) {
        clearInterval(timer);
        timer = null;
      }
    } catch (err) {
      el.error.hidden = false;
      el.error.textContent = "Lost contact with the scanner API. Retrying...";
    }
  }

  el.cancel.addEventListener("click", async () => {
    el.cancel.disabled = true;
    try {
      const resp = await fetch("/api/scans/" + scanId + "/cancel", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: "{}",
      });
      const data = await resp.json();
      if (!resp.ok) {
        el.error.hidden = false;
        el.error.textContent = data.error || "Cancel failed.";
      }
    } catch (err) {
      el.error.hidden = false;
      el.error.textContent = "Cancel request failed. Check that app.py is running.";
    }
    poll();
  });

  poll();
  timer = setInterval(poll, POLL_MS);
})();

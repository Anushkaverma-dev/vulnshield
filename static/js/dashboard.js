(function () {
  const SEVERITIES = ["Critical", "High", "Medium", "Low", "Informational"];
  const COLORS = ["#ef4444", "#f97316", "#eab308", "#22c55e", "#64748b"];

  function setText(id, value) {
    document.getElementById(id).textContent = value;
  }

  function renderRecent(scans) {
    const body = document.getElementById("recent-body");
    body.textContent = "";
    const table = document.getElementById("recent-table");
    const empty = document.getElementById("recent-empty");
    if (!scans.length) {
      table.hidden = true;
      empty.hidden = false;
      return;
    }
    empty.hidden = true;
    table.hidden = false;

    scans.forEach((s) => {
      const tr = document.createElement("tr");

      const id = document.createElement("td");
      const link = document.createElement("a");
      link.href = "/scan/" + Number(s.id);
      link.textContent = "#" + s.id;
      id.appendChild(link);

      const target = document.createElement("td");
      target.className = "endpoint";
      target.textContent = s.target_url;

      const status = document.createElement("td");
      status.textContent = s.status;

      const score = document.createElement("td");
      score.textContent = s.security_score === null ? "-" : s.security_score;

      const created = document.createElement("td");
      created.textContent = s.created_at;

      tr.append(id, target, status, score, created);
      body.appendChild(tr);
    });
  }

  function renderChart(counts, total) {
    const empty = document.getElementById("chart-empty");
    const canvas = document.getElementById("severity-chart");
    if (total === 0) {
      empty.hidden = false;
      canvas.hidden = true;
      return;
    }
    new Chart(canvas, {
      type: "bar",
      data: {
        labels: SEVERITIES,
        datasets: [{
          label: "Findings",
          data: SEVERITIES.map((s) => counts[s]),
          backgroundColor: COLORS,
          borderRadius: 6,
        }],
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        plugins: { legend: { display: false } },
        scales: {
          y: { beginAtZero: true, ticks: { precision: 0, color: "#8b9bb8" }, grid: { color: "#1f2d4d" } },
          x: { ticks: { color: "#8b9bb8" }, grid: { display: false } },
        },
      },
    });
  }

  async function load() {
    try {
      const resp = await fetch("/api/stats", { headers: { Accept: "application/json" } });
      if (!resp.ok) throw new Error("Server returned " + resp.status);
      const data = await resp.json();

      setText("kpi-total", data.total_scans);
      setText("kpi-completed", data.completed_scans);
      setText("kpi-score", data.average_score === null ? "-" : data.average_score);
      setText("kpi-findings", data.total_findings);

      SEVERITIES.forEach((s) => {
        setText("count-" + s.toLowerCase(), data.findings_by_severity[s] || 0);
      });

      renderChart(data.findings_by_severity, data.total_findings);
      renderRecent(data.recent_scans || []);
    } catch (err) {
      document.getElementById("chart-empty").hidden = false;
      document.getElementById("chart-empty").textContent =
        "Could not load statistics. Check that app.py is running.";
    }
  }

  load();
})();

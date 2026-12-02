(function () {
  const body = document.getElementById("reports-body");
  const table = document.getElementById("reports-table");
  const empty = document.getElementById("reports-empty");
  const errBox = document.getElementById("reports-error");

  function cell(text) {
    const td = document.createElement("td");
    td.textContent = text;
    return td;
  }

  function link(href, label) {
    const a = document.createElement("a");
    a.href = href;
    a.className = "result-link";
    a.style.marginRight = "14px";
    a.textContent = label;
    return a;
  }

  async function load() {
    try {
      const resp = await fetch("/api/scans?limit=100", { headers: { Accept: "application/json" } });
      if (!resp.ok) throw new Error("Server returned " + resp.status);
      const data = await resp.json();
      const scans = data.scans || [];
      if (!scans.length) {
        empty.hidden = false;
        return;
      }

      scans.forEach((s) => {
        const tr = document.createElement("tr");

        const id = document.createElement("td");
        id.appendChild(link("/scan/" + Number(s.id), "#" + s.id));

        const target = cell(s.target_url);
        target.className = "endpoint";

        const exp = document.createElement("td");
        if (s.status === "completed" || s.status === "cancelled") {
          exp.appendChild(link("/api/scans/" + Number(s.id) + "/report.pdf", "PDF"));
          exp.appendChild(link("/api/scans/" + Number(s.id) + "/export.csv", "CSV"));
        } else {
          exp.textContent = "Available when finished";
          exp.className = "muted";
        }

        tr.append(
          id,
          target,
          cell(s.status),
          cell(s.security_score === null ? "-" : s.security_score),
          cell(s.created_at),
          exp
        );
        body.appendChild(tr);
      });
      table.hidden = false;
    } catch (err) {
      errBox.hidden = false;
      errBox.textContent = "Could not load scans. Check that app.py is running.";
    }
  }

  load();
})();

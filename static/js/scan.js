const MODULES = [
  { key: "sqli", label: "SQL Injection" },
  { key: "xss", label: "Cross-Site Scripting (XSS)" },
  { key: "csrf", label: "CSRF Vulnerability" },
  { key: "directory", label: "Directory / File Exposure" },
  { key: "headers", label: "Security Headers Analysis" },
  { key: "additional", label: "Additional Security Checks" },
];

const form = document.getElementById("scan-form");
const urlInput = document.getElementById("target-url");
const urlError = document.getElementById("url-error");
const moduleList = document.getElementById("module-list");
const selectAll = document.getElementById("select-all");
const startBtn = document.getElementById("start-btn");
const result = document.getElementById("scan-result");

function renderModules() {
  MODULES.forEach((m) => {
    const label = document.createElement("label");
    label.className = "module-item";
    const box = document.createElement("input");
    box.type = "checkbox";
    box.value = m.key;
    box.checked = true;
    box.className = "module-box";
    label.appendChild(box);
    label.appendChild(document.createTextNode(" " + m.label));
    moduleList.appendChild(label);
  });
}

function selectedModules() {
  return [...document.querySelectorAll(".module-box")]
    .filter((b) => b.checked)
    .map((b) => b.value);
}

selectAll.addEventListener("change", () => {
  document.querySelectorAll(".module-box").forEach((b) => (b.checked = selectAll.checked));
});

moduleList.addEventListener("change", () => {
  const boxes = [...document.querySelectorAll(".module-box")];
  selectAll.checked = boxes.every((b) => b.checked);
});

function validateUrl(value) {
  try {
    const u = new URL(value);
    if (u.protocol !== "http:" && u.protocol !== "https:") return "Only http and https URLs are allowed.";
    if (!u.hostname) return "The URL must include a hostname.";
    return "";
  } catch {
    return "Enter a full URL, for example https://example.com/";
  }
}

function showResult(kind, text, linkHref) {
  result.hidden = false;
  result.className = "panel result " + kind;
  result.textContent = text;
  if (linkHref) {
    const a = document.createElement("a");
    a.href = linkHref;
    a.textContent = " Open progress view";
    a.className = "result-link";
    result.appendChild(a);
  }
}

form.addEventListener("submit", async (event) => {
  event.preventDefault();
  result.hidden = true;

  const target = urlInput.value.trim();
  const problem = validateUrl(target);
  urlError.hidden = !problem;
  urlError.textContent = problem;
  if (problem) return;

  const modules = selectedModules();
  if (modules.length === 0) {
    showResult("error", "Select at least one scanner module.");
    return;
  }

  startBtn.disabled = true;
  startBtn.textContent = "Starting...";
  try {
    const resp = await fetch("/api/scans", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ target_url: target, modules }),
    });
    const data = await resp.json();
    if (!resp.ok) {
      showResult("error", data.error || "The scan could not be started.");
    } else {
      showResult("success", `Scan #${data.id} started.`, `/scan/${data.id}`);
    }
  } catch (err) {
    showResult("error", "Cannot reach the scanner API. Check that app.py is running.");
  } finally {
    startBtn.disabled = false;
    startBtn.textContent = "Scan Now";
  }
});

renderModules();

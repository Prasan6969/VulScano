const summaryIds = {
  total_scans: "total-scans",
  running_scans: "running-scans",
  completed_scans: "completed-scans",
  critical_vulnerabilities: "critical-vulns",
  reports_generated: "reports-generated"
};

function setSummary(summary) {
  for (const [key, value] of Object.entries(summaryIds)) {
    const el = document.getElementById(value);
    if (el) {
      el.textContent = String(summary[key] ?? 0);
    }
  }
}

function setRecentActivity(items) {
  const list = document.getElementById("recent-activity");
  list.innerHTML = "";

  if (!items || items.length === 0) {
    const empty = document.createElement("li");
    empty.textContent = "No recent activity yet.";
    list.appendChild(empty);
    return;
  }

  items.forEach((item) => {
    const li = document.createElement("li");
    const timestamp = new Date(item.created_at).toLocaleString();
    li.innerHTML = `<span>${item.action}</span><small>${timestamp}</small>`;
    list.appendChild(li);
  });
}

function setSeverityChart(severity) {
  const chart = document.getElementById("severity-chart");
  chart.innerHTML = "";

  const maxVal = Math.max(severity.critical || 0, severity.high || 0, severity.medium || 0, severity.low || 0, 1);
  const rows = [
    { label: "Critical", value: severity.critical || 0, className: "sev-critical" },
    { label: "High", value: severity.high || 0, className: "sev-high" },
    { label: "Medium", value: severity.medium || 0, className: "sev-medium" },
    { label: "Low", value: severity.low || 0, className: "sev-low" }
  ];

  rows.forEach((row) => {
    const wrap = document.createElement("div");
    wrap.className = "severity-row";

    const label = document.createElement("span");
    label.className = "sev-label";
    label.textContent = row.label;

    const bar = document.createElement("div");
    bar.className = "sev-bar";

    const fill = document.createElement("div");
    fill.className = `sev-fill ${row.className}`;
    fill.style.width = `${(row.value / maxVal) * 100}%`;

    const val = document.createElement("strong");
    val.className = "sev-value";
    val.textContent = String(row.value);

    bar.appendChild(fill);
    wrap.appendChild(label);
    wrap.appendChild(bar);
    wrap.appendChild(val);
    chart.appendChild(wrap);
  });
}

async function loadDashboardData() {
  const response = await apiRequest("/api/dashboard/overview", { method: "GET" });
  const data = await parseJsonSafe(response);

  if (!response.ok) {
    throw new Error(data.message || "Failed to load dashboard data");
  }

  setSummary(data.summary || {});
  setRecentActivity(data.recent_activity || []);
  setSeverityChart(data.severity || {});
}

(async () => {
  const user = await ensureAuthenticated();
  if (!user) {
    return;
  }

  if (!roleAllowed(user.role, ["client_user", "technical_user", "admin"])) {
    window.location.href = "login.html";
    return;
  }

  document.getElementById("dashboard-user").textContent = `Welcome ${user.full_name}. This is your central dashboard.`;
  if (user.role === "client_user") {
    document.getElementById("role-note").textContent = "Output mode: Non-Technical. Scan results and reports are presented in clear plain language.";
  } else if (user.role === "technical_user") {
    document.getElementById("role-note").textContent = "Output mode: Technical. Scan results and reports include deep technical detail.";
  } else {
    document.getElementById("role-note").textContent = "Output mode: Admin. You can access full controls and auditing.";
  }

  document.getElementById("new-scan-btn").addEventListener("click", () => {
    alert("New scan flow can be connected to your /api/scan endpoint.");
  });

  document.getElementById("new-scan-nav").addEventListener("click", (event) => {
    event.preventDefault();
    document.getElementById("new-scan-btn").click();
  });

  document.getElementById("profile-menu").addEventListener("click", async () => {
    alert(`Profile: ${user.full_name}\nRole: ${user.role}\nEmail: ${user.email}`);
  });

  document.getElementById("logout-btn").addEventListener("click", async () => {
    await apiRequest("/api/auth/logout", { method: "POST" });
    window.location.href = "login.html";
  });

  try {
    await loadDashboardData();
  } catch (error) {
    const list = document.getElementById("recent-activity");
    list.innerHTML = `<li>Unable to load dashboard data: ${error.message}</li>`;
  }
})();

/**
 * Dashboard v2: Chart.js charts, Bootstrap edit/delete modals, simulated live alerts.
 */

document.addEventListener("DOMContentLoaded", () => {
  initCharts();
  initModals();
  initLiveAlerts();
  autoDismissFlashes();
});

function autoDismissFlashes() {
  const alerts = document.querySelectorAll(".th-flash-stack .alert");
  alerts.forEach((alert) => {
    window.setTimeout(() => {
      const close = alert.querySelector(".btn-close");
      if (close) close.click();
    }, 8000);
  });
}

function initCharts() {
  const cfgEl = document.getElementById("th-chart-config");
  const pieCanvas = document.getElementById("chartSeverity");
  const barCanvas = document.getElementById("chartActivity");
  if (!cfgEl || !pieCanvas || !barCanvas || typeof Chart === "undefined") {
    return;
  }

  let cfg;
  try {
    cfg = JSON.parse(cfgEl.textContent);
  } catch {
    return;
  }

  const textMuted = "#9ba4c4";
  const gridColor = "rgba(148, 163, 184, 0.12)";

  Chart.defaults.color = textMuted;
  Chart.defaults.borderColor = gridColor;

  const pieCtx = pieCanvas.getContext("2d");
  const sev = cfg.severity || [];
  new Chart(pieCtx, {
    type: "doughnut",
    data: {
      labels: sev.map((s) => s.label),
      datasets: [
        {
          data: sev.map((s) => s.value),
          backgroundColor: sev.map((s) => s.color),
          borderWidth: 1,
          borderColor: "rgba(15, 23, 42, 0.9)",
          hoverOffset: 6,
        },
      ],
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      plugins: {
        legend: {
          position: "bottom",
          labels: { boxWidth: 12, padding: 14, color: textMuted },
        },
      },
      cutout: "58%",
    },
  });

  const act = cfg.activity || { labels: [], values: [] };
  const barCtx = barCanvas.getContext("2d");
  new Chart(barCtx, {
    type: "bar",
    data: {
      labels: act.labels,
      datasets: [
        {
          label: "Events",
          data: act.values,
          backgroundColor: "rgba(61, 214, 208, 0.35)",
          borderColor: "rgba(94, 252, 232, 0.85)",
          borderWidth: 1,
          borderRadius: 4,
        },
      ],
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      plugins: { legend: { display: false } },
      scales: {
        x: {
          grid: { display: false },
          ticks: { color: textMuted, maxRotation: 0 },
        },
        y: {
          beginAtZero: true,
          ticks: { stepSize: 1, color: textMuted },
          grid: { color: gridColor },
        },
      },
    },
  });
}

function initModals() {
  const editModal = document.getElementById("editThreatModal");
  const editForm = document.getElementById("editThreatForm");
  if (editModal && editForm) {
    editModal.addEventListener("show.bs.modal", (ev) => {
      const btn = ev.relatedTarget;
      if (!btn) return;
      const url = btn.getAttribute("data-edit-url");
      if (url) editForm.action = url;
      const title = btn.getAttribute("data-title") || "";
      const desc = btn.getAttribute("data-description") || "";
      const ip = btn.getAttribute("data-source-ip") || "";
      const sev = btn.getAttribute("data-severity") || "low";
      const cat = btn.getAttribute("data-category") || "malware";
      editForm.querySelector("#edit_title").value = title;
      editForm.querySelector("#edit_description").value = desc;
      editForm.querySelector("#edit_source_ip").value = ip;
      editForm.querySelector("#edit_severity").value = sev;
      editForm.querySelector("#edit_category").value = cat;
    });
  }

  const delModal = document.getElementById("deleteThreatModal");
  const delForm = document.getElementById("deleteThreatForm");
  const delTitle = document.getElementById("deleteThreatTitle");
  if (delModal && delForm && delTitle) {
    delModal.addEventListener("show.bs.modal", (ev) => {
      const btn = ev.relatedTarget;
      if (!btn) return;
      const url = btn.getAttribute("data-delete-url");
      if (url) delForm.action = url;
      delTitle.textContent = btn.getAttribute("data-title") || "";
    });
  }
}

function initLiveAlerts() {
  const list = document.getElementById("th-live-alerts");
  if (!list) return;

  const templates = [
    { sev: "CRITICAL", text: "New lateral movement signature on subnet DMZ-3" },
    { sev: "HIGH", text: "Spike in failed RDP authentications from 203.0.113.0/24" },
    { sev: "MEDIUM", text: "DNS tunneling heuristic triggered — endpoint FIN-042" },
    { sev: "HIGH", text: "YARA match on staged payload in /tmp/.cache" },
    { sev: "CRITICAL", text: "Possible exfiltration: 2.1 GB to rare ASN" },
    { sev: "MEDIUM", text: "New admin session from unusual geolocation" },
    { sev: "HIGH", text: "Kerberoasting noise above baseline for svc_sql" },
  ];

  function pushAlert() {
    const item = templates[Math.floor(Math.random() * templates.length)];
    const time = new Date().toLocaleTimeString([], {
      hour: "2-digit",
      minute: "2-digit",
      second: "2-digit",
    });
    const li = document.createElement("li");
    li.className =
      "list-group-item th-live-item border-secondary bg-transparent text-light py-2 px-3";
    li.innerHTML = `
      <div class="d-flex justify-content-between gap-2 small">
        <span class="th-live-time text-secondary text-nowrap">${time}</span>
        <span class="th-live-sev th-live-sev-${item.sev.toLowerCase()}">${item.sev}</span>
      </div>
      <div class="small mt-1">${item.text}</div>
    `;
    list.prepend(li);
    while (list.children.length > 8) {
      list.removeChild(list.lastChild);
    }
  }

  pushAlert();
  window.setInterval(pushAlert, 4500 + Math.floor(Math.random() * 2000));
}

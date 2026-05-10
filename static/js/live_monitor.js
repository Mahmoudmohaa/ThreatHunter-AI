/**
 * Poll /live-monitor/api/feed to refresh packet and heuristic tables (v3).
 */

document.addEventListener("DOMContentLoaded", () => {
  const root = document.getElementById("live-monitor-root");
  if (!root) return;

  const feedUrl = root.dataset.feedUrl;
  const refreshMs = parseInt(root.dataset.refreshMs || "4000", 10);
  const pktBody = document.getElementById("lm-packet-rows");
  const evtBody = document.getElementById("lm-event-rows");
  const elRun = document.getElementById("lm-status-running");
  const elPc = document.getElementById("lm-packet-count");
  const elEc = document.getElementById("lm-event-count");
  const elRef = document.getElementById("lm-last-refresh");

  function esc(s) {
    const d = document.createElement("div");
    d.textContent = s == null ? "" : String(s);
    return d.innerHTML;
  }

  function renderPackets(rows) {
    if (!pktBody) return;
    if (!rows || !rows.length) {
      pktBody.innerHTML =
        '<tr><td colspan="5" class="text-center text-secondary py-4">No packets in buffer yet.</td></tr>';
      return;
    }
    pktBody.innerHTML = rows
      .map(
        (p) => `
      <tr>
        <td class="small text-secondary text-nowrap">${esc(p.timestamp)}</td>
        <td><span class="badge text-bg-dark border border-secondary">${esc(p.protocol)}</span></td>
        <td><code class="th-ip">${esc(p.src_ip)}</code></td>
        <td><code class="th-ip">${esc(p.dst_ip)}</code></td>
        <td class="small">${esc(p.detail)}</td>
      </tr>`
      )
      .join("");
  }

  function renderEvents(rows) {
    if (!evtBody) return;
    if (!rows || !rows.length) {
      evtBody.innerHTML =
        '<tr><td colspan="5" class="text-center text-secondary py-4">No detections yet.</td></tr>';
      return;
    }
    evtBody.innerHTML = rows
      .map(
        (e) => `
      <tr>
        <td class="small text-secondary text-nowrap">${esc(e.timestamp)}</td>
        <td class="small">${esc(e.rule)}</td>
        <td class="small text-uppercase">${esc(e.severity)}</td>
        <td><code class="th-ip">${esc(e.src_ip)}</code></td>
        <td class="small">${esc(e.summary)}</td>
      </tr>`
      )
      .join("");
  }

  async function tick() {
    try {
      const res = await fetch(feedUrl, { headers: { Accept: "application/json" } });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const data = await res.json();
      const st = data.status || {};
      if (elRun) {
        elRun.innerHTML = st.running
          ? '<span class="text-success">Running</span>'
          : '<span class="text-secondary">Stopped</span>';
      }
      if (elPc) elPc.textContent = String(st.packet_count_visible ?? "0");
      if (elEc) elEc.textContent = String(st.event_count_visible ?? "0");
      renderPackets(data.packets);
      renderEvents(data.events);
      if (elRef) {
        elRef.textContent = `Last refresh: ${new Date().toLocaleTimeString()} · polling every ${refreshMs / 1000}s`;
      }
    } catch {
      if (elRef) {
        elRef.textContent = "Refresh failed — check login session or network.";
      }
    }
  }

  tick();
  window.setInterval(tick, refreshMs);
});

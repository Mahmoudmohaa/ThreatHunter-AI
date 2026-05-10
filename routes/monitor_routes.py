"""
Live network monitor UI and JSON feed (v3).

Sniffing is started explicitly by the operator from /live-monitor for safety and
so missing capture permissions fail gracefully in the browser.
"""

from flask import Blueprint, flash, jsonify, redirect, render_template, url_for
from flask_login import login_required

from services.network_monitor import get_network_monitor

monitor_bp = Blueprint("monitor", __name__, url_prefix="/live-monitor")


@monitor_bp.route("/")
@login_required
def live_monitor_page():
    """Dark SOC-style page with packet/event tables and start/stop controls."""
    mon = get_network_monitor()
    return render_template("live_monitor.html", monitor_status=mon.status())


@monitor_bp.route("/api/feed")
@login_required
def api_feed():
    """JSON for AJAX refresh (packets, heuristic events, status)."""
    mon = get_network_monitor()
    return jsonify(
        {
            "status": mon.status(),
            "packets": mon.get_packets_snapshot(100),
            "events": mon.get_events_snapshot(50),
        }
    )


@monitor_bp.route("/start", methods=["POST"])
@login_required
def start_monitor():
    ok, msg = get_network_monitor().start()
    flash(msg, "success" if ok else "warning")
    return redirect(url_for("monitor.live_monitor_page"))


@monitor_bp.route("/stop", methods=["POST"])
@login_required
def stop_monitor():
    ok, msg = get_network_monitor().stop()
    flash(msg, "info" if ok else "warning")
    return redirect(url_for("monitor.live_monitor_page"))

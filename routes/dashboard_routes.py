"""
Public landing (`main`) and authenticated dashboard / threat logging routes.

v2 adds categories, search/filter, Chart.js payloads, and edit/delete actions.
"""

from __future__ import annotations

from datetime import datetime, timedelta

from flask import Blueprint, flash, redirect, render_template, request, url_for
from flask_login import current_user, login_required
from sqlalchemy import distinct, func, select

from models import db
from models.threat_log import ThreatLog
from utils.helpers import (
    CATEGORY_DISPLAY_LABELS,
    normalize_category,
    normalize_severity,
    seed_sample_threats,
    validate_threat_form,
)

# Public pages (home).
main_bp = Blueprint("main", __name__)

# Authenticated SOC-style dashboard under /dashboard.
dashboard_bp = Blueprint("dashboard", __name__, url_prefix="/dashboard")


@main_bp.route("/")
def index():
    """Marketing-style landing page; points operators to login or register."""
    return render_template("index.html")


def _filter_params():
    """
    Read active search/filters from the query string or POST `ret_*` hidden fields.

    Hidden fields keep filter state when a form POST fails validation or after redirects.
    """
    q = (request.args.get("q") or request.form.get("ret_q") or "").strip()
    severity = (
        request.args.get("severity") or request.form.get("ret_severity") or ""
    ).strip().lower()
    category = (
        request.args.get("category") or request.form.get("ret_category") or ""
    ).strip().lower()
    if severity and severity not in ThreatLog.SEVERITY_CHOICES:
        severity = ""
    if category and category not in ThreatLog.CATEGORY_CHOICES:
        category = ""
    return q, severity, category


def _redirect_dashboard_preserving_filters():
    """After a mutating POST, send the user back with the same ?query= filters."""
    q = (request.form.get("ret_q") or "").strip()
    severity = (request.form.get("ret_severity") or "").strip().lower()
    category = (request.form.get("ret_category") or "").strip().lower()
    args = {}
    if q:
        args["q"] = q
    if severity and severity in ThreatLog.SEVERITY_CHOICES:
        args["severity"] = severity
    if category and category in ThreatLog.CATEGORY_CHOICES:
        args["category"] = category
    return redirect(url_for("dashboard.dashboard_home", **args))


def _apply_threat_filters(query, search: str, severity: str, category: str):
    """Narrow a ThreatLog query using optional filters."""
    if search:
        like = f"%{search}%"
        query = query.filter(ThreatLog.title.ilike(like))
    if severity:
        query = query.filter(ThreatLog.severity == severity)
    if category:
        query = query.filter(ThreatLog.category == category)
    return query


def _dashboard_stats_filtered(search: str, severity: str, category: str):
    """
    Metrics and collections for the current (filtered) threat set.

    Charts and KPIs respect active search/filters so analysts see a consistent slice.
    Each aggregate uses a fresh query so SQLAlchemy internal state stays predictable.
    """

    def fq():
        return _apply_threat_filters(ThreatLog.query, search, severity, category)

    total_threats = fq().count()

    suspicious_ip_count = (
        fq()
        .filter(
            ThreatLog.severity.in_(
                [ThreatLog.SEVERITY_HIGH, ThreatLog.SEVERITY_CRITICAL]
            )
        )
        .with_entities(func.count(distinct(ThreatLog.source_ip)))
        .scalar()
        or 0
    )

    recent_window_start = datetime.utcnow() - timedelta(hours=24)
    recent_activity_count = fq().filter(
        ThreatLog.timestamp >= recent_window_start
    ).count()

    severity_rows = (
        fq()
        .with_entities(ThreatLog.severity, func.count(ThreatLog.id))
        .group_by(ThreatLog.severity)
        .all()
    )
    severity_counts = {sev: count for sev, count in severity_rows}
    for sev in ThreatLog.SEVERITY_CHOICES:
        severity_counts.setdefault(sev, 0)

    recent_logs = fq().order_by(ThreatLog.timestamp.desc()).limit(25).all()

    return {
        "total_threats": total_threats,
        "suspicious_ip_count": suspicious_ip_count,
        "recent_activity_count": recent_activity_count,
        "recent_logs": recent_logs,
        "severity_counts": severity_counts,
    }


def _chart_activity_series(search: str, severity: str, category: str):
    """Last 7 UTC days of activity counts for the filtered threat set."""
    end = datetime.utcnow().date()
    start = end - timedelta(days=6)
    day_keys = [(start + timedelta(days=i)).isoformat() for i in range(7)]
    counts = {k: 0 for k in day_keys}

    base_query = _apply_threat_filters(ThreatLog.query, search, severity, category)
    id_subquery = base_query.with_entities(ThreatLog.id).subquery()
    id_select = select(id_subquery.c.id)
    rows = (
        db.session.query(
            func.date(ThreatLog.timestamp).label("day"),
            func.count(ThreatLog.id),
        )
        .filter(ThreatLog.id.in_(id_select))
        .group_by(func.date(ThreatLog.timestamp))
        .all()
    )
    for day_val, cnt in rows:
        key = str(day_val)
        if key in counts:
            counts[key] = int(cnt)

    labels = []
    values = []
    for k in day_keys:
        labels.append(k[5:])  # MM-DD
        values.append(counts[k])
    return labels, values


def _chart_severity_payload(severity_counts: dict) -> list[dict]:
    """Build Chart.js-friendly slices with colors that match the dark SOC palette."""
    order = [
        ("critical", "#f87171"),
        ("high", "#fbbf24"),
        ("medium", "#38bdf8"),
        ("low", "#4ade80"),
    ]
    out = []
    for key, color in order:
        label = key.replace("_", " ").title()
        out.append(
            {
                "label": label,
                "value": int(severity_counts.get(key, 0)),
                "color": color,
            }
        )
    return out


def _render_dashboard(form_errors=None, form_values=None, status_code=200):
    """Shared GET context for the main dashboard view."""
    if form_errors is None:
        form_errors = {}
    if form_values is None:
        form_values = {}

    seed_sample_threats()

    q, severity_f, category_f = _filter_params()
    stats = _dashboard_stats_filtered(q, severity_f, category_f)

    labels, activity_values = _chart_activity_series(q, severity_f, category_f)
    chart_config = {
        "severity": _chart_severity_payload(stats["severity_counts"]),
        "activity": {"labels": labels, "values": activity_values},
    }

    max_sev = max(stats["severity_counts"].values()) if stats["severity_counts"] else 1
    if max_sev < 1:
        max_sev = 1

    category_options = [(c, CATEGORY_DISPLAY_LABELS[c]) for c in ThreatLog.CATEGORY_CHOICES]

    network_threat_count = ThreatLog.query.filter_by(
        category=ThreatLog.CATEGORY_NETWORK_ANOMALY
    ).count()
    latest_network_logs = (
        ThreatLog.query.filter_by(category=ThreatLog.CATEGORY_NETWORK_ANOMALY)
        .order_by(ThreatLog.timestamp.desc())
        .limit(5)
        .all()
    )

    resp = render_template(
        "dashboard.html",
        form_errors=form_errors,
        form_values=form_values,
        filter_q=q,
        filter_severity=severity_f,
        filter_category=category_f,
        category_labels=CATEGORY_DISPLAY_LABELS,
        category_options=category_options,
        chart_config=chart_config,
        max_sev=max_sev,
        network_threat_count=network_threat_count,
        latest_network_logs=latest_network_logs,
        **stats,
    )
    return resp, status_code


@dashboard_bp.route("/", methods=["GET", "POST"])
@login_required
def dashboard_home():
    """
    Dashboard home: metrics, charts, filters, table, and create-threat form.

    POST creates a new ThreatLog (same as v1) with v2 category field.
    """
    if request.method == "POST":
        title = request.form.get("title") or ""
        description = request.form.get("description") or ""
        source_ip = request.form.get("source_ip") or ""
        severity = request.form.get("severity") or ""
        category = request.form.get("category") or ""

        errors = validate_threat_form(title, description, source_ip, severity, category)
        if errors:
            for message in errors.values():
                flash(message, "danger")
            body, code = _render_dashboard(
                form_errors=errors,
                form_values={
                    "title": title,
                    "description": description,
                    "source_ip": source_ip,
                    "severity": normalize_severity(severity) if severity else "",
                    "category": normalize_category(category) if category else "",
                },
                status_code=400,
            )
            return body, code

        log = ThreatLog(
            title=title.strip(),
            description=description.strip(),
            source_ip=source_ip.strip(),
            severity=normalize_severity(severity),
            category=normalize_category(category),
            created_by_id=current_user.id,
        )
        db.session.add(log)
        try:
            db.session.commit()
        except Exception:
            db.session.rollback()
            flash("Could not save threat log. Please try again.", "danger")
            body, code = _render_dashboard(status_code=500)
            return body, code

        flash("Threat log recorded successfully.", "success")
        return _redirect_dashboard_preserving_filters()

    body, _code = _render_dashboard()
    return body


@dashboard_bp.route("/threats/<int:threat_id>/edit", methods=["POST"])
@login_required
def edit_threat(threat_id: int):
    """Update an existing threat log (modal form POST)."""
    log = ThreatLog.query.get_or_404(threat_id)

    title = request.form.get("title") or ""
    description = request.form.get("description") or ""
    source_ip = request.form.get("source_ip") or ""
    severity = request.form.get("severity") or ""
    category = request.form.get("category") or ""

    errors = validate_threat_form(title, description, source_ip, severity, category)
    if errors:
        for message in errors.values():
            flash(message, "danger")
        return _redirect_dashboard_preserving_filters()

    log.title = title.strip()
    log.description = description.strip()
    log.source_ip = source_ip.strip()
    log.severity = normalize_severity(severity)
    log.category = normalize_category(category)

    try:
        db.session.commit()
    except Exception:
        db.session.rollback()
        flash("Could not update threat log.", "danger")
        return _redirect_dashboard_preserving_filters()

    flash("Threat log updated.", "success")
    return _redirect_dashboard_preserving_filters()


@dashboard_bp.route("/threats/<int:threat_id>/delete", methods=["POST"])
@login_required
def delete_threat(threat_id: int):
    """Remove a threat log after confirmation modal."""
    log = ThreatLog.query.get_or_404(threat_id)
    try:
        db.session.delete(log)
        db.session.commit()
    except Exception:
        db.session.rollback()
        flash("Could not delete threat log.", "danger")
        return _redirect_dashboard_preserving_filters()

    flash("Threat log deleted.", "info")
    return _redirect_dashboard_preserving_filters()

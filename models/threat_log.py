"""
Threat log model representing a single security event or indicator.
"""

from datetime import datetime

from models import db


class ThreatLog(db.Model):
    """
    A manually logged (or later: ingested) threat observation.

    Severity uses snake_case string values that map to display labels in the UI.
    """

    __tablename__ = "threat_logs"

    id = db.Column(db.Integer, primary_key=True)
    title = db.Column(db.String(200), nullable=False)
    description = db.Column(db.Text, nullable=False)
    source_ip = db.Column(db.String(45), nullable=False, index=True)  # IPv6 max length
    severity = db.Column(db.String(20), nullable=False, index=True)
    category = db.Column(db.String(40), nullable=False, index=True, default="malware")
    timestamp = db.Column(db.DateTime, default=datetime.utcnow, nullable=False, index=True)

    created_by_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=True)

    # Allowed severity values (enforced in routes/helpers too).
    SEVERITY_LOW = "low"
    SEVERITY_MEDIUM = "medium"
    SEVERITY_HIGH = "high"
    SEVERITY_CRITICAL = "critical"

    SEVERITY_CHOICES = (
        SEVERITY_LOW,
        SEVERITY_MEDIUM,
        SEVERITY_HIGH,
        SEVERITY_CRITICAL,
    )

    # Threat categories (v2) — stored snake_case, displayed Title Case in UI.
    CATEGORY_MALWARE = "malware"
    CATEGORY_PHISHING = "phishing"
    CATEGORY_BRUTE_FORCE = "brute_force"
    CATEGORY_DDOS = "ddos"
    CATEGORY_RECONNAISSANCE = "reconnaissance"
    CATEGORY_INSIDER_THREAT = "insider_threat"
    # v3: rows created by the educational Scapy network monitor.
    CATEGORY_NETWORK_ANOMALY = "network_anomaly"

    CATEGORY_CHOICES = (
        CATEGORY_MALWARE,
        CATEGORY_PHISHING,
        CATEGORY_BRUTE_FORCE,
        CATEGORY_DDOS,
        CATEGORY_RECONNAISSANCE,
        CATEGORY_INSIDER_THREAT,
        CATEGORY_NETWORK_ANOMALY,
    )

    def __repr__(self) -> str:
        return f"<ThreatLog {self.id} {self.title!r} ({self.severity}, {self.category})>"

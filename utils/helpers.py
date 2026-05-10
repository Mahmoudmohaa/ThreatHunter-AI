"""
Shared validation and small utilities used by route handlers.

Keeping this logic out of routes makes both easier to test and read.
"""

from __future__ import annotations

import ipaddress
import re
from typing import Dict, Optional

from models.threat_log import ThreatLog

# Simple, practical email check (not a full RFC parser).
_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


def validate_username(username: str) -> Optional[str]:
    """Return an error message if invalid, otherwise None."""
    if not username or not username.strip():
        return "Username is required."
    if len(username) < 3:
        return "Username must be at least 3 characters."
    if len(username) > 80:
        return "Username is too long."
    if not re.match(r"^[a-zA-Z0-9_]+$", username):
        return "Username may only contain letters, numbers, and underscores."
    return None


def validate_email(email: str) -> Optional[str]:
    """Return an error message if invalid, otherwise None."""
    if not email or not email.strip():
        return "Email is required."
    email = email.strip().lower()
    if len(email) > 120:
        return "Email is too long."
    if not _EMAIL_RE.match(email):
        return "Please enter a valid email address."
    return None


def validate_password(password: str) -> Optional[str]:
    """Return an error message if invalid, otherwise None."""
    if not password:
        return "Password is required."
    if len(password) < 8:
        return "Password must be at least 8 characters."
    return None


def validate_ip_address(ip: str) -> Optional[str]:
    """Return an error message if IP is not a valid IPv4/IPv6 address."""
    if not ip or not ip.strip():
        return "Source IP is required."
    try:
        ipaddress.ip_address(ip.strip())
    except ValueError:
        return "Source IP must be a valid IPv4 or IPv6 address."
    return None


def validate_severity(severity: str) -> Optional[str]:
    """Return an error message if severity is not one of the allowed values."""
    if not severity:
        return "Severity is required."
    value = severity.strip().lower()
    if value not in ThreatLog.SEVERITY_CHOICES:
        return "Invalid severity level."
    return None


def validate_category(category: str) -> Optional[str]:
    """Return an error message if category is not one of the allowed values."""
    if not category:
        return "Category is required."
    if normalize_category(category) not in ThreatLog.CATEGORY_CHOICES:
        return "Invalid threat category."
    return None


def normalize_severity(severity: str) -> str:
    """Return canonical lowercase severity string."""
    return severity.strip().lower()


def normalize_category(category: str) -> str:
    """Return canonical snake_case category string."""
    raw = category.strip().lower().replace(" ", "_").replace("-", "_")
    aliases = {
        "bruteforce": ThreatLog.CATEGORY_BRUTE_FORCE,
        "insider": ThreatLog.CATEGORY_INSIDER_THREAT,
    }
    return aliases.get(raw, raw)


# Human-readable labels for UI and charts (v2).
CATEGORY_DISPLAY_LABELS: Dict[str, str] = {
    ThreatLog.CATEGORY_MALWARE: "Malware",
    ThreatLog.CATEGORY_PHISHING: "Phishing",
    ThreatLog.CATEGORY_BRUTE_FORCE: "Brute Force",
    ThreatLog.CATEGORY_DDOS: "DDoS",
    ThreatLog.CATEGORY_RECONNAISSANCE: "Reconnaissance",
    ThreatLog.CATEGORY_INSIDER_THREAT: "Insider Threat",
    ThreatLog.CATEGORY_NETWORK_ANOMALY: "Network (auto)",
}


def validate_threat_form(
    title: str,
    description: str,
    source_ip: str,
    severity: str,
    category: str,
) -> Dict[str, str]:
    """
    Validate threat log fields.

    Returns a dict of field name -> error message. Empty dict means the form is valid.
    """
    errors: Dict[str, str] = {}

    if not title or not title.strip():
        errors["title"] = "Threat title is required."
    elif len(title.strip()) > 200:
        errors["title"] = "Title is too long (max 200 characters)."

    if not description or not description.strip():
        errors["description"] = "Description is required."

    ip_err = validate_ip_address(source_ip) if source_ip else "Source IP is required."
    if ip_err:
        errors["source_ip"] = ip_err

    sev_err = validate_severity(severity)
    if sev_err:
        errors["severity"] = sev_err

    cat_err = validate_category(category)
    if cat_err:
        errors["category"] = cat_err

    return errors


def seed_sample_threats() -> None:
    """
    Insert demo threat rows when the database is empty.

    Safe to call on every app start: it no-ops if any threat already exists.
    """
    from datetime import datetime

    from models import db
    from models.threat_log import ThreatLog

    if db.session.query(ThreatLog.id).first() is not None:
        return

    now = datetime.utcnow()
    samples = [
        {
            "title": "Repeated SSH brute-force attempts",
            "description": "Over 500 failed root logins from the same subnet within 10 minutes.",
            "source_ip": "203.0.113.44",
            "severity": ThreatLog.SEVERITY_HIGH,
            "category": ThreatLog.CATEGORY_BRUTE_FORCE,
            "timestamp": now,
        },
        {
            "title": "Outbound connection to known C2 domain",
            "description": "Endpoint queried a domain matching a public threat feed IOC.",
            "source_ip": "198.51.100.21",
            "severity": ThreatLog.SEVERITY_CRITICAL,
            "category": ThreatLog.CATEGORY_MALWARE,
            "timestamp": now,
        },
        {
            "title": "Port scan across DMZ",
            "description": "Sequential SYN probes observed on ports 22, 3389, and 445.",
            "source_ip": "203.0.113.44",
            "severity": ThreatLog.SEVERITY_MEDIUM,
            "category": ThreatLog.CATEGORY_RECONNAISSANCE,
            "timestamp": now,
        },
        {
            "title": "Suspicious PowerShell encoded command",
            "description": "User session launched encoded PowerShell with download cradle pattern.",
            "source_ip": "192.0.2.15",
            "severity": ThreatLog.SEVERITY_HIGH,
            "category": ThreatLog.CATEGORY_MALWARE,
            "timestamp": now,
        },
        {
            "title": "Failed MFA for privileged account",
            "description": "Three consecutive MFA denials for admin@corp.example during off-hours.",
            "source_ip": "192.0.2.200",
            "severity": ThreatLog.SEVERITY_LOW,
            "category": ThreatLog.CATEGORY_INSIDER_THREAT,
            "timestamp": now,
        },
        {
            "title": "Large outbound data transfer",
            "description": "Unusual 12 GB upload to a rare cloud storage endpoint.",
            "source_ip": "198.51.100.88",
            "severity": ThreatLog.SEVERITY_MEDIUM,
            "category": ThreatLog.CATEGORY_DDOS,
            "timestamp": now,
        },
        {
            "title": "Credential harvesting landing page",
            "description": "Users reported a cloned SSO portal hosted on a lookalike domain.",
            "source_ip": "192.0.2.77",
            "severity": ThreatLog.SEVERITY_HIGH,
            "category": ThreatLog.CATEGORY_PHISHING,
            "timestamp": now,
        },
    ]

    for row in samples:
        db.session.add(ThreatLog(**row))

    db.session.commit()

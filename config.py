"""
Application configuration for ThreatHunter AI.

Centralizes settings so you can swap environments (development, testing, production)
without touching route or model code.
"""

import os

# Project root directory (folder containing app.py)
basedir = os.path.abspath(os.path.dirname(__file__))


class Config:
    """Default configuration loaded by the Flask app factory."""

    # Used for session signing and CSRF-style protection on cookies; override in production.
    SECRET_KEY = os.environ.get("SECRET_KEY") or "dev-only-change-me-in-production"

    # SQLite database file in the project root (see README for migration notes).
    SQLALCHEMY_DATABASE_URI = os.environ.get("DATABASE_URL") or (
        "sqlite:///" + os.path.join(basedir, "database.db")
    )
    SQLALCHEMY_TRACK_MODIFICATIONS = False

    # Flask-Login: how long the "remember me" cookie lasts (if you add that feature later).
    REMEMBER_COOKIE_DURATION = 60 * 60 * 24 * 14  # 14 days in seconds

    # --- v3: educational Scapy monitor (defensive, local-first) ---
    # When True, only packets involving 127.0.0.0/8 (or ::1) are analyzed/stored in RAM.
    NETWORK_MONITOR_LOCAL_ONLY = os.environ.get("NETWORK_MONITOR_LOCAL_ONLY", "1") == "1"
    # Optional: interface name for Scapy (None = default). Example: "lo", "Ethernet".
    NETWORK_MONITOR_INTERFACE = os.environ.get("NETWORK_MONITOR_INTERFACE") or None
    # Optional BPF filter passed to Scapy (empty string = no BPF filter).
    NETWORK_MONITOR_BPF = os.environ.get("NETWORK_MONITOR_BPF") or ""

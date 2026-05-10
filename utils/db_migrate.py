"""
Lightweight SQLite schema upgrades for local development.

Flask-SQLAlchemy's create_all() does not alter existing tables. When models gain
columns (v2: threat category), we apply a small, idempotent ALTER TABLE so older
database.db files keep working without manual SQL.
"""

from __future__ import annotations

from sqlalchemy import inspect, text

from models import db


def upgrade_sqlite_schema() -> None:
    """
    Add any missing columns expected by the current models.

    Runs inside an app context. Safe to call on every startup.
    """
    engine = db.engine
    if engine.dialect.name != "sqlite":
        # Production databases should use Alembic; this helper targets the bundled SQLite demo.
        return

    inspector = inspect(engine)
    if not inspector.has_table("threat_logs"):
        return

    column_names = {col["name"] for col in inspector.get_columns("threat_logs")}

    with engine.begin() as conn:
        if "category" not in column_names:
            conn.execute(
                text(
                    "ALTER TABLE threat_logs ADD COLUMN category VARCHAR(40) "
                    "NOT NULL DEFAULT 'malware'"
                )
            )

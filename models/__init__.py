"""
Database package.

Keeps a single SQLAlchemy instance so models can import `from models import db`
without circular imports with app.py.
"""

from flask_sqlalchemy import SQLAlchemy

db = SQLAlchemy()

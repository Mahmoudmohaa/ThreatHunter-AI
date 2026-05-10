"""
ThreatHunter AI — Flask application entry point.

Uses the application factory pattern so tests and tooling can create isolated app
instances with different configuration.
"""

from flask import Flask, render_template
from flask_login import LoginManager

from config import Config
from models import db
from models.threat_log import ThreatLog  # noqa: F401 — register model metadata
from models.user import User
from routes.auth_routes import auth_bp
from routes.dashboard_routes import dashboard_bp, main_bp
from routes.monitor_routes import monitor_bp
from services.network_monitor import init_network_monitor
from utils.db_migrate import upgrade_sqlite_schema
from utils.helpers import seed_sample_threats

login_manager = LoginManager()


def create_app(config_class: type = Config) -> Flask:
    """Build and configure the Flask application."""
    app = Flask(__name__)
    app.config.from_object(config_class)

    db.init_app(app)
    login_manager.init_app(app)
    login_manager.login_view = "auth.login"
    login_manager.login_message = "Please sign in to access the dashboard."
    login_manager.login_message_category = "warning"

    @login_manager.user_loader
    def load_user(user_id: str):
        """Flask-Login callback: fetch user by primary key."""
        if user_id is None:
            return None
        try:
            return User.query.get(int(user_id))
        except (TypeError, ValueError):
            return None

    app.register_blueprint(main_bp)
    app.register_blueprint(auth_bp)
    app.register_blueprint(dashboard_bp)
    app.register_blueprint(monitor_bp)

    init_network_monitor(app)

    with app.app_context():
        db.create_all()
        upgrade_sqlite_schema()
        seed_sample_threats()

    @app.errorhandler(404)
    def not_found(_e):
        return render_template("index.html", error_message="Page not found."), 404

    @app.errorhandler(500)
    def server_error(_e):
        return (
            render_template(
                "index.html",
                error_message="Something went wrong on our side. Please try again later.",
            ),
            500,
        )

    return app


# WSGI / `flask run` default application object
app = create_app()


if __name__ == "__main__":
    # Development server — use a production WSGI server when deploying.
    app.run(debug=True, host="127.0.0.1", port=5000)

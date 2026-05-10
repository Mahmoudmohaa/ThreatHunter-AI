"""
Authentication blueprint: register, login, logout.

Forms are plain HTML POSTs with server-side validation and flash feedback.
"""

from urllib.parse import urlparse

from flask import Blueprint, flash, redirect, render_template, request, url_for
from flask_login import current_user, login_user, logout_user

from models import db
from models.user import User
from utils.helpers import validate_email, validate_password, validate_username

auth_bp = Blueprint("auth", __name__)


@auth_bp.route("/register", methods=["GET", "POST"])
def register():
    """Create a new user account with hashed password."""
    if current_user.is_authenticated:
        return redirect(url_for("dashboard.dashboard_home"))

    if request.method == "POST":
        username = (request.form.get("username") or "").strip()
        email = (request.form.get("email") or "").strip().lower()
        password = request.form.get("password") or ""
        confirm = request.form.get("confirm_password") or ""

        err = validate_username(username)
        if err:
            flash(err, "danger")
            return render_template("register.html"), 400

        err = validate_email(email)
        if err:
            flash(err, "danger")
            return render_template("register.html"), 400

        err = validate_password(password)
        if err:
            flash(err, "danger")
            return render_template("register.html"), 400

        if password != confirm:
            flash("Passwords do not match.", "danger")
            return render_template("register.html"), 400

        if User.query.filter_by(username=username).first():
            flash("That username is already taken.", "danger")
            return render_template("register.html"), 400

        if User.query.filter_by(email=email).first():
            flash("That email is already registered.", "danger")
            return render_template("register.html"), 400

        user = User(username=username, email=email)
        user.set_password(password)
        db.session.add(user)
        try:
            db.session.commit()
        except Exception:
            db.session.rollback()
            flash("Could not create account. Please try again.", "danger")
            return render_template("register.html"), 500

        flash("Account created. You can sign in now.", "success")
        return redirect(url_for("auth.login"))

    return render_template("register.html")


@auth_bp.route("/login", methods=["GET", "POST"])
def login():
    """Authenticate an existing user and start a session."""
    if current_user.is_authenticated:
        return redirect(url_for("dashboard.dashboard_home"))

    if request.method == "POST":
        username = (request.form.get("username") or "").strip()
        password = request.form.get("password") or ""

        if not username or not password:
            flash("Please enter both username and password.", "danger")
            return render_template("login.html"), 400

        user = User.query.filter_by(username=username).first()
        if user is None or not user.check_password(password):
            flash("Invalid username or password.", "danger")
            return render_template("login.html"), 400

        login_user(user, remember=False)
        flash("Welcome back. Stay vigilant.", "success")
        next_page = request.args.get("next")
        # Only allow relative redirects to avoid open-redirect phishing.
        if next_page and urlparse(next_page).netloc == "" and next_page.startswith("/"):
            return redirect(next_page)
        return redirect(url_for("dashboard.dashboard_home"))

    return render_template("login.html")


@auth_bp.route("/logout")
def logout():
    """End the current session."""
    logout_user()
    flash("You have been logged out.", "info")
    return redirect(url_for("main.index"))

"""Registration, login, logout and a small protected dashboard."""
from __future__ import annotations

from flask import (
    Blueprint,
    flash,
    redirect,
    render_template,
    request,
    session,
    url_for,
)

from .db import execute, query_one
from .security import hash_password, verify_password
from .validation import validate_login_username, validate_password, validate_username

bp = Blueprint("main", __name__)

GENERIC_LOGIN_ERROR = "Invalid username or password."


@bp.get("/")
def index():
    return render_template("index.html")


@bp.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        raw_username = request.form.get("username", "")
        username, error = validate_username(raw_username)
        password, password_error = validate_password(request.form.get("password", ""))
        confirm = request.form.get("confirm", "")

        if error is None and password_error is not None:
            error = password_error
        if error is None and password != confirm:
            error = "Passwords do not match."

        if error is not None:
            flash(error, "error")
            return render_template("register.html", username=raw_username), 400

        # Bound parameter: username is data, never SQL.
        existing = query_one("SELECT id FROM users WHERE username = %s", (username,))
        if existing is not None:
            flash("That username is already taken.", "error")
            return render_template("register.html", username=username), 409

        # Only a salted hash is stored - never the plaintext password.
        execute(
            "INSERT INTO users (username, password_hash) VALUES (%s, %s)",
            (username, hash_password(password)),
        )
        flash("Account created. You can log in now.", "success")
        return redirect(url_for("main.login"))

    return render_template("register.html")


@bp.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        raw_username = request.form.get("username", "")
        password = request.form.get("password", "")

        username, error = validate_login_username(raw_username)
        if error is not None:
            flash(GENERIC_LOGIN_ERROR, "error")
            return render_template("login.html", username=raw_username), 400

        # Bound parameter: injection strings are looked up as literal usernames.
        row = query_one(
            "SELECT id, username, password_hash FROM users WHERE username = %s",
            (username,),
        )
        if row is None or not verify_password(row["password_hash"], password):
            # Same message for unknown user and wrong password (no enumeration).
            flash(GENERIC_LOGIN_ERROR, "error")
            return render_template("login.html", username=username), 401

        session.clear()
        session["user_id"] = int(row["id"])
        session["username"] = row["username"]
        flash(f"Welcome, {row['username']}!", "success")
        return redirect(url_for("main.dashboard"))

    return render_template("login.html")


@bp.post("/logout")
def logout():
    session.clear()
    flash("You have been logged out.", "info")
    return redirect(url_for("main.index"))


@bp.get("/dashboard")
def dashboard():
    if "user_id" not in session:
        flash("Please log in first.", "error")
        return redirect(url_for("main.login"))
    return render_template("dashboard.html", username=session["username"])

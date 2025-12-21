import re
from datetime import datetime, timedelta
from flask import Blueprint, render_template, request, redirect, url_for, flash, session, abort, current_app
from flask_login import (
    login_user, logout_user, login_required,
    current_user, fresh_login_required
)
from app import db, limiter, login_manager
from .models import User

main = Blueprint("main", __name__)

def valid_password(pw, username):
    cfg = current_app.config
    if len(pw) < cfg["PASSWORD_MIN_LENGTH"]:
        return False
    if not re.search(r"[A-Z]", pw): return False
    if not re.search(r"\d", pw): return False
    if not re.search(r"[^A-Za-z0-9]", pw): return False
    if username.lower() in pw.lower(): return False
    if pw in cfg["PASSWORD_BLACKLIST"]: return False
    if re.search(r"(.)\1\1", pw): return False
    return True

@login_manager.user_loader
def load_user(user_id):
    return User.query.get(int(user_id))

@main.before_app_request
def enforce_session_version():
    if current_user.is_authenticated:
        if session.get("session_version") != current_user.session_version:
            logout_user()
            session.clear()

@main.route("/")
def home():
    return render_template("home.html")

@main.route("/login", methods=["GET", "POST"])
@limiter.limit("5/minute")
def login():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        user = User.query.filter_by(username=username).first()
        if not user:
            flash("Invalid credentials", "danger")
            return render_template("login.html")

        if user.locked_until and user.locked_until > datetime.utcnow():
            flash("Account locked", "danger")
            return render_template("login.html")

        if user.check_password(password):
            session.clear()
            login_user(user, fresh=True)
            session["session_version"] = user.session_version
            user.failed_login_attempts = 0
            user.last_login = datetime.utcnow()
            db.session.commit()
            return redirect(url_for("main.dashboard"))

        user.failed_login_attempts += 1
        if user.failed_login_attempts >= current_app.config["MAX_FAILED_LOGIN_ATTEMPTS"]:
            user.locked_until = datetime.utcnow() + timedelta(
                seconds=current_app.config["ACCOUNT_LOCK_SECONDS"]
            )
        db.session.commit()
        flash("Invalid credentials", "danger")

    return render_template("login.html")

@main.route("/logout")
@login_required
def logout():
    logout_user()
    session.clear()
    return redirect(url_for("main.home"))

@main.route("/dashboard")
@login_required
def dashboard():
    return render_template(
        "dashboard.html",
        username=current_user.username,
        bio=current_user.get_bio()
    )

@main.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        email = request.form.get("username", "")
        password = request.form.get("password", "")
        bio = request.form.get("bio", "")

        if not re.match(r"^[^@\s]+@[^@\s]+\.[^@\s]+$", email):
            flash("Invalid email", "danger")
            return render_template("register.html")

        if not valid_password(password, email):
            flash("Password does not meet policy", "danger")
            return render_template("register.html")

        if User.query.filter_by(username=email).first():
            flash("Account exists", "danger")
            return render_template("register.html")

        user = User(username=email, role="user")
        user.set_password(password)
        user.set_bio(bio)
        db.session.add(user)
        db.session.commit()
        return redirect(url_for("main.login"))

    return render_template("register.html")

@main.route("/change-password", methods=["GET", "POST"])
@fresh_login_required
def change_password():
    if request.method == "POST":
        if not current_user.check_password(request.form.get("current_password")):
            flash("Incorrect password", "danger")
            return render_template("change_password.html")

        new_pw = request.form.get("new_password")
        if not valid_password(new_pw, current_user.username):
            flash("Password does not meet policy", "danger")
            return render_template("change_password.html")

        current_user.set_password(new_pw)
        db.session.commit()
        logout_user()
        session.clear()
        return redirect(url_for("main.login"))

    return render_template("change_password.html")

@main.route("/admin-panel")
@login_required
def admin():
    if current_user.role != "admin":
        abort(403)
    return render_template("admin.html")

@main.route("/moderator")
@login_required
def moderator():
    if current_user.role != "moderator":
        abort(403)
    return render_template("moderator.html")

@main.route("/user-dashboard")
@login_required
def user_dashboard():
    if current_user.role != "user":
        abort(403)
    return render_template("user_dashboard.html", username=current_user.username)

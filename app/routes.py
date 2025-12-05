import re
from datetime import datetime, timedelta

from flask import request, render_template, redirect, url_for, session, Blueprint, flash, abort, current_app
from flask_login import login_user, logout_user, login_required, current_user, fresh_login_required, confirm_login
from sqlalchemy.exc import SQLAlchemyError

from app import db, limiter, login_manager
from .models import User

main = Blueprint('main', __name__)


PASSWORD_MIN_LENGTH = None


# ----------------- Utilities -----------------
ALLOWED_TAGS = ["b", "i", "u", "em", "strong", "a", "p", "ul", "ol", "li", "br"]
ALLOWED_ATTRS = {"a": ["href", "title"]}

def sanitize_html(input_str: str) -> str:
    input_str = re.sub(r"<\s*(script|style).*?>.*?<\s*/\s*\1\s*>", "", input_str, flags=re.DOTALL | re.IGNORECASE)

    def replace_tag(match):
        tag = match.group(1).lower()
        attrs = match.group(2) or ""
        if tag not in ALLOWED_TAGS:
            return ""
        clean_attrs = ""
        if tag == "a":
            for attr_match in re.finditer(r'(\w+)\s*=\s*"([^"]*)"', attrs):
                attr, value = attr_match.groups()
                if attr in ALLOWED_ATTRS["a"]:
                    clean_attrs += f' {attr}="{value}"'
        return f"<{tag}{clean_attrs}>"

    input_str = re.sub(r"<\s*/?\s*([a-zA-Z0-9]+)([^>]*)>", replace_tag, input_str)
    return input_str

def validate_email(email: str) -> bool:
    return bool(re.match(r"^[^@\s]+@[^@\s]+\.[^@\s]+$", email))

def validate_length(value: str, min_len: int, max_len: int) -> bool:
    return min_len <= len(value) <= max_len

def reject_forbidden_chars(value: str) -> bool:
    return not any(char in value for char in ["<", ">", "{", "}", ";"])

def validate_password_policy(password: str, username: str):
    """
    Enforce password rules:
    - min length
    - at least one uppercase letter
    - at least one digit
    - at least one special character
    - does not contain username (email) case-insensitive
    - not in custom blacklist
    - not contain 3+ repeated characters
    Returns (True, "") or (False, "reason")
    """
    cfg = current_app.config
    min_len = cfg.get('PASSWORD_MIN_LENGTH', 10)
    blacklist = cfg.get('PASSWORD_BLACKLIST', [])

    if len(password) < min_len:
        return False, f"Password must be at least {min_len} characters long."

    if not re.search(r'[A-Z]', password):
        return False, "Password must include at least one uppercase letter."

    if not re.search(r'\d', password):
        return False, "Password must include at least one digit."

    if not re.search(r'[^A-Za-z0-9]', password):
        return False, "Password must include at least one special character."

    if username and username.lower() in password.lower():
        return False, "Password must not contain your username or email."

    for bad in blacklist:
        if password == bad:
            return False, "That password is blacklisted; choose a different password."


    if re.search(r'(.)\1\1', password):
        return False, "Password must not contain repeated character sequences (e.g., aaa, 111)."

    return True, ""


# ----------------- Flask-Login loader -----------------
@login_manager.user_loader
def load_user(user_id):
    try:
        return User.query.get(int(user_id))
    except Exception:
        return None


# ----------------- Request hooks -----------------
@main.before_app_request
def enforce_session_version():
    """
    If a logged-in user's session_version in the stored session disagrees
    with the current user's model session_version, force logout.
    This allows password-change to invalidate other sessions.
    """
    if current_user.is_authenticated:
        stored_version = session.get('session_version')
        if stored_version is None or stored_version != current_user.session_version:
            session.clear()
            logout_user()
            flash("Session expired; please log in again.", "warning")
            return redirect(url_for('main.login'))


# ----------------- Routes -----------------
@main.route('/')
def home():
    return render_template('home.html')


@main.route('/login', methods=['GET', 'POST'])
@limiter.limit("5 per minute")
def login():
    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '')

        if not validate_length(username, 5, 255) or not validate_length(password, 1, 256):
            flash("Invalid username or password format.", "danger")
            return render_template('login.html')

        if not reject_forbidden_chars(username) or not reject_forbidden_chars(password):
            flash("Invalid characters detected.", "danger")
            return render_template('login.html')

        user = User.query.filter_by(username=username).first()
        if not user:
            flash("Invalid credentials.", "danger")
            return render_template('login.html')

        if user.locked_until and user.locked_until > datetime.utcnow():
            flash("Account temporarily locked due to failed attempts. Try again later.", "danger")
            return render_template('login.html')

        if user.check_password(password):
            user.failed_login_attempts = 0
            user.locked_until = None
            user.last_login = datetime.utcnow()
            db.session.commit()

            session.clear()
            login_user(user, remember=False, fresh=True)
            session.permanent = True
            session['session_version'] = user.session_version

            return redirect(url_for('main.dashboard'))
        else:
            user.failed_login_attempts = (user.failed_login_attempts or 0) + 1
            if user.failed_login_attempts >= current_app.config.get('MAX_FAILED_LOGIN_ATTEMPTS', 5):
                user.locked_until = datetime.utcnow() + timedelta(seconds=current_app.config.get('ACCOUNT_LOCK_SECONDS', 15*60))
            db.session.commit()
            flash("Invalid credentials.", "danger")
            return render_template('login.html')

    return render_template('login.html')


@main.route('/logout')
@login_required
def logout():
    session.clear()
    logout_user()
    flash("You have been logged out.", "success")
    return redirect(url_for('main.home'))


@main.route('/dashboard')
@login_required
def dashboard():
    return render_template('dashboard.html', username=current_user.username, bio=current_user.bio)


@main.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '')
        bio = request.form.get('bio', '').strip()
        role = request.form.get('role', 'user')

        if not validate_email(username):
            flash("Username must be a valid email address.", "danger")
            return render_template('register.html')

        if not validate_length(bio, 0, 500):
            flash("Bio too long.", "danger")
            return render_template('register.html')

        if not reject_forbidden_chars(username) or not reject_forbidden_chars(password):
            flash("Invalid characters detected.", "danger")
            return render_template('register.html')

        ok, reason = validate_password_policy(password, username)
        if not ok:
            flash(reason, "danger")
            return render_template('register.html')

        if User.query.filter_by(username=username).first():
            flash("An account with that email already exists.", "danger")
            return render_template('register.html')

        try:
            user = User(username=username, role=role, bio=sanitize_html(bio))
            user.set_password(password)
            db.session.add(user)
            db.session.commit()
            flash("Registration successful. Please log in.", "success")
            return redirect(url_for('main.login'))
        except SQLAlchemyError:
            db.session.rollback()
            flash("Server error; please try again later.", "danger")
            return render_template('register.html')

    return render_template('register.html')


@main.route('/admin-panel')
@login_required
def admin():
    if current_user.role != 'admin':
        abort(403)
    return render_template('admin.html')


@main.route('/moderator')
@login_required
def moderator():
    if current_user.role != 'moderator':
        abort(403)
    return render_template('moderator.html')


@main.route('/user-dashboard')
@login_required
def user_dashboard():
    if current_user.role != 'user':
        abort(403)
    return render_template('user_dashboard.html', username=current_user.username)


@main.route('/change-password', methods=['GET', 'POST'])
@fresh_login_required
def change_password():
    """
    Require fresh login for this critical operation. If the user's session is not fresh,
    Flask-Login will redirect them to the login view to reauthenticate.
    """
    if request.method == 'POST':
        current_pw = request.form.get('current_password', '')
        new_pw = request.form.get('new_password', '')

        if not validate_length(new_pw, current_app.config.get('PASSWORD_MIN_LENGTH', 10), 256):
            flash(f"New password must be at least {current_app.config.get('PASSWORD_MIN_LENGTH', 10)} characters.", "danger")
            return render_template('change_password.html')

        if not current_user.check_password(current_pw):
            flash("Current password is incorrect.", "danger")
            return render_template('change_password.html')

        if current_user.check_password(new_pw):
            flash("New password must be different from the current password.", "danger")
            return render_template('change_password.html')

        ok, reason = validate_password_policy(new_pw, current_user.username)
        if not ok:
            flash(reason, "danger")
            return render_template('change_password.html')

        current_user.set_password(new_pw)
        db.session.commit()

        session.clear()
        logout_user()
        flash("Password changed. Please log in again.", "success")
        return redirect(url_for('main.login'))

    return render_template('change_password.html')

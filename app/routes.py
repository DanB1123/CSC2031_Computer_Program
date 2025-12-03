import traceback
from math import trunc
import re
from flask import request, render_template, redirect, url_for, session, Blueprint, flash, abort
from sqlalchemy import text
from app import db
from app.models import User

main = Blueprint('main', __name__)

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


@main.route('/')
def home():
    return render_template('home.html')


@main.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':

        username = request.form.get('username', '').strip()
        password = request.form.get('password', '').strip()

        if not validate_length(username, 5, 120) or not validate_length(password, 5, 120):
            flash("Invalid username or password format.")
            return render_template('login.html')

        if not reject_forbidden_chars(username) or not reject_forbidden_chars(password):
            flash("Invalid characters detected.")
            return render_template('login.html')

        row = db.session.execute(
            text("SELECT * FROM user WHERE username = :u AND password = :p"),
            {"u": username, "p": password}
        ).mappings().first()

        if row:
            user = db.session.get(User, row['id'])
            session['user'] = user.username
            session['role'] = user.role
            session['bio'] = user.bio
            return redirect(url_for('main.dashboard'))
        else:
            flash('Login credentials are invalid, please try again')

    return render_template('login.html')


@main.route('/dashboard')
def dashboard():
    if 'user' in session:
        return render_template('dashboard.html', username=session['user'], bio=session['bio'])
    return redirect(url_for('main.login'))


@main.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':

        username = request.form.get('username', '').strip()
        password = request.form.get('password', '').strip()
        bio = request.form.get('bio', '').strip()
        role = request.form.get('role', 'user')

        if not validate_email(username):
            flash("Username must be a valid email address.")
            return render_template('register.html')

        if not validate_length(password, 6, 64):
            flash("Password must be between 6 and 64 characters.")
            return render_template('register.html')

        if not validate_length(bio, 0, 500):
            flash("Bio too long.")
            return render_template('register.html')

        bio = sanitize_html(bio)

        db.session.execute(
            text("INSERT INTO user (username, password, role, bio) VALUES (:u, :p, :r, :b)"),
            {"u": username, "p": password, "r": role, "b": bio}
        )
        db.session.commit()

        return redirect(url_for('main.login'))

    return render_template('register.html')


@main.route('/admin-panel')
def admin():
    if session.get('role') != 'admin':
        stack = ''.join(traceback.format_stack(limit=25))
        abort(403, description=f"Access denied.\n\n--- STACK (demo) ---\n{stack}")
    return render_template('admin.html')


@main.route('/moderator')
def moderator():
    if session.get('role') != 'moderator':
        stack = ''.join(traceback.format_stack(limit=25))
        abort(403, description=f"Access denied.\n\n--- STACK (demo) ---\n{stack}")
    return render_template('moderator.html')


@main.route('/user-dashboard')
def user_dashboard():
    if session.get('role') != 'user':
        stack = ''.join(traceback.format_stack(limit=25))
        abort(403, description=f"Access denied.\n\n--- STACK (demo) ---\n{stack}")
    return render_template('user_dashboard.html', username=session.get('user'))


@main.route('/change-password', methods=['GET', 'POST'])
def change_password():

    if 'user' not in session:
        stack = ''.join(traceback.format_stack(limit=25))
        abort(403, description=f"Access denied.\n\n--- STACK (demo) ---\n{stack}")

    username = session['user']

    if request.method == 'POST':

        current_password = request.form.get('current_password', '').strip()
        new_password = request.form.get('new_password', '').strip()

        if not validate_length(new_password, 6, 64):
            flash('New password must be between 6 and 64 characters.')
            return render_template('change_password.html')

        user = db.session.execute(
            text("SELECT * FROM user WHERE username = :u AND password = :p"),
            {"u": username, "p": current_password}
        ).mappings().first()

        if not user:
            flash('Current password is incorrect', 'error')
            return render_template('change_password.html')

        if new_password == current_password:
            flash('New password must be different from the current password', 'error')
            return render_template('change_password.html')

        db.session.execute(
            text("UPDATE user SET password = :np WHERE username = :u"),
            {"np": new_password, "u": username}
        )
        db.session.commit()

        flash('Password changed successfully', 'success')
        return redirect(url_for('main.dashboard'))

    return render_template('change_password.html')
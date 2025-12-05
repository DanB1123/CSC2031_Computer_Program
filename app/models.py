from datetime import datetime
from flask_login import UserMixin
from app import db
from passlib.hash import argon2

class User(db.Model, UserMixin):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(255), unique=True, nullable=False)
    password_hash = db.Column(db.String(512), nullable=False)
    role = db.Column(db.String(50), default='user', nullable=False)
    bio = db.Column(db.String(500), nullable=True)

    failed_login_attempts = db.Column(db.Integer, default=0)
    locked_until = db.Column(db.DateTime, nullable=True)
    session_version = db.Column(db.Integer, default=0, nullable=False)
    last_password_change = db.Column(db.DateTime, nullable=True)
    last_login = db.Column(db.DateTime, nullable=True)

    def __init__(self, username, role='user', bio=''):
        self.username = username
        self.role = role
        self.bio = bio


    def set_password(self, plain_password: str):
        """
        Hash and set password, update session_version and last_password_change.
        """
        self.password_hash = argon2.hash(plain_password)
        self.last_password_change = datetime.utcnow()
        self.session_version = (self.session_version or 0) + 1

    def check_password(self, plain_password: str) -> bool:
        try:
            return argon2.verify(plain_password, self.password_hash)
        except Exception:
            return False







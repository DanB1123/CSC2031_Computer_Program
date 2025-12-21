from datetime import datetime
from flask_login import UserMixin
from passlib.hash import argon2
from cryptography.fernet import Fernet
from app import db
import os

FERNET_KEY = os.environ.get("BIO_KEY", "BIO_KEY_MUST_BE_32_BYTES_LONG!!").encode()
fernet = Fernet(FERNET_KEY)

class User(db.Model, UserMixin):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(255), unique=True, nullable=False)
    password_hash = db.Column(db.String(512), nullable=False)
    role = db.Column(db.String(50), nullable=False, default="user")
    bio_enc = db.Column(db.LargeBinary)

    failed_login_attempts = db.Column(db.Integer, default=0)
    locked_until = db.Column(db.DateTime)
    session_version = db.Column(db.Integer, default=0)
    last_password_change = db.Column(db.DateTime)
    last_login = db.Column(db.DateTime)

    def set_password(self, password):
        self.password_hash = argon2.hash(password)
        self.last_password_change = datetime.utcnow()
        self.session_version += 1

    def check_password(self, password):
        return argon2.verify(password, self.password_hash)

    def set_bio(self, bio):
        self.bio_enc = fernet.encrypt(bio.encode())

    def get_bio(self):
        return fernet.decrypt(self.bio_enc).decode() if self.bio_enc else ""

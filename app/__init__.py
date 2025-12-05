from flask import Flask
from flask_sqlalchemy import SQLAlchemy
from flask_login import LoginManager
from flask_wtf import CSRFProtect
from flask_session import Session
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from flask_talisman import Talisman

from config import Config

db = SQLAlchemy()
login_manager = LoginManager()
csrf = CSRFProtect()
sess = Session()
limiter = Limiter(key_func=get_remote_address)
talisman = Talisman

def create_app():
    app = Flask(__name__, static_folder='static', template_folder='templates')
    app.config.from_object(Config)

    db.init_app(app)
    login_manager.init_app(app)
    csrf.init_app(app)
    sess.init_app(app)
    limiter.init_app(app)

    talisman(app, content_security_policy=app.config.get('CONTENT_SECURITY_POLICY'))

    login_manager.login_view = 'main.login'
    login_manager.session_protection = "strong"

    from .routes import main
    app.register_blueprint(main)

    with app.app_context():
        from .models import User
        db.create_all()

        if User.query.count() == 0:
            seeds = [
                {"username": "user1@email.com", "password": "Userpass!23", "role": "user", "bio": "I'm a basic user"},
                {"username": "mod1@email.com", "password": "Modpass!23", "role": "moderator", "bio": "I'm a moderator"},
                {"username": "admin1@email.com", "password": "Adminpass!23", "role": "admin", "bio": "I'm an administrator"}
            ]
            for s in seeds:
                u = User(username=s["username"], role=s["role"], bio=s["bio"])
                u.set_password(s["password"])
                db.session.add(u)
            db.session.commit()

    return app


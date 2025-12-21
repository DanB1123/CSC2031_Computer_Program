import logging
from logging.handlers import RotatingFileHandler
from flask import Flask, render_template_string
from flask_sqlalchemy import SQLAlchemy
from flask_login import LoginManager
from flask_wtf import CSRFProtect
from flask_session import Session
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from flask_talisman import Talisman
from config import DevelopmentConfig, ProductionConfig
import os

db = SQLAlchemy()
login_manager = LoginManager()
csrf = CSRFProtect()
sess = Session()
limiter = Limiter(key_func=get_remote_address)

def create_app():
    app = Flask(__name__, static_folder="static", template_folder="templates")

    env = os.environ.get("FLASK_ENV", "development")
    app.config.from_object(ProductionConfig if env == "production" else DevelopmentConfig)

    db.init_app(app)
    login_manager.init_app(app)
    csrf.init_app(app)
    sess.init_app(app)
    limiter.init_app(app)
    Talisman(app, content_security_policy=app.config["CONTENT_SECURITY_POLICY"])

    login_manager.login_view = "main.login"

    from .routes import main
    app.register_blueprint(main)

    with app.app_context():
        db.create_all()

    handler = RotatingFileHandler("security.log", maxBytes=1_000_000, backupCount=5)
    handler.setLevel(logging.INFO)
    handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(message)s"))
    app.logger.addHandler(handler)

    @app.errorhandler(400)
    @app.errorhandler(403)
    @app.errorhandler(404)
    @app.errorhandler(500)
    def error_handler(error):
        return render_template_string(
            "{% extends 'base.html' %}{% block content %}"
            "<h2>Error {{code}}</h2><p>Request could not be processed.</p>"
            "{% endblock %}",
            code=getattr(error, "code", 500)
        ), getattr(error, "code", 500)

    return app


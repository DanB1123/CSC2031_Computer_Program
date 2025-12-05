class Config:
    DEBUG = True
    SECRET_KEY = 'supersecretkey'
    SQLALCHEMY_DATABASE_URI = 'sqlite:///site.db'
    SQLALCHEMY_TRACK_MODIFICATIONS = False

    SESSION_COOKIE_SECURE = True
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = 'Lax'
    PERMANENT_SESSION_LIFETIME = 1800

    MAX_FAILED_LOGIN_ATTEMPTS = 5
    ACCOUNT_LOCK_SECONDS = 15 * 60

    PASSWORD_MIN_LENGTH = 10
    PASSWORD_BLACKLIST = [
        "Password123$",
        "Qwerty123!",
        "Adminadmin1@",
        "weLcome123!"
    ]

    CONTENT_SECURITY_POLICY = {
        'default-src': ["'self'"]
    }

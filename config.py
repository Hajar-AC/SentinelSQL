"""Configuration centralisée de l'application Flask."""
import os


def _flag(name):
    """Variable booléenne facultative : None si absente, sinon True pour « 1 »."""
    value = os.environ.get(name)
    return None if value is None else value.strip() == "1"


class Config:
    SECRET_KEY = os.environ.get("SECRET_KEY")
    ADMIN_TOKEN = os.environ.get("ADMIN_TOKEN")   # protège /history, /api/history, /api/stats
    MAX_CONTENT_LENGTH = 64 * 1024
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    SESSION_COOKIE_SECURE = os.environ.get("SESSION_COOKIE_SECURE", "0") == "1"
    JSON_AS_ASCII = False
    RATELIMIT_PER_MINUTE = int(os.environ.get("RATE_LIMIT", "60"))
    # SecureLogin : connexion obligatoire (None = active hors tests ; LOGIN_REQUIRED=0 la coupe).
    LOGIN_REQUIRED = _flag("LOGIN_REQUIRED")
    # Comptes de démonstration créés au démarrage et affichés sur la page de connexion.
    SECURELOGIN_DEMO_ACCOUNTS = _flag("SECURELOGIN_DEMO_ACCOUNTS") is not False
    SHOW_DEMO_ACCOUNTS = _flag("SHOW_DEMO_ACCOUNTS") is not False

class TestingConfig(Config):
    TESTING = True
    WTF_CSRF_ENABLED = False

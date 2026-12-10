"""Factory Flask et configuration commune de SQL Shield.

Les routes sont organisées en Blueprints et la logique métier reste dans
app.services. Les requêtes analysées sont toujours traitées comme du texte.
"""

import hmac
import logging
import os
import secrets
from pathlib import Path
import threading
import time
from collections import defaultdict, deque
from datetime import datetime

from flask import Flask, jsonify, redirect, render_template, request, session, url_for
from dotenv import load_dotenv

# Charger .env avant l'import de Config, dont les attributs lisent l'environnement.
load_dotenv(Path(__file__).resolve().parents[1] / ".env")

from config import Config
from src.config import MAX_QUERY_LENGTH
from src.predict import SQLInjectionDetector
from app.services import history_service
from src import securelogin

log = logging.getLogger("sql_shield")

# Compatibilité avec les tests et les anciens imports `from app import app`.
# Les routes consultent get_detector() à chaque requête : le remplacement de
# cette variable en test reste donc possible sans reconstruire l'application.
detector = None
app = None

RATE_LIMIT = int(os.environ.get("RATE_LIMIT", "60"))
RATE_WINDOW = 60.0
_hits = defaultdict(deque)
_hits_lock = threading.Lock()

CSP = (
    "default-src 'self'; "
    "style-src 'self' https://fonts.googleapis.com; "
    "style-src-attr 'unsafe-inline'; "
    "font-src https://fonts.gstatic.com; "
    "img-src 'self' data:; "
    "script-src 'self'; "
    "object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'"
)

def get_detector():
    """Retourne le détecteur actif (point d'injection pour les tests)."""
    return detector


def _log_result(result, source):
    """L'échec d'écriture de l'historique ne doit pas annuler une détection."""
    try:
        history_service.record(result, source=source)
    except Exception:
        log.exception("Écriture de l'historique impossible")


def csrf_token():
    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_hex(32)
    return session["csrf_token"]


def csrf_valid():
    sent = request.form.get("csrf_token", "")
    expected = session.get("csrf_token", "")
    return bool(sent) and bool(expected) and hmac.compare_digest(sent, expected)


def rate_limited():
    """Limite le nombre de requêtes par IP sur une fenêtre glissante."""
    now = time.monotonic()
    key = request.remote_addr or "?"
    with _hits_lock:
        window = _hits[key]
        while window and now - window[0] > RATE_WINDOW:
            window.popleft()
        if len(window) >= RATE_LIMIT:
            return True
        window.append(now)
        if len(_hits) > 10_000:
            inactive = [key for key, values in _hits.items()
                        if not values or now - values[-1] > RATE_WINDOW]
            for inactive_key in inactive:
                del _hits[inactive_key]
        return False


# SecureLogin : routes ouvertes sans connexion, et routes ouvertes à tout compte connecté.
PUBLIC_ENDPOINTS = {"static", "auth.login", "auth.logout",
                    "detection.health", "detection.api_predict", "detection.api_batch"}
USER_ENDPOINTS = {"auth.espace"}

JOURS = ["lundi", "mardi", "mercredi", "jeudi", "vendredi", "samedi", "dimanche"]
MOIS = ["janvier", "février", "mars", "avril", "mai", "juin", "juillet", "août",
        "septembre", "octobre", "novembre", "décembre"]


def login_required(application):
    """Connexion obligatoire sauf LOGIN_REQUIRED=0 ; coupée par défaut en mode TESTING."""
    value = application.config.get("LOGIN_REQUIRED")
    if value is None:
        return not application.config.get("TESTING")
    return bool(value)


def date_fr(value):
    """« 2026-11-26 14:05:00 » -> « jeudi 26 novembre 2026 »."""
    try:
        moment = value if isinstance(value, datetime) else datetime.fromisoformat(str(value))
    except ValueError:
        return str(value or "—")
    return f"{JOURS[moment.weekday()]} {moment.day} {MOIS[moment.month - 1]} {moment.year}"


def _error_response(code, message):
    if request.path.startswith("/api/") or request.path == "/health":
        return jsonify(error=message), code
    return render_template("error.html", code=code, message=message), code


PLACEHOLDER_SECRETS = {"replace-with-a-long-random-secret", "changeme", "change-me", "secret"}


def _check_secret_key(application):
    """Refuse les clés d'exemple et, si REQUIRE_SECRET_KEY=1, l'absence de clé.

    Une clé aléatoire par processus casse le CSRF dès qu'il y a plusieurs workers.
    """
    key = application.config.get("SECRET_KEY")
    testing = application.config.get("TESTING")
    if key and str(key).strip().lower() in PLACEHOLDER_SECRETS and not testing:
        raise RuntimeError(
            "SECRET_KEY utilise la valeur d'exemple de .env.example : "
            "générez-en une avec python -c \"import secrets; print(secrets.token_hex(32))\".")
    if not key:
        if os.environ.get("REQUIRE_SECRET_KEY") == "1" and not testing:
            raise RuntimeError("SECRET_KEY est obligatoire (REQUIRE_SECRET_KEY=1).")
        if not testing:
            log.warning("SECRET_KEY absente : clé aléatoire par processus "
                        "(CSRF invalide entre plusieurs workers).")
        application.config["SECRET_KEY"] = secrets.token_hex(32)
    elif os.environ.get("REQUIRE_SECRET_KEY") == "1" and not testing and len(str(key)) < 32:
        raise RuntimeError("SECRET_KEY doit contenir au moins 32 caractères en mode strict.")


def create_app(config=None, detector_instance=None):
    """Construit une instance Flask indépendante et enregistre ses Blueprints."""
    global detector

    application = Flask(__name__, instance_relative_config=True)
    application.config.from_object(Config)
    if config:
        application.config.update(config)
    _check_secret_key(application)

    if detector_instance is not None:
        detector = detector_instance
    elif detector is None:
        try:
            detector = SQLInjectionDetector()
        except (FileNotFoundError, ValueError, ImportError) as exc:
            log.warning("Modèle non chargé : %s", exc)
            detector = None

    if not application.config.get("ADMIN_TOKEN") and os.environ.get("REQUIRE_ADMIN_TOKEN") == "1" and not application.config.get("TESTING"):
        raise RuntimeError("ADMIN_TOKEN est obligatoire (REQUIRE_ADMIN_TOKEN=1).")
    if not application.config.get("ADMIN_TOKEN") and not application.config.get("TESTING"):
        log.warning("ADMIN_TOKEN absent : l'historique et les statistiques sont accessibles "
                    "sans authentification. Définissez ADMIN_TOKEN avant toute exposition publique.")

    if os.environ.get("TRUST_PROXY") == "1":
        from werkzeug.middleware.proxy_fix import ProxyFix
        application.wsgi_app = ProxyFix(
            application.wsgi_app, x_for=1, x_proto=1, x_host=1
        )
    # === Cache-busting des assets statiques ===
    @application.template_filter("asset_url")
    def asset_url(filename):
        """URL statique avec paramètre de version = timestamp du fichier.
        Force le navigateur à recharger le fichier quand il change."""
        path = os.path.join(application.static_folder, filename)
        try:
            version = int(os.path.getmtime(path))
        except OSError:
            version = 0
        return url_for("static", filename=filename) + f"?v={version}"

    @application.after_request
    def set_security_headers(response):
        response.headers["Content-Security-Policy"] = CSP
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
        if request.path.startswith("/api/") or request.path == "/health":
            response.headers["Cache-Control"] = "no-store"
        return response

    @application.before_request
    def login_gate():
        """SecureLogin : la console exige une session admin (ou le jeton ADMIN_TOKEN pour l'API)."""
        from app.auth import current_user, session_is_admin, token_valid

        if not login_required(application):
            return None
        endpoint = request.endpoint
        if endpoint is None or endpoint in PUBLIC_ENDPOINTS:
            return None
        user = current_user()
        if endpoint in USER_ENDPOINTS and user:
            return None
        if endpoint not in USER_ENDPOINTS and (session_is_admin() or token_valid()):
            return None
        api = request.path.startswith("/api/")
        if user:
            if api:
                return jsonify(error="Accès réservé à l'administrateur."), 403
            return render_template("acces_refuse.html", user=user), 403
        if api:
            return jsonify(error="Authentification requise."), 401
        target = request.full_path if request.query_string else request.path
        return redirect(url_for("auth.login", next=target if request.method == "GET" else None))

    @application.context_processor
    def inject_globals():
        from app.auth import current_user

        return {
            "csrf_token": csrf_token,
            "model_ready": get_detector() is not None,
            "max_query_length": MAX_QUERY_LENGTH,
            "current_user": current_user(),
        }

    application.add_template_filter(date_fr, "date_fr")

    @application.template_filter("heure")
    def heure_filter(value):
        text = str(value or "")
        return text[11:19] if len(text) >= 19 else (text or "—")

    @application.template_filter("pct")
    def pct_filter(value):
        try:
            return f"{float(value) * 100:.2f}".replace(".", ",") + " %"
        except (TypeError, ValueError):
            return "—"

    @application.errorhandler(400)
    def bad_request(error):
        return _error_response(400, getattr(error, "description", None) or "Requête invalide.")

    @application.errorhandler(401)
    def unauthorized(_error):
        return _error_response(401, "Authentification requise.")

    @application.errorhandler(403)
    def forbidden(_error):
        return _error_response(403, "Accès refusé.")

    @application.errorhandler(404)
    def not_found(_error):
        return _error_response(404, "Page introuvable.")

    @application.errorhandler(405)
    def method_not_allowed(_error):
        return _error_response(405, "Méthode non autorisée.")

    @application.errorhandler(413)
    def too_large(_error):
        return _error_response(413, "Requête trop volumineuse (64 Ko maximum).")

    @application.errorhandler(500)
    def server_error(_error):
        return _error_response(500, "Erreur interne du serveur.")

    # Un seul gestionnaire SQLite est initialisé pour toute l'application.
    history_service.initialize()
    securelogin.init_db(seed_demo=application.config.get("SECURELOGIN_DEMO_ACCOUNTS", True))

    from app.routes.dashboard import dashboard_bp
    from app.routes.detection import detection_bp
    from app.routes.history import history_bp
    from app.routes.model import model_bp
    from app.routes.auth import auth_bp
    from app.routes.security import security_bp
    from app.routes.waf_demo import waf_demo_bp

    application.register_blueprint(dashboard_bp)
    application.register_blueprint(detection_bp)
    application.register_blueprint(history_bp)
    application.register_blueprint(model_bp)
    application.register_blueprint(auth_bp)
    application.register_blueprint(security_bp)
    application.register_blueprint(waf_demo_bp)

    return application


# Instance WSGI par défaut : compatibilité `python app.py`, Flask CLI et tests.
app = create_app()

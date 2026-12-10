"""SecureLogin : connexion, déconnexion et espace utilisateur.

Toutes les saisies passent par le détecteur hybride avant la base des comptes
(voir src.securelogin.attempt_login). Les formulaires sont protégés par le jeton
CSRF de l'application et par la limite de débit par adresse IP.
"""
from datetime import datetime
from urllib.parse import urlsplit

from flask import Blueprint, abort, current_app, redirect, render_template, request, session, url_for

from app import csrf_valid, get_detector, rate_limited
from app.auth import current_user
from src import securelogin

auth_bp = Blueprint("auth", __name__)

STATUS_CODES = {"vide": 400, "echoue": 401, "intrusion": 403, "verrouille": 429}


def safe_next(target):
    """N'accepte qu'un chemin local (évite les redirections ouvertes vers un autre site)."""
    if not isinstance(target, str) or not target.startswith("/") or len(target) > 500:
        return None
    # Caractères de contrôle et espaces refusés : « /\t/site » devient « //site » dans un navigateur.
    if any(ord(c) <= 32 or ord(c) == 127 for c in target) or "\\" in target:
        return None
    parts = urlsplit(target)
    if target.startswith("//") or parts.scheme or parts.netloc:
        return None
    return target


def home_for(user, next_url=None):
    if user and user.get("role") == securelogin.ROLE_ADMIN:
        return safe_next(next_url) or url_for("dashboard.dashboard")
    return url_for("auth.espace")


def _render_login(result=None, username="", next_url="", status=200, message=None):
    return render_template(
        "login.html", result=result, username=username, next_url=safe_next(next_url) or "",
        message=message, demo_accounts=securelogin.DEMO_ACCOUNTS if current_app.config.get(
            "SHOW_DEMO_ACCOUNTS", True) else [],
        max_failures=securelogin.MAX_FAILURES, window=securelogin.WINDOW_MINUTES), status


@auth_bp.route("/login", methods=["GET", "POST"])
def login():
    user = current_user()
    if request.method == "GET":
        if user:
            return redirect(home_for(user, request.args.get("next")))
        notice = "Vous êtes déconnecté(e)." if request.args.get("bye") else None
        return _render_login(next_url=request.args.get("next", ""), message=notice)

    username = request.form.get("username", "")
    password = request.form.get("password", "")
    next_url = request.form.get("next", "")
    if not csrf_valid():
        return _render_login(username="", next_url=next_url, status=400,
                             message="Session expirée : rechargez la page et réessayez.")
    if rate_limited():
        return _render_login(username="", next_url=next_url, status=429,
                             message="Trop de tentatives : patientez une minute.")

    result = securelogin.attempt_login(username, password, get_detector(), source="formulaire",
                                       ip=request.remote_addr or "")
    if result.status == "reussi":
        # Nouvelle session : rien de la session anonyme n'est conservé (fixation de session).
        session.clear()
        session["user"] = {
            "name": result.username,
            "role": result.role,
            "login_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "previous_login": result.previous_login or "",
        }
        return redirect(home_for(session["user"], next_url))

    # L'identifiant d'une attaque n'est pas réaffiché dans le champ.
    shown = "" if result.status == "intrusion" else username
    return _render_login(result=result, username=shown, next_url=next_url,
                         status=STATUS_CODES.get(result.status, 400))


@auth_bp.post("/logout")
def logout():
    if not csrf_valid():
        abort(400)
    session.clear()
    return redirect(url_for("auth.login", bye=1))


@auth_bp.get("/espace")
def espace():
    user = current_user()
    if user is None:
        return redirect(url_for("auth.login"))
    return render_template("espace.html", user=user)

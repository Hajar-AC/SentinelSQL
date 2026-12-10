"""Protection des routes d'administration (historique, statistiques, console).

Depuis SecureLogin, la console s'ouvre avec une session : un compte de rôle
``admin`` connecté par /login est administrateur. Le jeton reste accepté pour
les scripts et l'API (voir ci-dessous).

Si ``ADMIN_TOKEN`` est définie (variable d'environnement ou configuration), les routes
qui exposent les requêtes déjà analysées exigent ce jeton :

  - navigateur : authentification HTTP Basic (identifiant libre, mot de passe = jeton) ;
  - API        : en-tête ``Authorization: Bearer <jeton>`` ou ``X-Admin-Token: <jeton>``.

Sans ``ADMIN_TOKEN``, le comportement historique est conservé (accès libre) : un
avertissement est journalisé au démarrage, car l'historique contient les requêtes brutes.
"""
import base64
import binascii
import hmac

from flask import Response, current_app, jsonify, request, session


def admin_token():
    return str(current_app.config.get("ADMIN_TOKEN") or "")


def _supplied_token():
    header = request.headers.get("Authorization", "")
    scheme, _, value = header.partition(" ")
    scheme = scheme.lower()
    if scheme == "bearer" and value.strip():
        return value.strip()
    if scheme == "basic" and value.strip():
        try:
            decoded = base64.b64decode(value.strip(), validate=True).decode("utf-8")
        except (binascii.Error, UnicodeDecodeError, ValueError):
            return ""
        return decoded.partition(":")[2]
    return request.headers.get("X-Admin-Token", "").strip()


def current_user():
    """Utilisateur connecté par SecureLogin (dictionnaire de session) ou None."""
    user = session.get("user")
    return user if isinstance(user, dict) and user.get("name") else None


def session_is_admin():
    user = current_user()
    return bool(user) and user.get("role") == "admin"


def token_valid():
    """Vrai seulement si un jeton est configuré ET que le jeton fourni est correct."""
    expected = admin_token()
    if not expected:
        return False
    supplied = _supplied_token()
    return bool(supplied) and hmac.compare_digest(supplied.encode(), expected.encode())


def is_admin():
    """Vrai pour une session admin, un jeton correct, ou si aucune protection n'est configurée."""
    if session_is_admin():
        return True
    if not admin_token():
        return True
    return token_valid()


def require_admin():
    """Fonction ``before_request`` du blueprint d'historique."""
    if is_admin():
        return None
    if request.path.startswith("/api/"):
        response = jsonify(error="Authentification requise.")
    else:
        response = Response("Authentification requise.", mimetype="text/plain")
    response.status_code = 401
    response.headers["WWW-Authenticate"] = 'Basic realm="SQL Shield", charset="UTF-8"'
    return response

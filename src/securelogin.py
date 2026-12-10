"""SecureLogin : connexion protégée par le détecteur hybride de SQL Shield.

Chaque tentative de connexion passe par le même détecteur que la page Analyser
(ML XGBoost OU signatures Regex), AVANT toute requête vers la base des comptes.

Principes appliqués (défense en profondeur) :
  - requêtes SQL toujours paramétrées : la saisie n'est jamais insérée dans le SQL ;
  - mots de passe stockés hachés (PBKDF2-SHA256, sel aléatoire), jamais en clair ;
  - le mot de passe saisi n'est enregistré QUE pour une tentative détectée comme
    une attaque (charge utilisée par l'attaquant) ; jamais pour une connexion
    normale ni pour un simple échec ;
  - verrouillage temporaire d'un identifiant après plusieurs échecs rapprochés ;
  - le modèle ML est une couche de détection en plus, pas le seul mécanisme.
"""

import hashlib
import hmac
import json
import os
import re
import sqlite3
from contextlib import closing
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path

from src.config import MAX_QUERY_LENGTH, ROOT_DIR
from src.features import strong_signals

DB_PATH = Path(os.environ.get("SECURELOGIN_DB_PATH", ROOT_DIR / "instance" / "securelogin.db"))

ITERATIONS = 200_000       # PBKDF2-SHA256 (stocké par compte : peut être relevé plus tard)
MAX_FAILURES = 3           # échecs tolérés sur un même identifiant…
WINDOW_MINUTES = 2         # …dans cette fenêtre avant verrouillage temporaire
MAX_STORED = 200           # longueur conservée dans le journal

ROLE_ADMIN = "admin"
ROLE_USER = "utilisateur"

# Comptes fictifs de démonstration : (identifiant, mot de passe, rôle).
DEMO_ACCOUNTS = [
    ("user01", "soleil2026", ROLE_USER),
    ("user02", "atlas2026", ROLE_USER),
    ("user03", "medina2026", ROLE_USER),
    ("admin", "admin2026", ROLE_ADMIN),
]

EV_SUCCESS = "Connexion réussie"
EV_FAILURE = "Identifiants invalides"
EV_LOCKED = "Compte verrouillé"
EV_INJECTION = "Injection SQL bloquée"
EV_BRUTE = "Tentatives répétées"
ATTEMPTS = (EV_SUCCESS, EV_FAILURE, EV_LOCKED, EV_INJECTION)
ALERTS = (EV_INJECTION, EV_BRUTE, EV_LOCKED)

FIELD_USERNAME = "identifiant"
FIELD_PASSWORD = "mot de passe"

# Scénario rejoué depuis la page Sécurité (événements marqués « simulation »).
DEMO_SCENARIO = [
    ("user01", "soleil2026"),
    ("user03", "mauvais1"),
    ("user03", "mauvais2"),
    ("user03", "mauvais3"),
    ("admin' --", "x"),
    ("' or 1=1 --", "x"),
    ("1' union select null, version() --", "x"),
    ("1'and 9970=3409", "x"),
    ("user02", "' or '1'='1"),
    ("O'Brien", "bonjour"),
    ("user02", "atlas2026"),
    ("1; drop table users", "x"),
]


# ==========================================================
# Base SQLite
# ==========================================================

def _now():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def _connect():
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DB_PATH, timeout=10)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA busy_timeout = 10000")
    return conn


def hash_password(password, salt, iterations=None):
    return hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt,
                               int(iterations or ITERATIONS))


def init_db(seed_demo=True):
    """Crée les tables et, si demandé, les comptes de démonstration absents."""
    with closing(_connect()) as conn:
        try:
            conn.execute("PRAGMA journal_mode = WAL")
        except sqlite3.DatabaseError:
            pass
    with closing(_connect()) as conn, conn:
        conn.executescript("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                role TEXT NOT NULL,
                salt BLOB NOT NULL,
                password_hash BLOB NOT NULL,
                iterations INTEGER NOT NULL,
                created_at TEXT NOT NULL,
                last_login_at TEXT
            );
            CREATE TABLE IF NOT EXISTS login_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                created_at TEXT NOT NULL,
                source TEXT NOT NULL,
                ip TEXT NOT NULL DEFAULT '',
                username_input TEXT NOT NULL DEFAULT '',
                event TEXT NOT NULL,
                result TEXT NOT NULL,
                field TEXT,
                score_username REAL,
                score_password REAL,
                decision_source TEXT NOT NULL DEFAULT '',
                patterns TEXT NOT NULL DEFAULT '[]',
                password_used TEXT,
                target TEXT
            );
            CREATE INDEX IF NOT EXISTS idx_login_events_user ON login_events (username_input, event, created_at);
            CREATE INDEX IF NOT EXISTS idx_login_events_event ON login_events (event);
        """)
        if seed_demo:
            for username, password, role in DEMO_ACCOUNTS:
                if conn.execute("SELECT 1 FROM users WHERE username = ?", (username,)).fetchone():
                    continue
                salt = os.urandom(16)
                conn.execute(
                    "INSERT INTO users (username, role, salt, password_hash, iterations, created_at)"
                    " VALUES (?, ?, ?, ?, ?, ?)",
                    (username, role, salt, hash_password(password, salt), ITERATIONS, _now()))


# ==========================================================
# Journal des événements
# ==========================================================

def record_event(event, result, *, username="", source="formulaire", ip="", field=None,
                 score_username=None, score_password=None, decision_source="", patterns=(),
                 password_used=None, target=None):
    with closing(_connect()) as conn, conn:
        conn.execute(
            "INSERT INTO login_events (created_at, source, ip, username_input, event, result, field,"
            " score_username, score_password, decision_source, patterns, password_used, target)"
            " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (_now(), source, (ip or "")[:64], (username or "")[:MAX_STORED], event, result, field,
             score_username, score_password, decision_source,
             json.dumps(list(patterns), ensure_ascii=False),
             password_used[:MAX_STORED] if password_used else None, target))


def _event_item(row):
    item = dict(row)
    try:
        item["patterns"] = json.loads(item.get("patterns") or "[]")
    except ValueError:
        item["patterns"] = []
    item["time"] = (item.get("created_at") or "")[11:]
    return item


def list_events(limit=None, events=None):
    sql, params = "SELECT * FROM login_events", []
    if events:
        sql += " WHERE event IN (%s)" % ",".join("?" * len(events))
        params.extend(events)
    sql += " ORDER BY id DESC"
    if limit:
        sql += " LIMIT ?"
        params.append(int(limit))
    with closing(_connect()) as conn:
        return [_event_item(r) for r in conn.execute(sql, params)]


def get_event(event_id):
    with closing(_connect()) as conn:
        row = conn.execute("SELECT * FROM login_events WHERE id = ?", (int(event_id),)).fetchone()
    return _event_item(row) if row else None


def clear_events():
    with closing(_connect()) as conn, conn:
        return conn.execute("DELETE FROM login_events").rowcount


def recent_failures(username):
    since = (datetime.now() - timedelta(minutes=WINDOW_MINUTES)).strftime("%Y-%m-%d %H:%M:%S")
    with closing(_connect()) as conn:
        return conn.execute(
            "SELECT COUNT(*) FROM login_events WHERE username_input = ? AND event = ?"
            " AND created_at >= ?", ((username or "")[:MAX_STORED], EV_FAILURE, since)).fetchone()[0]


def summary():
    """Compteurs pour la page Sécurité."""
    with closing(_connect()) as conn:
        by_event = {r["event"]: r["n"] for r in conn.execute(
            "SELECT event, COUNT(*) AS n FROM login_events GROUP BY event")}
        by_field = {r["field"]: r["n"] for r in conn.execute(
            "SELECT field, COUNT(*) AS n FROM login_events WHERE event = ? GROUP BY field",
            (EV_INJECTION,))}
        by_decision = {r["decision_source"]: r["n"] for r in conn.execute(
            "SELECT decision_source, COUNT(*) AS n FROM login_events WHERE event = ?"
            " AND decision_source != '' GROUP BY decision_source", (EV_INJECTION,))}
        on_admin = conn.execute(
            "SELECT COUNT(*) FROM login_events WHERE event = ? AND target LIKE ?",
            (EV_INJECTION, "%administrateur%")).fetchone()[0]
    return {
        "attempts": sum(by_event.get(e, 0) for e in ATTEMPTS),
        "success": by_event.get(EV_SUCCESS, 0),
        "failures": by_event.get(EV_FAILURE, 0),
        "injections": by_event.get(EV_INJECTION, 0),
        "brute": by_event.get(EV_BRUTE, 0) + by_event.get(EV_LOCKED, 0),
        "by_event": by_event,
        "by_field": by_field,
        "by_decision": by_decision,
        "on_admin": on_admin,
    }


# ==========================================================
# Comptes
# ==========================================================

def list_users():
    with closing(_connect()) as conn:
        return [dict(r) for r in conn.execute(
            "SELECT username, role, created_at, last_login_at FROM users ORDER BY role, username")]


def _user_row(username):
    with closing(_connect()) as conn:
        return conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()


def verify_credentials(username, password):
    """Retourne la ligne du compte si les identifiants sont valides, sinon None.

    Requête paramétrée : la saisie n'est jamais insérée dans le texte SQL.
    """
    row = _user_row(username)
    if row is None:
        hash_password(password, b"\x00" * 16)    # même durée de calcul si le compte n'existe pas
        return None
    if hmac.compare_digest(hash_password(password, row["salt"], row["iterations"]), row["password_hash"]):
        return row
    return None


def target_of(username_input, field):
    """Devine le compte visé (ex. « admin' -- » vise le compte admin)."""
    name = None
    if field == FIELD_PASSWORD:
        name = username_input.strip() if _user_row(username_input.strip()) else None
    else:
        match = re.match(r"\s*([\w.@-]+)", username_input or "")
        name = match.group(1) if match and _user_row(match.group(1)) else None
    if name:
        row = _user_row(name)
        return f"{name} (espace administrateur)" if row["role"] == ROLE_ADMIN else name
    if (username_input or "").lstrip().startswith(("'", '"')):
        return "contournement de l'authentification"
    return "inconnue"


# ==========================================================
# Analyse d'un champ par le détecteur hybride
# ==========================================================

@dataclass
class FieldVerdict:
    attack: bool = False
    score: float = None
    decision_source: str = ""
    patterns: list = field(default_factory=list)


def analyse_field(detector, text):
    """Verdict hybride sur une saisie. Sans modèle chargé : signatures Regex seules."""
    text = (text or "")[:MAX_QUERY_LENGTH]
    if not text.strip():
        return FieldVerdict()
    if detector is None:
        patterns = list(strong_signals(text))
        return FieldVerdict(bool(patterns), None, "regex" if patterns else "none", patterns)
    try:
        result = detector.predict(text)
    except ValueError:
        return FieldVerdict()
    return FieldVerdict(bool(result["prediction"]), float(result["score"]),
                        result.get("decision_source", ""), list(result.get("matched_strong_patterns", [])))


# ==========================================================
# Tentative de connexion
# ==========================================================

@dataclass
class LoginResult:
    status: str          # "reussi", "echoue", "intrusion", "verrouille", "vide"
    message: str
    username: str = ""
    role: str = None
    previous_login: str = None
    field: str = None
    brute_force: bool = False
    username_verdict: FieldVerdict = None
    password_verdict: FieldVerdict = None


def attempt_login(username, password, detector, source="formulaire", ip=""):
    """Parcours complet d'une tentative de connexion.

    1. le détecteur hybride analyse les deux champs, avant toute requête SQL ;
    2. identifiant suspect -> intrusion bloquée, aucune requête vers les comptes ;
    3. trop d'échecs récents -> identifiant verrouillé temporairement ;
    4. vérification par requête paramétrée et comparaison du hachage ;
    5. échec + mot de passe suspect -> intrusion par le champ mot de passe.
       (Un mot de passe atypique mais correct n'est pas une attaque : un mot de passe
       fort peut contenir ' # --. Il n'est alors ni bloqué ni enregistré.)
    Le mot de passe saisi n'est enregistré que dans les cas 2 et 5.
    """
    username = username if isinstance(username, str) else ""
    password = password if isinstance(password, str) else ""
    if not username.strip() or not password:
        return LoginResult("vide", "Saisissez un identifiant et un mot de passe.")

    vu = analyse_field(detector, username)
    vp = analyse_field(detector, password)
    login = username.strip()
    # Les compteurs d'échecs portent sur l'identifiant normalisé : « user03 » et
    # « user03  » partagent le même verrouillage.
    common = dict(username=login, source=source, ip=ip,
                  score_username=vu.score, score_password=vp.score)

    def intrusion(field_name, verdict):
        # Pour une attaque, la saisie brute est conservée telle quelle (preuve).
        record_event(EV_INJECTION, "Bloqué", field=field_name, decision_source=verdict.decision_source,
                     patterns=verdict.patterns, password_used=password,
                     target=target_of(username, field_name), **{**common, "username": username})
        return LoginResult("intrusion", "Tentative d'intrusion détectée. Accès refusé.",
                           username=username, field=field_name,
                           username_verdict=vu, password_verdict=vp)

    if vu.attack:
        return intrusion(FIELD_USERNAME, vu)

    if recent_failures(login) >= MAX_FAILURES:
        record_event(EV_LOCKED, "Bloqué", **common)
        return LoginResult("verrouille", f"Trop de tentatives échouées. Réessayez dans {WINDOW_MINUTES} minutes.",
                           username=username, username_verdict=vu, password_verdict=vp)

    row = verify_credentials(login, password)
    if row is not None:
        previous = row["last_login_at"]
        with closing(_connect()) as conn, conn:
            conn.execute("UPDATE users SET last_login_at = ? WHERE id = ?", (_now(), row["id"]))
        record_event(EV_SUCCESS, "Réussi", **common)
        return LoginResult("reussi", f"Bienvenue {login} !", username=login, role=row["role"],
                           previous_login=previous, username_verdict=vu, password_verdict=vp)

    if vp.attack:
        return intrusion(FIELD_PASSWORD, vp)

    record_event(EV_FAILURE, "Échoué", **common)
    brute = recent_failures(login) >= MAX_FAILURES
    if brute:
        record_event(EV_BRUTE, "Alerte", target=target_of(login, FIELD_PASSWORD), **common)
    return LoginResult("echoue", "Identifiant ou mot de passe incorrect.", username=login,
                       brute_force=brute, username_verdict=vu, password_verdict=vp)


def replay_scenario(detector):
    """Rejoue le scénario de démonstration par le même contrôle que le formulaire."""
    return [attempt_login(u, p, detector, source="simulation") for u, p in DEMO_SCENARIO]

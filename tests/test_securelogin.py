"""SecureLogin : connexion protégée, rôles, journal des intrusions et console admin."""
import re
import sqlite3
from contextlib import closing

import pytest

from src import securelogin
from src.config import SQL_MODEL_PATH
from src.features import strong_signals


class StubDetector:
    """Détecteur déterministe : signatures fortes seules (indépendant du modèle de test)."""
    threshold = 0.5
    model_name = "stub"

    def predict(self, query):
        query = query.strip()
        if not query:
            raise ValueError("vide")
        patterns = list(strong_signals(query))
        return {"query": query, "prediction": int(bool(patterns)), "score": 0.99 if patterns else 0.01,
                "decision_source": "regex+ml" if patterns else "none", "matched_strong_patterns": patterns}


@pytest.fixture()
def secure(client, tmp_path, monkeypatch):
    """Application avec connexion obligatoire et base SecureLogin temporaire."""
    import app as app_module
    main = getattr(app_module, "main", app_module)
    monkeypatch.setattr(securelogin, "DB_PATH", tmp_path / "securelogin.db")
    monkeypatch.setattr(securelogin, "ITERATIONS", 1000)          # tests rapides
    securelogin.init_db()
    monkeypatch.setattr(main, "detector", StubDetector())
    monkeypatch.setitem(client.application.config, "LOGIN_REQUIRED", True)
    return client


def _token(client):
    html = client.get("/login").get_data(as_text=True)
    return re.search(r'name="csrf_token" value="([^"]+)"', html).group(1)


def _login(client, username, password, **extra):
    return client.post("/login", data={"username": username, "password": password,
                                       "csrf_token": _token(client), **extra})


def _events():
    return securelogin.list_events()


# ---------- accès sans connexion ----------

def test_console_redirects_to_login_when_anonymous(secure):
    for path in ("/", "/detect", "/history", "/model", "/securite", "/intrusions", "/espace"):
        r = secure.get(path)
        assert r.status_code == 302 and "/login" in r.headers["Location"], path


def test_api_requires_auth_but_prediction_stays_public(secure):
    r = secure.get("/api/history")
    assert r.status_code == 401 and r.get_json() == {"error": "Authentification requise."}
    assert secure.post("/api/predict", json={"query": "SELECT 1"}).status_code == 200
    assert secure.get("/health").status_code == 200
    assert secure.get("/login").status_code == 200


def test_admin_token_still_opens_the_api(secure):
    secure.application.config["ADMIN_TOKEN"] = "jeton-de-test"
    try:
        assert secure.get("/api/stats", headers={"X-Admin-Token": "jeton-de-test"}).status_code == 200
        assert secure.get("/api/stats", headers={"X-Admin-Token": "faux"}).status_code == 401
    finally:
        secure.application.config["ADMIN_TOKEN"] = ""


# ---------- connexions normales et rôles ----------

def test_admin_login_opens_console_and_logout_closes_it(secure):
    r = _login(secure, "admin", "admin2026")
    assert r.status_code == 302 and r.headers["Location"].endswith("/")
    for path in ("/", "/detect", "/history", "/model", "/securite", "/intrusions"):
        assert secure.get(path).status_code == 200, path
    html = secure.get("/securite").get_data(as_text=True)
    assert "Se déconnecter" in html and "admin" in html
    with secure.session_transaction() as s:
        token = s["csrf_token"]
    assert secure.post("/logout", data={"csrf_token": token}).status_code == 302
    assert secure.get("/").status_code == 302


def test_user_login_goes_to_personal_space_not_console(secure):
    r = _login(secure, "user01", "soleil2026")
    assert r.status_code == 302 and r.headers["Location"].endswith("/espace")
    html = secure.get("/espace").get_data(as_text=True)
    assert "Bienvenue, user01" in html and "première connexion" in html
    assert secure.get("/").status_code == 403
    assert "Accès réservé" in secure.get("/securite").get_data(as_text=True)
    assert secure.get("/api/history").status_code == 403


def test_previous_login_is_shown(secure):
    _login(secure, "user02", "atlas2026")
    with secure.session_transaction() as s:
        s.clear()
    _login(secure, "user02", "atlas2026")
    assert "première connexion" not in secure.get("/espace").get_data(as_text=True)


def test_next_parameter_cannot_redirect_to_another_site(secure):
    r = _login(secure, "admin", "admin2026", next="//evil.example/phish")
    assert r.headers["Location"].endswith("/") and "evil" not in r.headers["Location"]
    with secure.session_transaction() as s:
        s.clear()
    r = _login(secure, "admin", "admin2026", next="/history?verdict=attack")
    assert r.headers["Location"].endswith("/history?verdict=attack")


def test_login_requires_csrf(secure):
    r = secure.post("/login", data={"username": "admin", "password": "admin2026"})
    assert r.status_code == 400 and "Session expirée" in r.get_data(as_text=True)
    assert _events() == []


def test_empty_fields(secure):
    r = _login(secure, "  ", "")
    assert r.status_code == 400 and "Saisissez un identifiant" in r.get_data(as_text=True)


# ---------- attaques ----------

def test_injection_in_username_is_blocked_and_logged_with_password(secure):
    r = _login(secure, "admin' --", "nimporte")
    html = r.get_data(as_text=True)
    assert r.status_code == 403 and "Tentative d’intrusion détectée" in html
    with secure.session_transaction() as s:
        assert "user" not in s
    event = _events()[0]
    assert event["event"] == securelogin.EV_INJECTION and event["field"] == "identifiant"
    assert event["password_used"] == "nimporte"
    assert event["target"] == "admin (espace administrateur)"
    assert event["patterns"] and event["decision_source"] == "regex+ml"


def test_injection_in_password_is_blocked(secure):
    r = _login(secure, "user02", "' or '1'='1")
    assert r.status_code == 403
    event = _events()[0]
    assert event["field"] == "mot de passe" and event["target"] == "user02"
    assert event["password_used"] == "' or '1'='1"


def test_tautology_without_account_targets_authentication_bypass(secure):
    _login(secure, "' or 1=1 --", "x")
    assert _events()[0]["target"] == "contournement de l'authentification"


def test_password_is_never_stored_for_normal_or_failed_logins(secure):
    _login(secure, "user01", "soleil2026")
    with secure.session_transaction() as s:
        s.clear()
    _login(secure, "user01", "mauvais")
    assert [e["password_used"] for e in _events()] == [None, None]
    with closing(sqlite3.connect(securelogin.DB_PATH)) as conn:
        dump = "\n".join(conn.iterdump())
    assert "soleil2026" not in dump and "mauvais" not in dump


def test_passwords_are_hashed(secure):
    with closing(sqlite3.connect(securelogin.DB_PATH)) as conn:
        rows = conn.execute("SELECT username, password_hash, salt FROM users").fetchall()
    assert len(rows) == len(securelogin.DEMO_ACCOUNTS)
    for _, password_hash, salt in rows:
        assert isinstance(password_hash, bytes) and len(password_hash) == 32 and len(salt) == 16


def test_brute_force_locks_the_account(secure):
    for i in range(securelogin.MAX_FAILURES):
        r = _login(secure, "user03", f"mauvais{i}")
    assert "temporairement verrouillé" in r.get_data(as_text=True)
    r = _login(secure, "user03", "medina2026")                  # bon mot de passe, mais verrouillé
    assert r.status_code == 429 and "Trop de tentatives" in r.get_data(as_text=True)
    kinds = [e["event"] for e in _events()]
    assert kinds.count(securelogin.EV_FAILURE) == 3
    assert securelogin.EV_BRUTE in kinds and kinds[0] == securelogin.EV_LOCKED


def test_lock_cannot_be_bypassed_with_spaces(secure):
    for suffix in ("", " ", "  "):
        _login(secure, "user03" + suffix, "mauvais")
    assert _login(secure, " user03", "medina2026").status_code == 429


def test_safe_next_rejects_tricky_targets():
    from app.routes.auth import safe_next
    for bad in ("//evil.example", "/\\evil.example", "/\t/evil.example", "https://evil.example", "evil", "/a b"):
        assert safe_next(bad) is None, bad
    assert safe_next("/history?verdict=attack") == "/history?verdict=attack"


def test_correct_but_unusual_password_is_not_an_attack(secure):
    with closing(sqlite3.connect(securelogin.DB_PATH)) as conn, conn:
        salt = b"s" * 16
        conn.execute("INSERT INTO users (username, role, salt, password_hash, iterations, created_at)"
                     " VALUES (?, ?, ?, ?, ?, ?)",
                     ("prof", "utilisateur", salt, securelogin.hash_password("a' OR 'b'='b", salt, 1000),
                      1000, "2026-01-01 00:00:00"))
    r = _login(secure, "prof", "a' OR 'b'='b")
    assert r.status_code == 302 and _events()[0]["password_used"] is None


def test_login_works_with_regex_only_when_model_missing(secure, monkeypatch):
    import app as app_module
    main = getattr(app_module, "main", app_module)
    monkeypatch.setattr(main, "detector", None)
    assert _login(secure, "' or 1=1 --", "x").status_code == 403
    assert _login(secure, "user01", "soleil2026").status_code == 302


# ---------- console Sécurité / Intrusions ----------

def test_security_pages_show_attacks_escaped(secure):
    _login(secure, "<script>alert(1)</script>' OR 1=1 --", "pwd")
    _login(secure, "admin", "admin2026")
    for path in ("/securite", "/intrusions"):
        html = secure.get(path).get_data(as_text=True)
        assert "<script>alert(1)</script>" not in html and "&lt;script&gt;" in html, path
    html = secure.get("/intrusions").get_data(as_text=True)
    assert "Ce qu’une application vulnérable aurait exécuté" in html and "pwd" in html


def test_replay_scenario_export_and_clear(secure):
    _login(secure, "admin", "admin2026")
    html = secure.get("/securite").get_data(as_text=True)
    token = re.search(r'name="csrf_token" value="([^"]+)"', html).group(1)
    assert secure.post("/securite/simulation", data={}).status_code == 400
    assert secure.post("/securite/simulation", data={"csrf_token": token}).status_code == 302
    simulated = [e for e in _events() if e["source"] == "simulation"]
    assert len(simulated) >= len(securelogin.DEMO_SCENARIO)
    assert any(e["event"] == securelogin.EV_INJECTION for e in simulated)
    csv_body = secure.get("/securite/export.csv").get_data(as_text=True)
    assert csv_body.startswith("﻿id,created_at") and "simulation" in csv_body
    assert secure.post("/securite/vider", data={"csrf_token": token}).status_code == 302
    assert _events() == []


def test_csv_export_neutralises_formulas(secure):
    _login(secure, "=HYPERLINK(1)' OR 1=1 --", "x")
    _login(secure, "admin", "admin2026")
    assert "'=HYPERLINK" in secure.get("/securite/export.csv").get_data(as_text=True)


def test_login_disabled_keeps_old_behaviour(client):
    client.application.config["LOGIN_REQUIRED"] = False
    try:
        assert client.get("/").status_code == 200
    finally:
        client.application.config.pop("LOGIN_REQUIRED", None)


# ---------- modèle réel (si présent) ----------

def test_real_model_accepts_demo_accounts_and_blocks_scenario_attacks():
    if not SQL_MODEL_PATH.is_file():
        pytest.skip("models/best_pipeline.joblib absent")
    from src.predict import SQLInjectionDetector
    try:
        detector = SQLInjectionDetector()
    except ValueError as exc:
        pytest.skip(f"modèle non chargeable : {exc}")
    for name, password, _ in securelogin.DEMO_ACCOUNTS:
        assert not securelogin.analyse_field(detector, name).attack, name
        assert not securelogin.analyse_field(detector, password).attack, password
    for attack in ("admin' --", "' or 1=1 --", "1' union select null, version() --", "1; drop table users"):
        assert securelogin.analyse_field(detector, attack).attack, attack

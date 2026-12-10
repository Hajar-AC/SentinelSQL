"""Authentification admin, garde-fous de configuration, intégrité du modèle, export CSV."""
import base64
import contextlib
import sqlite3

import joblib
import pytest

from src.predict import SQLInjectionDetector, file_sha256, verify_model_hash


@contextlib.contextmanager
def admin_token(client, token="s3cret-token"):
    config = client.application.config
    previous = config.get("ADMIN_TOKEN")
    config["ADMIN_TOKEN"] = token
    try:
        yield token
    finally:
        config["ADMIN_TOKEN"] = previous


def _basic(password, user="admin"):
    return {"Authorization": "Basic " + base64.b64encode(f"{user}:{password}".encode()).decode()}


# ---------- ADMIN_TOKEN ----------

def test_history_routes_open_when_no_token(client):
    assert client.get("/api/history").status_code == 200
    assert client.get("/history").status_code == 200


def test_history_routes_require_token_when_configured(client):
    with admin_token(client):
        for path in ("/api/history", "/api/stats", "/history", "/history/export.csv"):
            assert client.get(path).status_code == 401, path
        assert client.post("/history/clear", data={}).status_code == 401
        resp = client.get("/api/history")
        assert resp.get_json() == {"error": "Authentification requise."}
        assert "Basic" in resp.headers["WWW-Authenticate"]


def test_all_three_credential_formats_are_accepted(client):
    with admin_token(client) as token:
        assert client.get("/api/history", headers={"Authorization": f"Bearer {token}"}).status_code == 200
        assert client.get("/api/history", headers={"X-Admin-Token": token}).status_code == 200
        assert client.get("/history", headers=_basic(token)).status_code == 200


def test_wrong_or_malformed_credentials_are_rejected(client):
    with admin_token(client):
        assert client.get("/api/history", headers={"Authorization": "Bearer nope"}).status_code == 401
        assert client.get("/api/history", headers=_basic("nope")).status_code == 401
        assert client.get("/api/history", headers={"Authorization": "Basic !!!"}).status_code == 401
        assert client.get("/api/history", headers={"Authorization": "Bearer"}).status_code == 401


def test_prediction_endpoints_stay_public(client):
    with admin_token(client):
        assert client.post("/api/predict", json={"query": "1 OR 1=1"}).status_code == 200
        assert client.post("/api/batch", json={"queries": ["SELECT 1"]}).status_code == 200


def test_dashboard_hides_recent_queries_from_anonymous(client):
    marker = "zz_unique_marker_query"
    client.post("/api/predict", json={"query": f"SELECT {marker} FROM t"})
    assert marker in client.get("/").get_data(as_text=True)          # aucun jeton : comportement historique
    with admin_token(client) as token:
        assert marker not in client.get("/").get_data(as_text=True)
        assert marker in client.get("/", headers=_basic(token)).get_data(as_text=True)


# ---------- erreurs JSON ----------

def test_api_bad_request_returns_json_not_html(client):
    resp = client.get("/api/history?date_from=pas-une-date")
    assert resp.status_code == 400
    assert resp.is_json and "error" in resp.get_json()


# ---------- SECRET_KEY ----------

def test_placeholder_secret_key_is_refused():
    from app import create_app
    with pytest.raises(RuntimeError, match="valeur d'exemple"):
        create_app(config={"SECRET_KEY": "replace-with-a-long-random-secret"})


def test_missing_secret_key_refused_when_required(monkeypatch):
    from app import create_app
    monkeypatch.setenv("REQUIRE_SECRET_KEY", "1")
    with pytest.raises(RuntimeError, match="obligatoire"):
        create_app(config={"SECRET_KEY": None})


# ---------- intégrité du modèle ----------

def test_model_hash_verification(small_model_path):
    good = file_sha256(small_model_path)
    verify_model_hash(small_model_path, expected=good)                 # ne lève pas
    verify_model_hash(small_model_path, expected="")                   # contrôle désactivé
    with pytest.raises(ValueError, match="SHA-256"):
        verify_model_hash(small_model_path, expected="0" * 64)


def test_detector_refuses_tampered_model(small_model_path, monkeypatch):
    monkeypatch.setenv("SQL_SHIELD_MODEL_SHA256", "0" * 64)
    with pytest.raises(ValueError, match="SHA-256"):
        SQLInjectionDetector(small_model_path)
    monkeypatch.setenv("SQL_SHIELD_MODEL_SHA256", file_sha256(small_model_path))
    assert SQLInjectionDetector(small_model_path).model_name


def test_detector_rejects_non_dict_model_file(tmp_path):
    bad = tmp_path / "bad.joblib"
    joblib.dump(["pas", "un", "dict"], bad)
    with pytest.raises(ValueError, match="dictionnaire"):
        SQLInjectionDetector(bad)


# ---------- export CSV en flux ----------

def test_csv_export_is_streamed_and_neutralises_formulas(client):
    client.post("/api/predict", json={"query": "=HYPERLINK(1) OR 1=1"})
    client.post("/api/predict", json={"query": "SELECT * FROM users WHERE id = 5"})
    resp = client.get("/history/export.csv")
    body = resp.get_data(as_text=True)
    assert resp.status_code == 200 and resp.mimetype == "text/csv"
    assert body.startswith("\ufeffid,created_at,query")
    assert "'=HYPERLINK(1) OR 1=1" in body                              # préfixé : pas de formule
    assert len(body.strip().splitlines()) == 3                         # en-tête + 2 lignes


def test_csv_export_covers_every_page(client):
    for i in range(130):
        from src import history
        history.log_analysis({"query": f"SELECT {i}", "prediction": 0, "label": "Requête normale",
                              "score": 0.01}, source="test")
    lines = client.get("/history/export.csv").get_data(as_text=True).strip().splitlines()
    assert len(lines) == 131                                           # 1 en-tête + 130 lignes (> 100)


# ---------- SQLite ----------

def test_history_uses_wal_and_prediction_index(tmp_path, monkeypatch):
    import src.history as history
    monkeypatch.setattr(history, "DB_PATH", tmp_path / "h.db")
    history.init_db()
    with contextlib.closing(sqlite3.connect(tmp_path / "h.db")) as conn:
        assert conn.execute("PRAGMA journal_mode").fetchone()[0].lower() == "wal"
        indexes = {r[1] for r in conn.execute("PRAGMA index_list(analyses)")}
    assert "idx_analyses_prediction" in indexes

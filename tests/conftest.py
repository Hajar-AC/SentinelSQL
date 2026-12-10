"""Fixtures communes : un petit modèle entraîné à la volée (rapide, indépendant de
models/best_pipeline.joblib) et une application Flask isolée (historique temporaire)."""

import sys
from pathlib import Path

import joblib
import pandas as pd
import pytest
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import Pipeline

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from src.attack_sql import generate_attack_sql
from src.benign_sql import generate_benign_sql
from src.features import HybridFeatures


@pytest.fixture(scope="session")
def small_model_path(tmp_path_factory):
    attacks = generate_attack_sql(
        {"union": 60, "tautology": 60, "comment_bypass": 30, "stacked": 30,
         "blind_boolean": 30, "time_based": 30, "error_based": 30}, seed=1)
    benign = generate_benign_sql(300, seed=1)
    df = pd.concat([
        pd.DataFrame({"query": attacks["query"], "label": 1}),
        pd.DataFrame({"query": benign, "label": 0}),
    ], ignore_index=True)
    pipeline = Pipeline([
        ("features", HybridFeatures(max_features=5000)),
        ("classifier", LogisticRegression(max_iter=1000, class_weight="balanced")),
    ]).fit(df["query"], df["label"])
    path = tmp_path_factory.mktemp("model") / "model.joblib"
    joblib.dump({"pipeline": pipeline, "model_name": "logistic_regression",
                 "threshold": 0.5}, path)
    return path


@pytest.fixture()
def detector(small_model_path):
    from src.predict import SQLInjectionDetector
    return SQLInjectionDetector(small_model_path)


@pytest.fixture()
def client(detector, tmp_path, monkeypatch):
    import src.history as history
    monkeypatch.setattr(history, "DB_PATH", tmp_path / "history.db")
    history.init_db()

    import app as app_module   # app.py (ou le package app qui le charge)
    main = getattr(app_module, "main", app_module)
    monkeypatch.setattr(main, "detector", detector)
    main.app.config.update(TESTING=True, ADMIN_TOKEN="")  # tests isolés : ne pas hériter du jeton réel de .env
    main._hits.clear()
    with main.app.test_client() as test_client:
        yield test_client

"""Configuration centrale : tous les chemins du projet sont calculés ici,
relativement à la racine du projet (indépendant du dossier courant)."""

from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parents[1]

DATA_DIR = ROOT_DIR / "data"
RAW_SQL_PATH = DATA_DIR / "dataset.csv"
MENDELEY_PATH = DATA_DIR / "raw" / "SQLI_Dataset.csv"

MODELS_DIR = ROOT_DIR / "models"
SQL_MODEL_PATH = MODELS_DIR / "best_pipeline.joblib"
MENDELEY_MODEL_PATH = MODELS_DIR / "best_mendeley_model.joblib"

REPORTS_DIR = ROOT_DIR / "reports"
METRICS_DIR = REPORTS_DIR / "metrics"
FIGURES_DIR = REPORTS_DIR / "figures"

RANDOM_STATE = 42
MAX_QUERY_LENGTH = 5000   # protection contre les entrées démesurées

"""Données de la page Modèle : métriques, validation croisée, robustesse."""
import csv
import json
from pathlib import Path

from src.config import FIGURES_DIR, METRICS_DIR, REPORTS_DIR

FIGURES = (
    ("confusion_matrix.png", "Matrice de confusion", "Erreurs du modèle sur le jeu de test"),
    ("roc_curve.png", "Courbe ROC", "Sensibilité selon le taux de fausses alertes"),
    ("precision_recall_curve.png", "Courbe précision-rappel", "Compromis entre alertes justes et attaques manquées"),
    ("score_distribution.png", "Distribution des scores", "Séparation des requêtes normales et des injections"),
)


def _json(path):
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


def _csv(path):
    try:
        with Path(path).open(encoding="utf-8-sig", newline="") as stream:
            return list(csv.DictReader(stream))
    except OSError:
        return []


def _f(value, default=0.0):
    try:
        return float(value)
    except (TypeError, ValueError):
        return default


def available_figures():
    return [{"file": f, "title": t, "caption": c} for f, t, c in FIGURES
            if (FIGURES_DIR / f).is_file()]


def model_context():
    raw = _json(METRICS_DIR / "raw_sql_metrics.json") or _json(REPORTS_DIR / "raw_sql_metrics.json")
    test = raw.get("test_metrics", {})
    cm = test.get("confusion_matrix") or [[0, 0], [0, 0]]
    cleaning = raw.get("cleaning_report", {})
    cv = []
    for row in _csv(REPORTS_DIR / "model_comparison_cv.csv"):
        cv.append({"model": row.get("model", "?"),
                   "f1": _f(row.get("f1_mean")), "f1_std": _f(row.get("f1_std")),
                   "precision": _f(row.get("precision_mean")),
                   "recall": _f(row.get("recall_mean")),
                   "roc_auc": _f(row.get("roc_auc_mean")),
                   "seconds": _f(row.get("seconds"))})
    cv.sort(key=lambda r: -r["f1"])
    evasion = _csv(REPORTS_DIR / "evasion_results.csv")
    evasion_ok = sum(1 for r in evasion if r.get("expected") == r.get("predicted"))
    misses = [{"query": r.get("query", ""), "expected": r.get("expected"),
               "score": _f(r.get("score"))} for r in evasion
              if r.get("expected") != r.get("predicted")]
    audit = _json(REPORTS_DIR / "dataset_audit.json")
    return {
        "model": raw.get("model", "Non évalué"),
        "threshold": _f(raw.get("threshold")),
        "target_recall": _f(raw.get("min_recall_target")),
        "test": test,
        "confusion": {"tn": cm[0][0], "fp": cm[0][1], "fn": cm[1][0], "tp": cm[1][1]},
        "cleaning": cleaning,
        "audit": audit,
        "cv": cv,
        "evasion": {"total": len(evasion), "ok": evasion_ok, "misses": misses},
        "figures": available_figures(),
    }

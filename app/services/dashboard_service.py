"""Service de préparation des données du tableau de bord."""
import json
from pathlib import Path

from src.config import METRICS_DIR, RAW_SQL_PATH, MENDELEY_PATH, REPORTS_DIR
from app.services import history_service


def _read_json(path):
    try:
        with Path(path).open(encoding="utf-8") as stream:
            return json.load(stream)
    except (OSError, ValueError, TypeError):
        return {}


def _number(value, default=0.0):
    try:
        return float(value)
    except (TypeError, ValueError):
        return default


def _dataset_rows(path):
    try:
        import pandas as pd
        return int(len(pd.read_csv(path)))
    except Exception:
        return 0


def _approaches(metrics):
    rows = []
    comparison_path = REPORTS_DIR / "comparison_strategies.csv"
    if comparison_path.exists():
        try:
            import pandas as pd
            frame = pd.read_csv(comparison_path)
            aliases = {
                "accuracy": ("accuracy", "acc"),
                "precision": ("precision", "prec"),
                "recall": ("recall",),
                "f1": ("f1", "f1_score"),
                "fpr": ("fpr", "false_positive_rate"),
            }
            for _, record in frame.iterrows():
                lower = {str(k).lower(): v for k, v in record.to_dict().items()}
                label = str(next((record[k] for k in frame.columns if str(k).lower() in
                                  ("label", "strategy", "strategie", "stratégie", "approach", "model", "name", "méthode", "methode")),
                                 "Approche"))
                row = {"label": label}
                for target, choices in aliases.items():
                    value = next((lower[k] for k in choices if k in lower), None)
                    if value is not None:
                        row[target] = _number(value)
                if all(key in row for key in ("precision", "recall", "f1")):
                    row.setdefault("accuracy", 0.0)
                    row.setdefault("fpr", 0.0)
                    rows.append(row)
        except Exception:
            rows = []
    if rows:
        return rows
    # Rapport JSON produit par src.evaluate lorsque le CSV n'est pas encore présent.
    strategy_json = _read_json(METRICS_DIR / "approaches_metrics.json")
    for record in strategy_json.get("approaches", []):
        if isinstance(record, dict) and all(k in record for k in ("precision", "recall", "f1")):
            rows.append({"label": record.get("label", record.get("key", "Approche")),
                         "accuracy": _number(record.get("accuracy")),
                         "precision": _number(record.get("precision")),
                         "recall": _number(record.get("recall")),
                         "f1": _number(record.get("f1")),
                         "fpr": _number(record.get("fpr"))})
    if rows:
        return rows
    test = metrics.get("test_metrics", {})
    if test:
        return [{"label": "Modèle ML", "accuracy": _number(test.get("accuracy")),
                 "precision": _number(test.get("precision")),
                 "recall": _number(test.get("recall")), "f1": _number(test.get("f1")),
                 "fpr": _number(test.get("false_positive_rate"))}]
    return []


def dashboard_context():
    metrics = _read_json(METRICS_DIR / "raw_sql_metrics.json")
    if not metrics:
        metrics = _read_json(REPORTS_DIR / "raw_sql_metrics.json")
    test = metrics.get("test_metrics", {})
    mend = _read_json(METRICS_DIR / "mendeley_summary.json")
    history = history_service.summary(limit=5)
    timeline = history_service.timeline(days=14)
    decisions = history_service.decision_breakdown()
    stats = {
        # Lignes APRÈS nettoyage (30 814), et non les lignes du fichier brut (30 919).
        "raw_rows": int(metrics.get("cleaning_report", {}).get("final_rows")
                        or _dataset_rows(RAW_SQL_PATH) or 0),
        "raw_f1": _number(test.get("f1")),
        "raw_recall": _number(test.get("recall")),
        "raw_fpr": _number(test.get("false_positive_rate")),
        "raw_model": metrics.get("model", "Non évalué"),
        "mendeley_f1": _number(mend.get("test_metrics", {}).get("f1")),
        "mendeley_rows": int(mend.get("rows", _dataset_rows(MENDELEY_PATH)) or 0),
        "mendeley_model": mend.get("model", "Non évalué"),
        "approaches": _approaches(metrics),
    }
    charts = {"history": {"timeline": timeline, "by_decision": decisions},
              "approaches": stats["approaches"]}
    return {"stats": stats, "history": history, "charts": charts}

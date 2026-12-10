"""Évaluation approfondie : figures, analyse d'erreurs, test d'évasion, latence.

Utilisation (après `python -m src.train`) :  python -m src.evaluate
"""

import json
import time

import joblib
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
from sklearn.metrics import (
    confusion_matrix, precision_recall_curve, roc_auc_score, roc_curve,
)

from src.benchmark import full_metrics, run as run_benchmark
from src.config import FIGURES_DIR, METRICS_DIR, REPORTS_DIR, SQL_MODEL_PATH
from src.predict import RegexDetector

EVASION_ATTACKS = [
    "admin' OR '1'='1",
    "' OR 1=1 --",
    "1' OR '1'='1' #",
    "1 UNION SELECT username, password FROM users",
    "1 UnIoN SeLeCt username,password FrOm users",
    "1 UNION/**/SELECT/**/username,password/**/FROM/**/users",
    "1%27%20OR%20%271%27%3D%271",
    "1%20UNION%20SELECT%20username%2Cpassword%20FROM%20users",
    "1' AND SLEEP(5) --",
    "1; WAITFOR DELAY '0:0:5' --",
    "1' AND (SELECT COUNT(*) FROM information_schema.tables) > 0 --",
    "1; DROP TABLE users; --",
    "' OR 'a'='a",
    "admin'/**/OR/**/1=1#",
    "1 AND 1=CONVERT(int,(SELECT @@version))",
    "1' UNION SELECT NULL,NULL,NULL --",
    "'; EXEC xp_cmdshell('dir'); --",
    "1' OR '1'='1' /*",
    "1 OR 0x31=0x31",
    "%2527%2520OR%25201%253D1",
]

HARD_BENIGN = [
    "SELECT * FROM users WHERE id = 5",
    "SELECT name, email FROM customers WHERE city = 'Marrakech' ORDER BY name",
    "SELECT COUNT(*) FROM orders WHERE status = 'shipped' AND total > 100",
    "INSERT INTO products (name, price) VALUES ('Livre', 12.5)",
    "UPDATE users SET last_login = NOW() WHERE id = 7",
    "DELETE FROM sessions WHERE expires_at < NOW()",
    "SELECT p.name, c.label FROM products p JOIN categories c ON p.category_id = c.id",
    "SELECT * FROM employees WHERE salary BETWEEN 3000 AND 5000",
    "SELECT username FROM users WHERE username = 'admin'",
    "CREATE TABLE logs (id INT PRIMARY KEY, message TEXT)",
    "SELECT * FROM articles WHERE title LIKE '%sql%'",
    "SELECT DISTINCT country FROM suppliers",
]


def save_figures(y, scores, threshold):
    FIGURES_DIR.mkdir(parents=True, exist_ok=True)
    pred = (scores >= threshold).astype(int)

    cm = confusion_matrix(y, pred, labels=[0, 1])
    fig, ax = plt.subplots(figsize=(4.5, 4))
    ax.imshow(cm, cmap="Blues")
    for i in range(2):
        for j in range(2):
            ax.text(j, i, cm[i, j], ha="center", va="center",
                    color="white" if cm[i, j] > cm.max() / 2 else "black", fontsize=14)
    ax.set_xticks([0, 1], ["Normal", "SQLi"])
    ax.set_yticks([0, 1], ["Normal", "SQLi"])
    ax.set_xlabel("Prédit")
    ax.set_ylabel("Réel")
    ax.set_title("Matrice de confusion (test)")
    fig.tight_layout()
    fig.savefig(FIGURES_DIR / "confusion_matrix.png", dpi=200)
    plt.close(fig)

    fpr, tpr, _ = roc_curve(y, scores)
    fig, ax = plt.subplots(figsize=(5, 4))
    ax.plot(fpr, tpr, label=f"AUC = {roc_auc_score(y, scores):.4f}")
    ax.plot([0, 1], [0, 1], "--", color="grey")
    ax.set_xlabel("Taux de faux positifs")
    ax.set_ylabel("Taux de vrais positifs")
    ax.set_title("Courbe ROC")
    ax.legend()
    fig.tight_layout()
    fig.savefig(FIGURES_DIR / "roc_curve.png", dpi=200)
    plt.close(fig)

    p, r, _ = precision_recall_curve(y, scores)
    fig, ax = plt.subplots(figsize=(5, 4))
    ax.plot(r, p)
    ax.set_xlabel("Recall")
    ax.set_ylabel("Précision")
    ax.set_title("Courbe précision-recall")
    fig.tight_layout()
    fig.savefig(FIGURES_DIR / "precision_recall_curve.png", dpi=200)
    plt.close(fig)

    fig, ax = plt.subplots(figsize=(6, 4))
    ax.hist(scores[y == 0], bins=40, alpha=0.7, label="Normal")
    ax.hist(scores[y == 1], bins=40, alpha=0.7, label="SQLi")
    ax.axvline(threshold, color="red", linestyle="--", label=f"Seuil {threshold:.2f}")
    ax.set_yscale("log")
    ax.set_xlabel("Score d'attaque")
    ax.set_title("Distribution des scores")
    ax.legend()
    fig.tight_layout()
    fig.savefig(FIGURES_DIR / "score_distribution.png", dpi=200)
    plt.close(fig)


def compare_approaches(test, threshold, pipeline=None):
    """Regex seul / ML seul / Hybride sur le MÊME jeu de test (lu par le dashboard)."""
    y = test["label"].to_numpy()
    scores = test["score"].to_numpy()
    ml = (scores >= threshold).astype(int)
    regex = RegexDetector().predict_many(test["query"].tolist())
    hybrid = np.maximum(ml, regex)

    # Mesure du temps par stratégie sur le même échantillon de test.
    queries = test["query"].tolist()
    latency = {}
    regex_detector = RegexDetector()
    def measure(operation):
        started = time.perf_counter()
        operation()
        return (time.perf_counter() - started) * 1000 / max(len(queries), 1)
    latency["regex"] = measure(lambda: regex_detector.predict_many(queries))
    if pipeline is not None:
        latency["ml"] = measure(lambda: pipeline.predict_proba(queries))
        latency["hybrid"] = measure(lambda: np.maximum(
            (pipeline.predict_proba(queries)[:, 1] >= threshold).astype(int), regex))
    else:
        latency["ml"] = None
        latency["hybrid"] = None

    rows = []
    for key, label, pred in (("regex", "Regex seul", regex),
                             ("ml", "ML seul", ml),
                             ("hybrid", "Hybride", hybrid)):
        m = full_metrics(y, pred)
        rows.append({"key": key, "label": label, "accuracy": m["accuracy"],
                     "precision": m["precision"], "recall": m["recall"], "f1": m["f1"],
                     "fpr": m["false_positive_rate"], "fnr": m["false_negative_rate"],
                     "latency_ms_mean": latency[key],
                     "confusion_matrix": m["confusion_matrix"]})
    return rows


def main():
    saved = joblib.load(SQL_MODEL_PATH)
    pipeline, threshold = saved["pipeline"], float(saved["threshold"])

    test = pd.read_csv(REPORTS_DIR / "test_predictions.csv")
    y = test["label"].to_numpy()
    scores = test["score"].to_numpy()
    pred = (scores >= threshold).astype(int)

    save_figures(y, scores, threshold)

    # ---- métriques complètes sur le test réel ----
    full = full_metrics(y, pred, scores)
    print("\n===== TEST RÉEL (seuil %.3f) =====" % threshold)
    for k in ("accuracy", "precision", "recall", "f1", "roc_auc",
              "false_positive_rate", "false_negative_rate"):
        print(f"{k:22s}: {full[k]:.4f}")
    print("Matrice de confusion  :", full["confusion_matrix"])

    # ---- Regex vs ML vs Hybride ----
    approaches = compare_approaches(test, threshold, pipeline)
    print("\n===== REGEX vs ML vs HYBRIDE (même test) =====")
    for a in approaches:
        print(f"{a['label']:12s} P={a['precision']:.4f} R={a['recall']:.4f} "
              f"F1={a['f1']:.4f} FPR={a['fpr']:.4f}")
    METRICS_DIR.mkdir(parents=True, exist_ok=True)
    with open(METRICS_DIR / "approaches_metrics.json", "w", encoding="utf-8") as f:
        json.dump({"threshold": threshold, "n": int(len(test)), "approaches": approaches},
                  f, indent=4, ensure_ascii=False)
    pd.DataFrame(approaches).to_csv(REPORTS_DIR / "comparison_strategies.csv", index=False)

    # ---- analyse d'erreurs ----
    test[(y == 1) & (pred == 0)].sort_values("score").to_csv(
        REPORTS_DIR / "false_negatives.csv", index=False)
    test[(y == 0) & (pred == 1)].sort_values("score", ascending=False).to_csv(
        REPORTS_DIR / "false_positives.csv", index=False)
    print(f"Faux négatifs : {int(((y == 1) & (pred == 0)).sum())} "
          f"| Faux positifs : {int(((y == 0) & (pred == 1)).sum())}")

    # ---- évasion + requêtes normales difficiles ----
    ev_attack = pipeline.predict_proba(EVASION_ATTACKS)[:, 1]
    ev_benign = pipeline.predict_proba(HARD_BENIGN)[:, 1]
    detected = int((ev_attack >= threshold).sum())
    false_alarms = int((ev_benign >= threshold).sum())

    rows = [{"query": q, "expected": 1, "score": float(s), "predicted": int(s >= threshold)}
            for q, s in zip(EVASION_ATTACKS, ev_attack)]
    rows += [{"query": q, "expected": 0, "score": float(s), "predicted": int(s >= threshold)}
             for q, s in zip(HARD_BENIGN, ev_benign)]
    pd.DataFrame(rows).to_csv(REPORTS_DIR / "evasion_results.csv", index=False)

    print(f"\nAttaques/évasions détectées : {detected}/{len(EVASION_ATTACKS)}")
    print(f"Requêtes normales à tort alertées : {false_alarms}/{len(HARD_BENIGN)}")
    for r in rows:
        if r["expected"] != r["predicted"]:
            print("  ERREUR :", r["query"], f"(score {r['score']:.3f})")

    # ---- latence (une requête à la fois, comme dans un WAF) ----
    sample = test["query"].sample(min(200, len(test)), random_state=0).tolist()
    times = []
    for q in sample:
        t0 = time.perf_counter()
        pipeline.predict_proba([q])
        times.append((time.perf_counter() - t0) * 1000)
    latency = {"median_ms": float(np.median(times)),
               "p95_ms": float(np.percentile(times, 95))}
    print(f"\nLatence : médiane {latency['median_ms']:.1f} ms | p95 {latency['p95_ms']:.1f} ms")

    METRICS_DIR.mkdir(parents=True, exist_ok=True)
    with open(METRICS_DIR / "evaluation_extra.json", "w", encoding="utf-8") as f:
        json.dump({
            "evasion_detected": detected, "evasion_total": len(EVASION_ATTACKS),
            "benign_false_alarms": false_alarms, "benign_total": len(HARD_BENIGN),
            "latency": latency,
            "real_test_full_metrics": full,
        }, f, indent=4)
    print("Figures : reports/figures/")

    # ---- requêtes inédites par catégorie (benchmark_data.py) ----
    run_benchmark("after", SQL_MODEL_PATH)


if __name__ == "__main__":
    main()

"""Benchmark d'un modèle enregistré : test réel + requêtes inédites par catégorie
+ latence. Même protocole avant et après amélioration.

Utilisation :  python -m src.benchmark --tag after
Résultat    :  reports/metrics/benchmark_<tag>.json
"""

import argparse
import json
import time

import joblib
import numpy as np
import pandas as pd
from sklearn.metrics import (
    accuracy_score, confusion_matrix, f1_score, precision_score,
    recall_score, roc_auc_score,
)

from src.benchmark_data import FLAT_ATTACKS, FLAT_LEGIT
from src.config import METRICS_DIR, REPORTS_DIR, SQL_MODEL_PATH


def full_metrics(y, pred, scores=None):
    tn, fp, fn, tp = confusion_matrix(y, pred, labels=[0, 1]).ravel()
    out = {
        "n": int(len(y)),
        "accuracy": float(accuracy_score(y, pred)),
        "precision": float(precision_score(y, pred, zero_division=0)),
        "recall": float(recall_score(y, pred, zero_division=0)),
        "f1": float(f1_score(y, pred, zero_division=0)),
        "false_positive_rate": float(fp / (fp + tn)) if (fp + tn) else 0.0,
        "false_negative_rate": float(fn / (fn + tp)) if (fn + tp) else 0.0,
        "confusion_matrix": [[int(tn), int(fp)], [int(fn), int(tp)]],
    }
    if scores is not None and len(set(y)) == 2:
        out["roc_auc"] = float(roc_auc_score(y, scores))
    return out


def run(tag="after", model_path=SQL_MODEL_PATH):
    """Exécute le benchmark complet et enregistre benchmark_<tag>.json."""
    saved = joblib.load(model_path)
    pipeline, threshold = saved["pipeline"], float(saved["threshold"])
    result = {"tag": tag, "model": saved["model_name"], "threshold": threshold}

    # ---------- 1. test réel (même découpage avant/après) ----------
    tp_path = REPORTS_DIR / "test_predictions.csv"
    if tp_path.exists():
        t = pd.read_csv(tp_path)
        pred = (t["score"].to_numpy() >= threshold).astype(int)
        result["real_test"] = full_metrics(t["label"].to_numpy(), pred, t["score"].to_numpy())
        real = t["source"].eq("real").to_numpy()
        result["real_test_real_rows_only"] = full_metrics(
            t["label"].to_numpy()[real], pred[real], t["score"].to_numpy()[real])

    # ---------- 2. requêtes inédites par catégorie ----------
    rows = ([(c, q, 1) for c, q in FLAT_ATTACKS] + [(c, q, 0) for c, q in FLAT_LEGIT])
    cats, queries, y = zip(*rows)
    scores = pipeline.predict_proba(list(queries))[:, 1]
    y = np.array(y)
    pred = (scores >= threshold).astype(int)
    result["novel_overall"] = full_metrics(y, pred, scores)

    per_cat = {}
    for c in dict.fromkeys(cats):
        idx = [i for i, cc in enumerate(cats) if cc == c]
        ok = int((pred[idx] == y[idx]).sum())
        per_cat[c] = {"expected": int(y[idx[0]]), "n": len(idx), "correct": ok,
                      "accuracy": ok / len(idx)}
    result["novel_by_category"] = per_cat
    result["novel_errors"] = [
        {"category": cats[i], "expected": int(y[i]), "score": round(float(scores[i]), 4),
         "query": queries[i]}
        for i in range(len(y)) if pred[i] != y[i]]
    result["user_case_score"] = round(float(scores[0]), 4)   # cas du score « 28 »

    # ---------- 3. latence (une requête à la fois) ----------
    sample = list(queries) * 3
    times = []
    for q in sample[:200]:
        t0 = time.perf_counter()
        pipeline.predict_proba([q])
        times.append((time.perf_counter() - t0) * 1000)
    result["latency_ms"] = {"mean": float(np.mean(times)), "median": float(np.median(times)),
                            "p95": float(np.percentile(times, 95))}

    # ---------- affichage ----------
    print(f"\n===== BENCHMARK [{tag}] modèle={saved['model_name']} seuil={threshold:.3f} =====")
    if "real_test" in result:
        m = result["real_test"]
        print(f"Test réel   : acc={m['accuracy']:.4f} P={m['precision']:.4f} R={m['recall']:.4f} "
              f"F1={m['f1']:.4f} FPR={m['false_positive_rate']:.4f} FNR={m['false_negative_rate']:.4f}")
    m = result["novel_overall"]
    print(f"Requêtes inédites ({m['n']}) : acc={m['accuracy']:.3f} P={m['precision']:.3f} "
          f"R={m['recall']:.3f} F1={m['f1']:.3f} FPR={m['false_positive_rate']:.3f} "
          f"FNR={m['false_negative_rate']:.3f}")
    for c, d in per_cat.items():
        kind = "attaques détectées" if d["expected"] else "légitimes OK"
        print(f"  {c:26s} {d['correct']:3d}/{d['n']:<3d} {kind}")
    print(f"Cas utilisateur (UNION SELECT … FROM admin) : score {result['user_case_score']}")
    print(f"Latence : moyenne {result['latency_ms']['mean']:.1f} ms | p95 {result['latency_ms']['p95']:.1f} ms")
    for e in result["novel_errors"]:
        err_type = "FN" if e["expected"] else "FP"
        print(f"  [{err_type}] {e['score']:.3f} {e['category']}: {e['query'][:90]!r}")

    METRICS_DIR.mkdir(parents=True, exist_ok=True)
    with open(METRICS_DIR / f"benchmark_{tag}.json", "w", encoding="utf-8") as f:
        json.dump(result, f, indent=4, ensure_ascii=False)
    return result


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--tag", default="after")
    ap.add_argument("--model", default=str(SQL_MODEL_PATH))
    args = ap.parse_args()
    run(args.tag, args.model)


if __name__ == "__main__":
    main()

"""Entraînement du détecteur d'injections SQL (requêtes brutes).

Protocole :
  1. nettoyage + groupes par squelette (anti-fuite)
  2. découpage groupé : TEST final (20 %) mis de côté. Le test est IDENTIQUE à celui
     de la version précédente (mêmes données, mêmes clés de groupe, même graine)
  3. augmentation v2 (attaques variées + requêtes légitimes complexes) ajoutée
     UNIQUEMENT au train, après suppression de tout squelette présent dans le test
  4. comparaison des modèles par validation croisée groupée sur le train
  5. seuil de décision choisi sur prédictions hors-pli (recall minimal imposé)
  6. réentraînement final, évaluation UNIQUE sur le test
  7. rappel/FPR par catégorie sur les prédictions hors-pli
"""

import argparse
import json
import time

import joblib
import numpy as np
import pandas as pd

from sklearn.calibration import CalibratedClassifierCV
from sklearn.ensemble import ExtraTreesClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score, average_precision_score, balanced_accuracy_score,
    confusion_matrix, f1_score, precision_recall_curve, precision_score,
    recall_score, roc_auc_score,
)
from sklearn.model_selection import (
    StratifiedGroupKFold, cross_val_predict, cross_validate,
)
from sklearn.naive_bayes import MultinomialNB
from sklearn.pipeline import Pipeline
from sklearn.svm import LinearSVC

from src.attack_sql import DEFAULT_COUNTS, generate_attack_sql
from src.benign_sql import generate_benign_sql, generate_complex_benign_sql
from src.config import (
    METRICS_DIR, RANDOM_STATE, RAW_SQL_PATH, REPORTS_DIR, SQL_MODEL_PATH,
)
from src.data_loader import add_group_keys, load_query_dataset
from src.features import HybridFeatures


# ----------------------------------------------------------
# Modèles
# ----------------------------------------------------------

def build_models():
    models = {
        "logistic_regression": LogisticRegression(
            max_iter=2000, class_weight="balanced", C=2.0,
            random_state=RANDOM_STATE),
        # LinearSVC n'a pas predict_proba : on le calibre
        "linear_svm": CalibratedClassifierCV(
            LinearSVC(class_weight="balanced", C=1.0, random_state=RANDOM_STATE),
            cv=3, method="sigmoid"),
        "naive_bayes": MultinomialNB(alpha=0.1),
        "extra_trees": ExtraTreesClassifier(
            n_estimators=300, class_weight="balanced", min_samples_leaf=2,
            n_jobs=-1, random_state=RANDOM_STATE),
    }
    try:
        from xgboost import XGBClassifier
        models["xgboost"] = XGBClassifier(
            n_estimators=300, max_depth=6, learning_rate=0.05, subsample=0.85,
            colsample_bytree=0.85, reg_lambda=2, eval_metric="logloss",
            n_jobs=-1, random_state=RANDOM_STATE)
    except ImportError:
        print("[INFO] XGBoost non installé : modèle ignoré.")
    return models


def make_pipeline(classifier):
    return Pipeline([("features", HybridFeatures()), ("classifier", classifier)])


# ----------------------------------------------------------
# Métriques et seuil
# ----------------------------------------------------------

def metrics_at(y, scores, threshold):
    y = np.asarray(y)
    scores = np.asarray(scores)
    pred = (scores >= threshold).astype(int)
    tn, fp, fn, tp = confusion_matrix(y, pred, labels=[0, 1]).ravel()
    return {
        "threshold": float(threshold),
        "n": int(len(y)),
        "accuracy": float(accuracy_score(y, pred)),
        "balanced_accuracy": float(balanced_accuracy_score(y, pred)),
        "precision": float(precision_score(y, pred, zero_division=0)),
        "recall": float(recall_score(y, pred, zero_division=0)),
        "f1": float(f1_score(y, pred, zero_division=0)),
        "roc_auc": float(roc_auc_score(y, scores)),
        "pr_auc": float(average_precision_score(y, scores)),
        "false_positive_rate": float(fp / (fp + tn)) if (fp + tn) else 0.0,
        "false_negative_rate": float(fn / (fn + tp)) if (fn + tp) else 0.0,
        "confusion_matrix": [[int(tn), int(fp)], [int(fn), int(tp)]],
    }


def choose_threshold(y, scores, min_recall=0.99):
    """Seuil maximisant la précision sous la contrainte recall >= min_recall
    (pour un WAF, laisser passer une attaque coûte plus cher qu'une alerte)."""
    precision, recall, thresholds = precision_recall_curve(y, scores)
    valid = np.where(recall[:-1] >= min_recall)[0]
    if len(valid) == 0:
        return 0.5
    best = valid[np.argmax(precision[:-1][valid])]
    return float(np.clip(thresholds[best], 0.01, 0.99))


# ----------------------------------------------------------
# Découpage
# ----------------------------------------------------------

def split_train_test(df):
    splitter = StratifiedGroupKFold(
        n_splits=5, shuffle=True, random_state=RANDOM_STATE)
    train_idx, test_idx = next(
        splitter.split(df["query"], df["label"], groups=df["group_key"]))
    train_df = df.iloc[train_idx].reset_index(drop=True)
    test_df = df.iloc[test_idx].reset_index(drop=True)
    assert set(train_df["group_key"]).isdisjoint(set(test_df["group_key"]))
    return train_df, test_df


# ----------------------------------------------------------
# Augmentation v2 (train uniquement)
# ----------------------------------------------------------

def build_v2_augmentation(test_groups, attack_scale, benign_v2):
    """Attaques variées + requêtes légitimes complexes, sans aucun squelette du test."""
    parts = []
    if attack_scale > 0:
        counts = {k: max(1, int(v * attack_scale)) for k, v in DEFAULT_COUNTS.items()}
        att = generate_attack_sql(counts, seed=RANDOM_STATE)
        att["source"] = "synthetic_attack"
        parts.append(att.drop(columns=["obfuscated"]))
    if benign_v2 > 0:
        ben = generate_complex_benign_sql(benign_v2, seed=RANDOM_STATE + 1)
        ben["source"] = "synthetic_benign_v2"
        parts.append(ben)
    if not parts:
        return pd.DataFrame(columns=["query", "label", "category", "source", "group_key"])
    extra = add_group_keys(pd.concat(parts, ignore_index=True))
    leaked = extra["group_key"].isin(test_groups)
    extra = extra[~leaked].reset_index(drop=True)
    print(f"Augmentation v2 : {len(extra)} exemples ajoutés au train "
          f"({int(leaked.sum())} écartés car squelette présent dans le test)")
    return extra


def per_category_report(df_cat, scores, threshold):
    """Rappel (attaques) ou taux de fausses alertes (légitimes) par catégorie."""
    rows = []
    pred = (np.asarray(scores) >= threshold).astype(int)
    for (cat, y), g in df_cat.groupby(["category", "label"]):
        idx = g.index.to_numpy()
        y = int(y)
        hit = int((pred[idx] == y).sum())
        rows.append({"category": cat, "expected_label": y, "n": len(idx),
                     "correct": hit, "accuracy": hit / len(idx)})
    return pd.DataFrame(rows).sort_values(["expected_label", "accuracy"], ascending=[False, True])


# ----------------------------------------------------------
# Programme principal
# ----------------------------------------------------------

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--data", default=str(RAW_SQL_PATH))
    parser.add_argument("--query-col", default=None)
    parser.add_argument("--label-col", default=None)
    parser.add_argument("--output", default=str(SQL_MODEL_PATH))
    parser.add_argument("--cv-folds", type=int, default=3)
    parser.add_argument("--min-recall", type=float, default=0.99)
    parser.add_argument("--augment-benign", type=int, default=3000,
                        help="Requêtes SQL légitimes synthétiques à ajouter (0 = aucune)")
    parser.add_argument("--attack-scale", type=float, default=1.0,
                        help="Facteur sur le nombre d'attaques synthétiques v2 (0 = aucune)")
    parser.add_argument("--augment-benign-v2", type=int, default=4000,
                        help="Requêtes légitimes complexes v2 (UNION légitimes...) (0 = aucune)")
    parser.add_argument("--models", nargs="*", default=None,
                        help="Sous-ensemble de modèles (ex: logistic_regression xgboost)")
    args = parser.parse_args()

    METRICS_DIR.mkdir(parents=True, exist_ok=True)
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    SQL_MODEL_PATH.parent.mkdir(parents=True, exist_ok=True)

    df, cleaning_report = load_query_dataset(
        args.data, args.query_col, args.label_col)
    # Audit de qualité rattaché à cet entraînement (sans modifier le dataset source).
    with open(REPORTS_DIR / "dataset_cleaning_report.json", "w", encoding="utf-8") as f:
        json.dump(cleaning_report, f, indent=4, ensure_ascii=False)

    if args.augment_benign > 0:
        synth = pd.DataFrame({
            "query": generate_benign_sql(args.augment_benign, RANDOM_STATE),
            "label": 0,
        })
        synth["source"] = "synthetic"
        synth = add_group_keys(synth)
        df = pd.concat([df, synth], ignore_index=True)
        cleaning_report["synthetic_benign_added"] = int(len(synth))
        print(f"\nRequêtes légitimes synthétiques ajoutées : {len(synth)}")

    train_df, test_df = split_train_test(df)
    print(f"\nTrain+validation : {len(train_df)} | Test final : {len(test_df)}")

    for part in (train_df, test_df):
        part["category"] = np.where(part["source"] == "real", "real", "synthetic_benign_v1")

    extra = build_v2_augmentation(set(test_df["group_key"]), args.attack_scale,
                                  args.augment_benign_v2)
    if len(extra):
        train_df = pd.concat([train_df, extra], ignore_index=True)
        # mélange déterministe : évite tout effet d'ordre dans les plis
        train_df = train_df.sample(frac=1.0, random_state=RANDOM_STATE).reset_index(drop=True)
        assert set(train_df["group_key"]).isdisjoint(set(test_df["group_key"]))
    cleaning_report["v2_added"] = {k: int(v) for k, v in extra["source"].value_counts().items()} \
        if len(extra) else {}
    print(f"Train final : {len(train_df)} | Test (inchangé) : {len(test_df)}")

    X_tv, y_tv, g_tv = train_df["query"], train_df["label"], train_df["group_key"]

    # ---- comparaison par validation croisée groupée ----
    cv = StratifiedGroupKFold(
        n_splits=args.cv_folds, shuffle=True, random_state=RANDOM_STATE)
    scoring = {"f1": "f1", "precision": "precision", "recall": "recall",
               "roc_auc": "roc_auc", "pr_auc": "average_precision"}

    models = build_models()
    if args.models:
        models = {k: v for k, v in models.items() if k in args.models}

    rows = []
    print("\n===== COMPARAISON (validation croisée groupée) =====")
    for name, clf in models.items():
        start = time.time()
        res = cross_validate(
            make_pipeline(clf), X_tv, y_tv, groups=g_tv, cv=cv,
            scoring=scoring, n_jobs=1, error_score="raise")
        row = {"model": name}
        for key in scoring:
            row[f"{key}_mean"] = float(np.mean(res[f"test_{key}"]))
            row[f"{key}_std"] = float(np.std(res[f"test_{key}"]))
        row["seconds"] = round(time.time() - start, 1)
        rows.append(row)
        print(f"{name:20s} F1={row['f1_mean']:.4f}±{row['f1_std']:.4f} "
              f"recall={row['recall_mean']:.4f} PR-AUC={row['pr_auc_mean']:.4f} "
              f"({row['seconds']}s)")

    summary = pd.DataFrame(rows).sort_values(
        ["f1_mean", "pr_auc_mean"], ascending=False)
    summary.to_csv(REPORTS_DIR / "model_comparison_cv.csv", index=False)
    best_name = summary.iloc[0]["model"]
    print(f"\nMeilleur modèle : {best_name}")

    # ---- seuil de décision sur prédictions hors-pli ----
    oof = cross_val_predict(
        make_pipeline(build_models()[best_name]), X_tv, y_tv, groups=g_tv,
        cv=cv, method="predict_proba", n_jobs=1)[:, 1]
    threshold = choose_threshold(y_tv, oof, args.min_recall)
    print(f"Seuil choisi (recall >= {args.min_recall}) : {threshold:.4f}")

    # ---- entraînement final + évaluation unique sur le test ----
    final_model = make_pipeline(build_models()[best_name])
    final_model.fit(X_tv, y_tv)

    test_scores = final_model.predict_proba(test_df["query"])[:, 1]
    test_metrics = metrics_at(test_df["label"], test_scores, threshold)
    test_metrics_05 = metrics_at(test_df["label"], test_scores, 0.5)

    real = test_df["source"].to_numpy() == "real"
    real_metrics = metrics_at(
        test_df.loc[real, "label"], test_scores[real], threshold)

    print("\n===== TEST FINAL =====")
    for k in ["accuracy", "precision", "recall", "f1", "roc_auc", "pr_auc",
              "false_positive_rate", "false_negative_rate"]:
        print(f"{k:22s}: {test_metrics[k]:.4f}")
    print("Matrice de confusion :", test_metrics["confusion_matrix"])
    print(f"F1 (données réelles uniquement) : {real_metrics['f1']:.4f}")

    # rappel / FPR par catégorie, sur les prédictions hors-pli du train
    oof_cat = per_category_report(train_df.reset_index(drop=True), oof, threshold)
    oof_cat.to_csv(METRICS_DIR / "oof_by_category.csv", index=False)
    print("\n===== PAR CATÉGORIE (prédictions hors-pli, train) =====")
    print(oof_cat.to_string(index=False, float_format=lambda v: f"{v:.3f}"))

    out = test_df[["query", "label", "group_key", "source"]].copy()
    out["score"] = test_scores
    out.to_csv(REPORTS_DIR / "test_predictions.csv", index=False)

    joblib.dump({
        "pipeline": final_model,
        "model_name": best_name,
        "threshold": threshold,
        "label_mapping": {0: "normal", 1: "sql_injection"},
        "features_version": "hybrid_char_tfidf_lexical_v4_structural",
    }, args.output)

    with open(METRICS_DIR / "raw_sql_metrics.json", "w", encoding="utf-8") as f:
        json.dump({
            "model": best_name,
            "threshold": threshold,
            "min_recall_target": args.min_recall,
            "cleaning_report": cleaning_report,
            "test_metrics": test_metrics,
            "test_metrics_threshold_0.5": test_metrics_05,
            "test_metrics_real_data_only": real_metrics,
            "cv_comparison": summary.to_dict(orient="records"),
            "train_composition": {k: int(v) for k, v in train_df["source"].value_counts().items()},
            "oof_by_category": oof_cat.to_dict(orient="records"),
        }, f, indent=4, ensure_ascii=False)

    print(f"\nModèle : {args.output}")
    print("Rapports : reports/model_comparison_cv.csv, reports/metrics/raw_sql_metrics.json")


if __name__ == "__main__":
    main()

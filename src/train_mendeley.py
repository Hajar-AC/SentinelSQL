"""Entraînement sur le dataset Mendeley (caractéristiques numériques).

Différence avec l'ancienne version : le meilleur modèle est choisi par
validation croisée sur le TRAIN ; le test n'est utilisé qu'une seule fois.
Ce modèle ne peut pas analyser une requête brute (il attend les 18
caractéristiques numériques déjà extraites) : c'est une expérience
comparative, pas le détecteur de l'application.
"""

import argparse
import json

import joblib
import numpy as np
import pandas as pd

from sklearn.ensemble import ExtraTreesClassifier, RandomForestClassifier
from sklearn.impute import SimpleImputer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score, average_precision_score, balanced_accuracy_score,
    confusion_matrix, f1_score, precision_score, recall_score, roc_auc_score,
)
from sklearn.model_selection import StratifiedGroupKFold, cross_validate
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler
from sklearn.svm import SVC

from src.config import (
    MENDELEY_MODEL_PATH, MENDELEY_PATH, METRICS_DIR, RANDOM_STATE,
)
from src.data_loader import load_mendeley_dataset


def prepare_data(df, feature_columns):
    data = df.copy()
    data[feature_columns] = data[feature_columns].replace([np.inf, -np.inf], np.nan)
    data = data.dropna(subset=feature_columns + ["label"]).copy()

    data["group_key"] = pd.util.hash_pandas_object(
        data[feature_columns], index=False).astype(str)

    n_labels = data.groupby("group_key")["label"].nunique()
    conflicting = n_labels[n_labels > 1].index
    data = data[~data["group_key"].isin(conflicting)].copy()

    data = data.drop_duplicates(subset=feature_columns + ["label"])
    return data.reset_index(drop=True)


def split_data(data, feature_columns):
    splitter = StratifiedGroupKFold(
        n_splits=5, shuffle=True, random_state=RANDOM_STATE)
    train_idx, test_idx = next(splitter.split(
        data[feature_columns], data["label"], groups=data["group_key"]))
    train_df, test_df = data.iloc[train_idx], data.iloc[test_idx]
    assert set(train_df["group_key"]).isdisjoint(set(test_df["group_key"]))
    return train_df, test_df


def build_models(fast=False):
    imp = lambda: ("imputer", SimpleImputer(strategy="median"))
    models = {
        "LogisticRegression": Pipeline([
            imp(), ("scaler", StandardScaler()),
            ("classifier", LogisticRegression(
                max_iter=2000, class_weight="balanced", random_state=RANDOM_STATE))]),
        "RandomForest": Pipeline([
            imp(), ("classifier", RandomForestClassifier(
                n_estimators=300, class_weight="balanced",
                random_state=RANDOM_STATE, n_jobs=-1))]),
        "ExtraTrees": Pipeline([
            imp(), ("classifier", ExtraTreesClassifier(
                n_estimators=300, class_weight="balanced",
                random_state=RANDOM_STATE, n_jobs=-1))]),
    }
    if not fast:   # SVC avec probabilités est lent sur ~30 000 lignes
        models["SVM_RBF"] = Pipeline([
            imp(), ("scaler", StandardScaler()),
            ("classifier", SVC(kernel="rbf", probability=True,
                               class_weight="balanced", random_state=RANDOM_STATE))])
    return models


def evaluate(model, X, y):
    pred = model.predict(X)
    proba = model.predict_proba(X)[:, 1]
    return {
        "accuracy": float(accuracy_score(y, pred)),
        "precision": float(precision_score(y, pred, zero_division=0)),
        "recall": float(recall_score(y, pred, zero_division=0)),
        "f1": float(f1_score(y, pred, zero_division=0)),
        "balanced_accuracy": float(balanced_accuracy_score(y, pred)),
        "roc_auc": float(roc_auc_score(y, proba)),
        "pr_auc": float(average_precision_score(y, proba)),
        "confusion_matrix": confusion_matrix(y, pred).tolist(),
    }


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--data", default=str(MENDELEY_PATH))
    parser.add_argument("--fast", action="store_true", help="Ignore le SVM RBF")
    args = parser.parse_args()

    METRICS_DIR.mkdir(parents=True, exist_ok=True)
    MENDELEY_MODEL_PATH.parent.mkdir(parents=True, exist_ok=True)

    df, feature_columns = load_mendeley_dataset(args.data)
    initial = len(df)
    data = prepare_data(df, feature_columns)
    print(f"\nLignes : {initial} -> {len(data)} après nettoyage")

    train_df, test_df = split_data(data, feature_columns)
    X_train, y_train = train_df[feature_columns], train_df["label"]
    X_test, y_test = test_df[feature_columns], test_df["label"]
    print(f"Train : {len(train_df)} | Test : {len(test_df)}")

    cv = StratifiedGroupKFold(n_splits=3, shuffle=True, random_state=RANDOM_STATE)
    rows = []
    print("\n===== COMPARAISON (CV groupée sur le train) =====")
    for name, model in build_models(args.fast).items():
        res = cross_validate(
            model, X_train, y_train, groups=train_df["group_key"], cv=cv,
            scoring={"f1": "f1", "recall": "recall", "precision": "precision"},
            n_jobs=1)
        row = {"model": name,
               "f1_mean": float(np.mean(res["test_f1"])),
               "f1_std": float(np.std(res["test_f1"])),
               "recall_mean": float(np.mean(res["test_recall"])),
               "precision_mean": float(np.mean(res["test_precision"]))}
        rows.append(row)
        print(f"{name:20s} F1={row['f1_mean']:.4f}±{row['f1_std']:.4f}")

    summary = pd.DataFrame(rows).sort_values("f1_mean", ascending=False)
    best_name = summary.iloc[0]["model"]
    print(f"\nMeilleur modèle : {best_name}")

    best_model = build_models(args.fast)[best_name]
    best_model.fit(X_train, y_train)
    test_metrics = evaluate(best_model, X_test, y_test)
    print(f"Test final : F1={test_metrics['f1']:.4f} recall={test_metrics['recall']:.4f}")

    joblib.dump({"pipeline": best_model, "model_name": best_name,
                 "feature_columns": feature_columns}, MENDELEY_MODEL_PATH)

    summary.to_csv(METRICS_DIR / "mendeley_comparison.csv", index=False)
    with open(METRICS_DIR / "mendeley_summary.json", "w", encoding="utf-8") as f:
        json.dump({
            "model": best_name, "rows": int(len(data)),
            "initial_rows": int(initial), "features": len(feature_columns),
            "test_metrics": test_metrics,
            "cv_comparison": summary.to_dict(orient="records"),
        }, f, indent=4, ensure_ascii=False)
    print("\nModèle : models/best_mendeley_model.joblib")


if __name__ == "__main__":
    main()

import re
from pathlib import Path

import pandas as pd

from src.config import RAW_SQL_PATH, MENDELEY_PATH
from src.text_utils import skeleton

QUERY_CANDIDATES = ("query", "text", "payload", "request", "sentence", "sql")
LABEL_CANDIDATES = ("label", "class", "target", "is_sql_injection", "is_malicious")


def normalize_columns(df):
    df.columns = [str(col).strip().lower() for col in df.columns]
    return df


def find_column(columns, candidates):
    for candidate in candidates:
        if candidate in columns:
            return candidate
    return None


def normalize_for_grouping(value):
    """Clé de doublon EXACT (casse et espaces ignorés)."""
    return re.sub(r"\s+", " ", str(value).strip().casefold())


def normalize_labels(series):
    label_map = {
        0: 0, 1: 1, "0": 0, "1": 1,
        "normal": 0, "benign": 0, "legitimate": 0,
        "malicious": 1, "attack": 1, "sqli": 1,
        "sql injection": 1, "sql_injection": 1,
    }
    mapped = series.map(
        lambda v: label_map.get(v, label_map.get(str(v).strip().lower()))
    )
    if mapped.isna().any():
        raise ValueError(f"Labels inconnus : {series[mapped.isna()].unique()[:10]}")
    mapped = mapped.astype("int8")
    if set(mapped.unique()) != {0, 1}:
        raise ValueError("Le dataset doit contenir les deux classes 0 et 1.")
    return mapped


def load_raw_dataset(path):
    path = Path(path)
    if not path.is_file():
        raise FileNotFoundError(f"Dataset introuvable : {path.resolve()}")
    return normalize_columns(pd.read_csv(path))


def add_group_keys(df):
    """group_key = squelette de la requête (valeurs littérales masquées).
    Les quasi-doublons restent ensemble dans train OU test (anti-fuite)."""
    df = df.copy()
    df["group_key"] = df["query"].map(skeleton)
    return df


def load_query_dataset(path=RAW_SQL_PATH, query_col=None, label_col=None):
    """Charge, nettoie et prépare le dataset de requêtes SQL brutes."""
    df = load_raw_dataset(path)

    query_col = query_col.lower() if query_col else find_column(df.columns, QUERY_CANDIDATES)
    label_col = label_col.lower() if label_col else find_column(df.columns, LABEL_CANDIDATES)

    if query_col not in df.columns:
        raise ValueError(f"Colonne de requête introuvable : {df.columns.tolist()}")
    if label_col not in df.columns:
        raise ValueError(f"Colonne de label introuvable : {df.columns.tolist()}")

    df = df[[query_col, label_col]].copy()
    df.columns = ["query", "label"]
    initial_rows = len(df)

    df = df.dropna(subset=["query", "label"])
    df["query"] = df["query"].astype(str).str.strip()
    df = df[df["query"].str.len() > 0].copy()
    df["label"] = normalize_labels(df["label"])

    # 1) labels contradictoires sur une même requête exacte
    df["exact_key"] = df["query"].map(normalize_for_grouping)
    n_labels = df.groupby("exact_key")["label"].nunique()
    conflicting = n_labels[n_labels > 1].index
    conflicts_removed = int(df["exact_key"].isin(conflicting).sum())
    df = df[~df["exact_key"].isin(conflicting)]

    # 2) doublons exacts
    before = len(df)
    df = df.drop_duplicates(subset=["exact_key", "label"])
    duplicates_removed = before - len(df)

    # 3) clé de groupe = squelette (quasi-doublons)
    df = add_group_keys(df).drop(columns=["exact_key"]).reset_index(drop=True)
    df["source"] = "real"

    report = {
        "initial_rows": int(initial_rows),
        "final_rows": int(len(df)),
        "conflicting_rows_removed": conflicts_removed,
        "duplicates_removed": int(duplicates_removed),
        "distinct_groups": int(df["group_key"].nunique()),
        "class_distribution": {int(k): int(v) for k, v in df["label"].value_counts().items()},
    }

    print("\n===== DATASET SQL BRUT =====")
    print(f"Lignes initiales          : {initial_rows}")
    print(f"Lignes finales            : {len(df)}")
    print(f"Conflits supprimés        : {conflicts_removed}")
    print(f"Doublons exacts supprimés : {duplicates_removed}")
    print(f"Groupes (squelettes)      : {report['distinct_groups']}")
    print(df["label"].value_counts().to_string())

    return df, report


def load_mendeley_dataset(path=MENDELEY_PATH):
    """Dataset Mendeley : caractéristiques numériques déjà extraites."""
    df = load_raw_dataset(path)

    if "label" not in df.columns:
        raise ValueError("Colonne label introuvable dans Mendeley.")

    df["label"] = normalize_labels(df["label"])
    feature_columns = [c for c in df.columns if c != "label"]

    for col in feature_columns:
        df[col] = pd.to_numeric(df[col], errors="coerce")

    df = df.dropna(subset=feature_columns + ["label"]).reset_index(drop=True)

    print("\n===== DATASET MENDELEY =====")
    print(f"Lignes : {len(df)} | Caractéristiques : {len(feature_columns)}")
    print(df["label"].value_counts().to_string())

    return df, feature_columns

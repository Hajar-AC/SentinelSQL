"""Audit reproductible du dataset SQL brut (qualité, labels, doublons, groupes).

Usage: python -m src.audit_dataset [--data data/dataset.csv]
"""
import argparse
import json
from pathlib import Path
import pandas as pd
from src.config import RAW_SQL_PATH, REPORTS_DIR
from src.data_loader import load_query_dataset

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--data", default=str(RAW_SQL_PATH))
    parser.add_argument("--output", default=str(REPORTS_DIR / "dataset_audit.json"))
    args = parser.parse_args()
    raw = pd.read_csv(args.data)
    cleaned, cleaning = load_query_dataset(args.data)
    report = {
        "file": str(Path(args.data)),
        "raw_rows": int(len(raw)),
        "raw_columns": [str(c) for c in raw.columns],
        "missing_cells": int(raw.isna().sum().sum()),
        "exact_duplicate_rows": int(raw.duplicated().sum()),
        "cleaned_rows": int(len(cleaned)),
        "class_distribution": {str(k): int(v) for k, v in cleaned.label.value_counts().sort_index().items()},
        "unique_groups": int(cleaned.group_key.nunique()),
        "cleaning": cleaning,
        "notes": ["Les groupes sont construits à partir du squelette des requêtes.",
                  "Le découpage d'entraînement utilise StratifiedGroupKFold.",
                  "Les données synthétiques sont ajoutées uniquement au train."],
    }
    target = Path(args.output); target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps(report, indent=2, ensure_ascii=False))
    print(f"\nRapport enregistré : {target}")
if __name__ == "__main__": main()

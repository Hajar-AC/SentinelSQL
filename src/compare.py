"""Rapport comparatif AVANT / APRÈS amélioration.

Entrées : reports/baseline/benchmark_before.json  (modèle d'origine, figé)
          reports/metrics/benchmark_after.json     (python -m src.benchmark --tag after)
Sortie  : reports/comparison_before_after.md
"""

import json

from src.config import REPORTS_DIR

BEFORE = REPORTS_DIR / "baseline" / "benchmark_before.json"
AFTER = REPORTS_DIR / "metrics" / "benchmark_after.json"
OUT = REPORTS_DIR / "comparison_before_after.md"
KEYS = [("accuracy", "Accuracy"), ("precision", "Precision"), ("recall", "Recall"),
        ("f1", "F1-score"), ("false_positive_rate", "FPR"), ("false_negative_rate", "FNR")]


def _row(label, b, a, key):
    delta = a[key] - b[key]
    return f"| {label} | {b[key]:.4f} | {a[key]:.4f} | {delta:+.4f} |"


def table(title, b, a):
    lines = [f"### {title}", "", "| Métrique | Avant | Après | Δ |", "|---|---|---|---|"]
    lines += [_row(lbl, b, a, k) for k, lbl in KEYS]
    lines += [f"| Matrice de confusion [[TN,FP],[FN,TP]] | {b['confusion_matrix']} | {a['confusion_matrix']} | |", ""]
    return lines


def main():
    b, a = (json.loads(p.read_text(encoding="utf-8")) for p in (BEFORE, AFTER))
    L = ["# Comparaison avant / après amélioration", "",
         f"- Avant : modèle `{b['model']}`, seuil {b['threshold']:.3f}",
         f"- Après : modèle `{a['model']}`, seuil {a['threshold']:.3f}", ""]
    L += table(f"Test réel (n = {a['real_test']['n']}, jeu IDENTIQUE avant/après)",
               b["real_test"], a["real_test"])
    L += table(f"Requêtes inédites écrites à la main (n = {a['novel_overall']['n']})",
               b["novel_overall"], a["novel_overall"])

    L += ["### Résultat par catégorie (requêtes inédites)", "",
          "| Catégorie | Type | Avant | Après |", "|---|---|---|---|"]
    for cat, d in a["novel_by_category"].items():
        bd = b["novel_by_category"][cat]
        kind = "attaque (détectées)" if d["expected"] else "légitime (bien classées)"
        L.append(f"| {cat} | {kind} | {bd['correct']}/{bd['n']} | {d['correct']}/{d['n']} |")

    L += ["", "### Cas déclencheur de l'audit", "",
          f"`SELECT username, password FROM users WHERE id = 1 UNION SELECT username, password FROM admin;` "
          f": score **{b['user_case_score']:.3f} → {a['user_case_score']:.3f}**", "",
          "### Temps de prédiction (une requête à la fois)", "",
          "| | Moyenne (ms) | Médiane (ms) | p95 (ms) |", "|---|---|---|---|",
          f"| Avant | {b['latency_ms']['mean']:.2f} | {b['latency_ms']['median']:.2f} | {b['latency_ms']['p95']:.2f} |",
          f"| Après | {a['latency_ms']['mean']:.2f} | {a['latency_ms']['median']:.2f} | {a['latency_ms']['p95']:.2f} |", ""]

    L += ["### Erreurs restantes (requêtes inédites)", ""]
    errs = a["novel_errors"]
    L += [f"- {'FN' if e['expected'] else 'FP'} (score {e['score']:.3f}) [{e['category']}] `{e['query'][:100]}`"
          for e in errs] or ["- aucune"]
    OUT.write_text("\n".join(L) + "\n", encoding="utf-8")
    print("\n".join(L))
    print(f"\nRapport écrit : {OUT}")


if __name__ == "__main__":
    main()

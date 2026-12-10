# Rapports : quelle source fait foi ?

| Fichier | Statut |
|---|---|
| `metrics/raw_sql_metrics.json` | **Référence** : modèle courant, seuil, test final (n = 6763). |
| `metrics/approaches_metrics.json` | **Référence** : Regex / ML / Hybride sur ce même test. |
| `comparison_strategies.csv` | Courant : mêmes valeurs que `approaches_metrics.json` (lu par le tableau de bord). |
| `model_comparison_cv.csv`, `metrics/oof_by_category.csv`, `evasion_results.csv`, `dataset_audit.json` | Courants (lus par la page Modèle). |
| `benchmark_before.json`, `metrics/benchmark_after.json` | Comparaison avant/après d'une version antérieure. |
| `label_noise_candidates.csv` | Généré par `python -m src.audit_label_noise` : attaques à relire (étiquettes douteuses). |

Régénération complète : `python -m src.train && python -m src.evaluate` (XGBoost 3.1.3 requis).


Fichiers périmés supprimés : `final_test_metrics.json` (test n = 6184), `comparison_xgb_regex_hybrid.csv`, `model_comparison_validation.csv` (ancienne regex, 78 faux positifs).

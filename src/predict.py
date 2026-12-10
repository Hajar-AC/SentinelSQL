"""Détecteur d'injections SQL : trois approches comparables.

  - Regex seul  : signatures fortes contextuelles (src.features.strong_signals)
  - ML seul     : probabilité du pipeline TF-IDF + caractéristiques lexicales
  - Hybride     : ML OU Regex (un WAF préfère une alerte en trop à une attaque ratée)

Les requêtes sont analysées comme du TEXTE : elles ne sont jamais exécutées.
"""

import argparse
import hashlib
import hmac
import os
from pathlib import Path

import joblib
import numpy as np

from src.config import MAX_QUERY_LENGTH, SQL_MODEL_PATH
from src.features import explain_patterns_detailed, strong_signals


def file_sha256(path):
    digest = hashlib.sha256()
    with open(path, "rb") as stream:
        for block in iter(lambda: stream.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def verify_model_hash(path, expected=None):
    """Compare le SHA-256 du fichier à la valeur attendue (si elle est définie)."""
    expected = (expected or os.environ.get("SQL_SHIELD_MODEL_SHA256", "")).strip().lower()
    if not expected:
        return
    if not hmac.compare_digest(file_sha256(path), expected):
        raise ValueError(f"Empreinte SHA-256 du modèle inattendue : {Path(path).name} refusé.")


# ==========================================================
# Validation des entrées
# ==========================================================

class QueryValidator:
    """Valide et nettoie une requête avant toute analyse."""

    def __init__(self, max_length=MAX_QUERY_LENGTH):
        self.max_length = max_length

    def validate(self, query):
        if not isinstance(query, str):
            raise ValueError("Veuillez saisir une requête SQL valide.")
        query = query.replace("\x00", "").strip()      # octet NUL : jamais utile
        if not query:
            raise ValueError("Veuillez saisir une requête SQL valide.")
        if len(query) > self.max_length:
            raise ValueError(
                f"Requête trop longue (maximum {self.max_length} caractères).")
        return query


# ==========================================================
# Approche 1 : Regex seul
# ==========================================================

class RegexDetector:
    """Détection par signatures fortes (aucun modèle, aucun état)."""

    def signals(self, query):
        return strong_signals(query)

    def predict(self, query):
        return int(bool(self.signals(query)))

    def predict_many(self, queries):
        return np.array([self.predict(q) for q in queries], dtype=int)


# ==========================================================
# Approche 3 : règle de décision hybride
# ==========================================================

class HybridDetector:
    """Combine le score ML et le verdict Regex."""

    @staticmethod
    def decide(score, threshold, regex_hit):
        return int(score >= threshold or bool(regex_hit))

    @staticmethod
    def source(ml_hit, regex_hit):
        if ml_hit and regex_hit:
            return "regex+ml"
        if regex_hit:
            return "regex"
        if ml_hit:
            return "ml"
        return "none"


# ==========================================================
# Détecteur complet
# ==========================================================

class SQLInjectionDetector:

    def __init__(self, model_path=SQL_MODEL_PATH):
        model_path = Path(model_path)
        if not model_path.is_file():
            raise FileNotFoundError(
                f"Modèle introuvable : {model_path}. "
                "Lancez d'abord : python -m src.train")

        # joblib/pickle exécute du code à la lecture : ne chargez que vos propres modèles.
        # SQL_SHIELD_MODEL_SHA256 (hexadécimal) permet de refuser un fichier modifié.
        verify_model_hash(model_path)
        try:
            saved = joblib.load(model_path)
        except ImportError as exc:
            raise ValueError(
                f"Impossible de désérialiser le modèle ({exc}). Installez les "
                "dépendances épinglées dans requirements.txt (XGBoost compris).") from exc
        if not isinstance(saved, dict):
            raise ValueError("Fichier modèle invalide : un dictionnaire est attendu.")
        missing = {"pipeline", "model_name"} - set(saved)
        if missing:
            raise ValueError(f"Fichier modèle invalide (clés absentes : {sorted(missing)}).")

        self.pipeline = saved["pipeline"]
        self.model_name = str(saved["model_name"])
        try:
            self.threshold = float(saved.get("threshold", 0.5))
        except (TypeError, ValueError) as exc:
            raise ValueError("Seuil de décision invalide dans le fichier modèle.") from exc
        if not 0.0 <= self.threshold <= 1.0:
            raise ValueError("Le seuil du modèle doit être compris entre 0 et 1.")
        if not callable(getattr(self.pipeline, "predict_proba", None)):
            raise ValueError("Le pipeline sauvegardé doit fournir predict_proba().")

        self.classes = list(getattr(self.pipeline, "classes_", []))
        if 1 not in self.classes:
            raise ValueError(
                "Le modèle ne possède pas la classe 1 (SQL Injection). "
                "Vérifiez les labels d'entraînement.")
        self.injection_class_index = self.classes.index(1)

        self.validator = QueryValidator()
        self.regex = RegexDetector()

    # ---------- briques ----------

    def _score(self, query):
        proba = self.pipeline.predict_proba([query])[0]
        return float(proba[self.injection_class_index])

    def predict_xgboost_score(self, query):
        """Score ML d'injection (nom conservé pour compatibilité)."""
        return self._score(self.validator.validate(query))

    def predict_xgboost(self, query):
        """Verdict ML seul (le modèle retenu n'est pas forcément XGBoost)."""
        return int(self.predict_xgboost_score(query) >= self.threshold)

    predict_ml = predict_xgboost

    def predict_regex(self, query):
        """Verdict Regex seul."""
        return self.regex.predict(self.validator.validate(query))

    def predict_hybrid(self, query):
        """Verdict hybride : ML OU Regex."""
        query = self.validator.validate(query)
        return HybridDetector.decide(
            self._score(query), self.threshold, self.regex.predict(query))

    # ---------- analyse complète ----------

    def predict(self, query):
        query = self.validator.validate(query)

        score = self._score(query)
        matched = self.regex.signals(query)
        regex_hit = int(bool(matched))
        ml_hit = int(score >= self.threshold)
        prediction = HybridDetector.decide(score, self.threshold, regex_hit)

        details = explain_patterns_detailed(query, min_severity="low")

        if prediction:
            label = "SQL Injection"
            risk = "Élevé" if (regex_hit or score >= 0.9) else "Moyen"
        else:
            label = "Requête normale"
            risk = "Faible"

        return {
            "query": query,
            "prediction": prediction,
            "label": label,
            "risk": risk,
            "score": round(score, 4),                 # score ML uniquement
            "score_percentage": round(score * 100, 2),
            "threshold": round(self.threshold, 4),
            "suspicious_patterns": [d["name"] for d in details],
            "pattern_details": details,
            "verdicts": {"regex": regex_hit, "ml": ml_hit, "hybrid": prediction},
            "matched_strong_patterns": matched,
            "structural_attack": bool(regex_hit),     # alias historique
            "decision_source": HybridDetector.source(ml_hit, regex_hit),
            "model": self.model_name,
        }


# ==========================================================
# Exécution depuis le terminal
# ==========================================================

def main():
    parser = argparse.ArgumentParser(description="Détecteur de SQL Injection")
    parser.add_argument("queries", nargs="*", help="Requêtes SQL à analyser")
    args = parser.parse_args()

    queries = args.queries or [
        "SELECT * FROM users WHERE id = 5",
        "SELECT * FROM users WHERE id = 1 OR 1=1 --",
        "SELECT username FROM users WHERE username = 'admin'",
        "SELECT * FROM users WHERE username = 'admin' OR 'a'='a';",
        "admin' OR '1'='1",
        "SELECT * FROM users WHERE id = 5 OR id = 6",
    ]

    detector = SQLInjectionDetector()
    for query in queries:
        print("\n" + "=" * 65)
        try:
            r = detector.predict(query)
        except ValueError as exc:
            print("Requête invalide :", exc)
            continue
        print("Requête  :", r["query"])
        print("Résultat :", r["label"], f"(risque {r['risk']})")
        print("Score ML :", f"{r['score_percentage']} % (seuil {r['threshold'] * 100:.2f} %)")
        print("Verdicts :", r["verdicts"], "| origine :", r["decision_source"])
        print("Signatures fortes :", r["matched_strong_patterns"] or "aucune")
        print("Modèle   :", r["model"])
    print("\n" + "=" * 65)


if __name__ == "__main__":
    main()

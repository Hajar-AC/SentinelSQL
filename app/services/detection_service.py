"""Service métier de détection SQL Injection."""
from src.config import MAX_QUERY_LENGTH
from src.predict import SQLInjectionDetector
from app.services.highlight import highlight_spans


class DetectionService:
    def __init__(self, detector=None, model_path=None):
        if detector is not None:
            self.detector = detector
        elif model_path is not None:
            self.detector = SQLInjectionDetector(model_path)
        else:
            self.detector = SQLInjectionDetector()

    @staticmethod
    def validate(query):
        if not isinstance(query, str) or not query.strip():
            raise ValueError("Veuillez saisir une requête SQL valide.")
        query = query.strip()
        if len(query) > MAX_QUERY_LENGTH:
            raise ValueError(f"Requête trop longue (maximum {MAX_QUERY_LENGTH} caractères).")
        return query

    def analyze(self, query):
        query = self.validate(query)
        # SQLInjectionDetector.predict calcule déjà les verdicts Regex, ML et hybride.
        # On conserve ainsi une seule source de vérité pour la décision.
        result = self.detector.predict(query)
        result["highlights"] = highlight_spans(result["query"])
        return result

    def analyze_many(self, queries, limit=50):
        """Analyse un lot : un résultat (ou une erreur) par entrée, dans l'ordre."""
        out = []
        for raw in list(queries)[:limit]:
            try:
                out.append({"ok": True, **self.analyze(raw)})
            except ValueError as exc:
                out.append({"ok": False, "query": str(raw)[:120], "error": str(exc)})
        return out

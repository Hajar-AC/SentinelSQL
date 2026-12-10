"""Service métier d'historique : délègue à src.history (stockage unique)."""
from src import history as repository


def initialize():
    repository.init_db()


def record(result, source="web"):
    return repository.log_analysis(result, source=source)


def summary(limit=5):
    return repository.get_summary(limit=limit)


def list_history(page=1, per_page=20, verdict=None, query=None,
                 date_from=None, date_to=None):
    return repository.list_analyses(page=page, per_page=per_page, verdict=verdict,
                                    query=query, date_from=date_from, date_to=date_to)


def clear():
    return repository.clear_history()


def timeline(days=14):
    return repository.get_stats(days=days)["timeline"]


def decision_breakdown(days=14):
    return repository.get_stats(days=days)["by_decision"]


def stats(days=14):
    return repository.get_stats(days=days)

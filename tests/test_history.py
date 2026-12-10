import src.history as history


def _result(pred=1, query="admin' OR '1'='1"):
    return {"query": query, "prediction": pred, "label": "SQL Injection" if pred else "Requête normale",
            "score": 0.97, "risk": "Élevé", "decision_source": "regex+ml",
            "matched_strong_patterns": ["or_tautology"]}


def test_log_summary_stats_and_clear(tmp_path, monkeypatch):
    monkeypatch.setattr(history, "DB_PATH", tmp_path / "h.db")
    history.init_db()
    history.log_analysis(_result(1), "web")
    history.log_analysis(_result(0, "SELECT 1"), "api")
    s = history.get_summary()
    assert s["total"] == 2 and s["attacks"] == 1
    assert s["recent"][0]["score_percentage"] == 97.0
    stats = history.get_stats(7)
    assert len(stats["timeline"]) == 7 and stats["timeline"][-1]["total"] == 2
    assert stats["by_decision"] == {"regex+ml": 1}
    page = history.list_analyses(verdict="attack")
    assert page["total"] == 1 and page["items"][0]["patterns"] == ["or_tautology"]
    assert history.clear_history() == 2


def test_sql_in_query_text_is_stored_not_executed(tmp_path, monkeypatch):
    monkeypatch.setattr(history, "DB_PATH", tmp_path / "h.db")
    history.init_db()
    history.log_analysis(_result(1, "x'); DROP TABLE analyses; --"), "web")
    assert history.get_summary()["total"] == 1


def test_migration_adds_missing_columns(tmp_path, monkeypatch):
    import sqlite3
    db = tmp_path / "old.db"
    with sqlite3.connect(db) as c:
        c.execute("CREATE TABLE analyses (id INTEGER PRIMARY KEY AUTOINCREMENT, created_at TEXT NOT NULL,"
                  " query TEXT NOT NULL, prediction INTEGER NOT NULL, label TEXT NOT NULL,"
                  " score REAL NOT NULL, source TEXT NOT NULL)")
        c.execute("INSERT INTO analyses (created_at, query, prediction, label, score, source)"
                  " VALUES ('2026-01-01 10:00','q',0,'Requête normale',0.1,'web')")
    monkeypatch.setattr(history, "DB_PATH", db)
    history.init_db()
    assert history.get_summary()["total"] == 1
    assert history.list_analyses()["items"][0]["risk"] == ""



def test_repository_search_is_literal_and_verdict_filter_works(tmp_path, monkeypatch):
    import src.history as history
    monkeypatch.setattr(history, "DB_PATH", tmp_path / "history.db")
    history.init_db()
    history.log_analysis({"query": "SELECT 100%_x FROM users", "prediction": 0,
                          "label": "Requête normale", "score": 0.1})
    history.log_analysis({"query": "1 OR 1=1 --", "prediction": 1,
                          "label": "SQL Injection", "score": 0.99})
    assert history.list_analyses(query="SELECT")["total"] == 1
    assert history.list_analyses(query="%")["total"] == 1
    assert history.list_analyses(verdict="attack")["total"] == 1

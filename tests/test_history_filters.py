

def _token(client):
    import re
    html = client.get("/detect").get_data(as_text=True)
    return re.search(r'name="csrf_token" value="([^"]+)"', html).group(1)

def test_history_search_filter_and_export(client):
    token = _token(client)
    for query in ("SELECT * FROM users WHERE id = 5", "1 OR 1=1 --"):
        client.post("/detect", data={"query": query, "csrf_token": token})
    result = client.get("/api/history?q=SELECT").get_json()
    assert result["total"] == 1
    page = client.get("/history?q=SELECT")
    assert page.status_code == 200
    export = client.get("/history/export.csv?q=SELECT")
    assert export.status_code == 200
    assert "text/csv" in export.content_type
    assert "SELECT" in export.get_data(as_text=True)

def test_history_rejects_invalid_dates(client):
    assert client.get("/api/history?date_from=not-a-date").status_code == 400
    assert client.get("/api/history?date_from=2026-12-01&date_to=2026-01-01").status_code == 400

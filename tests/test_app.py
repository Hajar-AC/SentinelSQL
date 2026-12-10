import re


def _token(client):
    html = client.get("/detect").get_data(as_text=True)
    return re.search(r'name="csrf_token" value="([^"]+)"', html).group(1)


def test_pages_render(client):
    for path in ("/", "/detect", "/history"):
        assert client.get(path).status_code == 200


def test_health(client):
    r = client.get("/health")
    assert r.status_code == 200 and r.get_json()["status"] == "ok"


def test_security_headers(client):
    r = client.get("/")
    assert r.headers["X-Frame-Options"] == "DENY"
    assert "default-src 'self'" in r.headers["Content-Security-Policy"]
    assert r.headers["X-Content-Type-Options"] == "nosniff"


def test_api_predict_attack_and_normal(client):
    r = client.post("/api/predict", json={"query": "admin' OR '1'='1"})
    assert r.status_code == 200 and r.get_json()["prediction"] == 1
    r = client.post("/api/predict", json={"query": "SELECT * FROM users WHERE id = 5"})
    assert r.get_json()["prediction"] == 0


def test_api_rejects_bad_payloads(client):
    assert client.post("/api/predict", json={"query": ""}).status_code == 400
    assert client.post("/api/predict", json={"query": 42}).status_code == 400
    assert client.post("/api/predict", json=["x"]).status_code == 400
    assert client.post("/api/predict", data="pas du json").status_code == 400
    assert client.post("/api/predict", json={"query": "a" * 6000}).status_code == 400


def test_web_form_requires_csrf(client):
    r = client.post("/detect", data={"query": "SELECT 1"})
    assert "Session expirée" in r.get_data(as_text=True)


def test_web_form_with_csrf_and_history(client):
    token = _token(client)
    r = client.post("/detect", data={"query": "1 OR 1=1 --", "csrf_token": token})
    html = r.get_data(as_text=True)
    assert "SQL Injection" in html and "Hybride" in html
    hist = client.get("/api/history").get_json()
    assert hist["total"] == 1 and hist["items"][0]["source"] == "web"
    assert client.get("/api/stats").get_json()["timeline"][-1]["total"] == 1


def test_html_is_escaped(client):
    token = _token(client)
    r = client.post("/detect", data={"query": "<script>alert(1)</script>' OR 1=1", "csrf_token": token})
    assert "<script>alert(1)</script>" not in r.get_data(as_text=True)


def test_history_clear_requires_csrf(client):
    client.post("/api/predict", json={"query": "1 OR 1=1"})
    client.post("/history/clear", data={})
    assert client.get("/api/history").get_json()["total"] == 1
    token = _token(client)
    client.post("/history/clear", data={"csrf_token": token})
    assert client.get("/api/history").get_json()["total"] == 0


def test_rate_limit(client, monkeypatch):
    import app as app_module
    main = getattr(app_module, "main", app_module)
    monkeypatch.setattr(main, "RATE_LIMIT", 3)
    codes = [client.post("/api/predict", json={"query": "SELECT 1"}).status_code for _ in range(5)]
    assert codes[:3] == [200, 200, 200] and codes[3:] == [429, 429]


def test_oversized_body_returns_413(client):
    r = client.post("/api/predict", data="x" * (70 * 1024), content_type="application/json")
    assert r.status_code == 413


def test_model_missing_returns_503(client, monkeypatch):
    import app as app_module
    main = getattr(app_module, "main", app_module)
    monkeypatch.setattr(main, "detector", None)
    assert client.post("/api/predict", json={"query": "SELECT 1"}).status_code == 503
    assert client.get("/health").status_code == 503

"""Tests des fonctions ajoutées avec la nouvelle interface."""
import re

from app.services.highlight import highlight_spans


def _token(client):
    html = client.get("/detect").get_data(as_text=True)
    return re.search(r'name="csrf_token" value="([^"]+)"', html).group(1)


def test_all_pages_render_including_model(client):
    for path in ("/", "/detect", "/history", "/model"):
        assert client.get(path).status_code == 200


def test_detect_prefill_from_query_string(client):
    html = client.get("/detect?q=SELECT+1").get_data(as_text=True)
    assert ">SELECT 1</textarea>" in html


def test_detect_json_mode_returns_highlights(client):
    token = _token(client)
    r = client.post("/detect", data={"query": "1 OR 1=1 --", "csrf_token": token},
                    headers={"X-Requested-With": "fetch"})
    body = r.get_json()
    assert r.status_code == 200 and body["result"]["prediction"] == 1
    assert {s["kind"] for s in body["result"]["highlights"]} >= {"tautology", "comment"}


def test_detect_json_mode_still_requires_csrf(client):
    r = client.post("/detect", data={"query": "SELECT 1"}, headers={"X-Requested-With": "fetch"})
    assert r.status_code == 400 and r.get_json()["result"] is None


def test_batch_endpoint(client):
    r = client.post("/api/batch", json={"queries": ["SELECT * FROM users WHERE id = 5",
                                                   "admin' OR '1'='1", "   "]})
    body = r.get_json()
    assert r.status_code == 200 and body["total"] == 3 and body["attacks"] >= 1
    assert body["results"][2]["ok"] is False
    assert client.get("/api/history").get_json()["total"] == 2


def test_batch_rejects_bad_payloads(client):
    assert client.post("/api/batch", json={"queries": []}).status_code == 400
    assert client.post("/api/batch", json={"queries": [1]}).status_code == 400
    assert client.post("/api/batch", json={"queries": ["x"] * 51}).status_code == 400
    assert client.post("/api/batch", json="x").status_code == 400


def test_figures_whitelist(client):
    assert client.get("/figures/confusion_matrix.png").status_code in (200, 404)
    assert client.get("/figures/../config.py").status_code == 404
    assert client.get("/figures/secret.png").status_code == 404


def test_highlight_spans_are_ordered_and_disjoint():
    spans = highlight_spans("1 UNION SELECT a FROM t; DROP TABLE x -- fin")
    assert [s["kind"] for s in spans] == ["union", "stacked", "comment"]
    assert all(a["end"] <= b["start"] for a, b in zip(spans, spans[1:]))
    assert highlight_spans("SELECT * FROM users WHERE id = 5") == []


def test_highlight_classic_quote_tautology():
    text = "admin' OR '1'='1"
    spans = highlight_spans(text)
    assert [s["kind"] for s in spans] == ["tautology"]
    assert text[spans[0]["start"]:spans[0]["end"]].lower().startswith("or")


def test_waf_demo_page_renders(client):
    r = client.get("/waf-demo")
    assert r.status_code == 200
    html = r.get_data(as_text=True)
    assert "Démo WAF" in html
    assert "waf_demo.js" in html

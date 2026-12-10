"""Routes de détection web et API de prédiction."""
from flask import Blueprint, jsonify, render_template, request

from app import get_detector, rate_limited, _log_result
from app.services.detection_service import DetectionService

detection_bp = Blueprint("detection", __name__)


def analyze_query(query):
    """Point d'entrée conservé pour les anciens imports du module."""
    detector = get_detector()
    if detector is None:
        raise RuntimeError("Modèle non chargé : lancez python -m src.train.")
    return DetectionService(detector=detector).analyze(query)


@detection_bp.route("/detect", methods=["GET", "POST"])
def detect():
    from app import csrf_valid

    result = error = None
    status = 200
    prefill = request.args.get("q", "")[:5000]
    if request.method == "POST":
        if not csrf_valid():
            error, status = "Session expirée : rechargez la page et réessayez.", 400
        elif rate_limited():
            error, status = "Trop d'analyses : patientez une minute.", 429
        elif get_detector() is None:
            error, status = "Modèle non chargé : lancez python -m src.train.", 503
        else:
            try:
                result = analyze_query(request.form.get("query", ""))
                _log_result(result, "web")
            except ValueError as exc:
                error, status = str(exc), 400
            except RuntimeError as exc:
                error, status = str(exc), 503
    if request.headers.get("X-Requested-With") == "fetch":
        return jsonify(result=result, error=error), status
    return render_template("detect.html", active="detect", result=result,
                           error=error, query=prefill), status


@detection_bp.get("/health")
def health():
    detector = get_detector()
    if detector is None:
        return jsonify(status="error", detail="modèle non chargé"), 503
    return jsonify(status="ok", model=detector.model_name)


@detection_bp.post("/api/predict")
def api_predict():
    if rate_limited():
        return jsonify(error="Trop de requêtes : réessayez dans une minute."), 429
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict) or not isinstance(payload.get("query"), str):
        return jsonify(error='Corps JSON attendu : {"query": "<texte>"}'), 400
    if get_detector() is None:
        return jsonify(error="Modèle non chargé : lancez python -m src.train."), 503
    try:
        result = analyze_query(payload["query"])
    except ValueError as exc:
        return jsonify(error=str(exc)), 400
    except RuntimeError as exc:
        return jsonify(error=str(exc)), 503
    _log_result(result, "api")
    return jsonify(result)


BATCH_LIMIT = 50


@detection_bp.post("/api/batch")
def api_batch():
    """Analyse jusqu'à 50 requêtes d'un coup : {"queries": ["...", "..."]}."""
    if rate_limited():
        return jsonify(error="Trop de requêtes : réessayez dans une minute."), 429
    payload = request.get_json(silent=True)
    queries = payload.get("queries") if isinstance(payload, dict) else None
    if not isinstance(queries, list) or not queries or not all(isinstance(q, str) for q in queries):
        return jsonify(error='Corps JSON attendu : {"queries": ["<texte>", ...]}'), 400
    if len(queries) > BATCH_LIMIT:
        return jsonify(error=f"Maximum {BATCH_LIMIT} requêtes par lot."), 400
    detector = get_detector()
    if detector is None:
        return jsonify(error="Modèle non chargé : lancez python -m src.train."), 503
    results = DetectionService(detector=detector).analyze_many(queries, limit=BATCH_LIMIT)
    for item in results:
        if item["ok"]:
            _log_result(item, "batch")
    attacks = sum(1 for r in results if r["ok"] and r["prediction"] == 1)
    return jsonify(results=results, total=len(results), attacks=attacks)

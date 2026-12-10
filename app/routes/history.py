"""Routes HTML et API relatives à l'historique."""
import csv
import io
from datetime import date

from flask import Blueprint, Response, abort, jsonify, redirect, render_template, request, stream_with_context, url_for

from app import csrf_valid
from app.auth import require_admin
from app.services import history_service

history_bp = Blueprint("history", __name__)
# Toutes les routes de ce blueprint exposent des requêtes déjà analysées.
history_bp.before_request(require_admin)


def _int_arg(name, default, minimum=1, maximum=10000):
    try:
        value = int(request.args.get(name, default))
    except (TypeError, ValueError):
        value = default
    return max(minimum, min(value, maximum))


def _filters():
    verdict = request.args.get("verdict")
    verdict = verdict if verdict in ("attack", "normal") else None
    query = request.args.get("q", "").strip()[:120]
    date_from = request.args.get("date_from", "").strip()
    date_to = request.args.get("date_to", "").strip()
    for value in (date_from, date_to):
        if value:
            try:
                date.fromisoformat(value)
            except ValueError:
                abort(400, description="Format de date invalide (AAAA-MM-JJ).")
    if date_from and date_to and date_from > date_to:
        abort(400, description="La date de début doit précéder la date de fin.")
    return verdict, query, date_from or None, date_to or None


@history_bp.get("/history")
def history_page():
    verdict, query, date_from, date_to = _filters()
    page = _int_arg("page", 1, maximum=1000000)
    data = history_service.list_history(verdict=verdict, page=page, query=query,
                                         date_from=date_from, date_to=date_to)
    return render_template("history.html", active="history", data=data, verdict=verdict)


@history_bp.post("/history/clear")
def history_clear():
    if not csrf_valid():
        abort(400)
    history_service.clear()
    return redirect(url_for("history.history_page"))


EXPORT_COLUMNS = ("id", "created_at", "query", "prediction", "label", "score",
                  "risk", "decision_source", "source")


def _safe_cell(value):
    """Neutralise les formules (=, +, -, @) interprétées par les tableurs."""
    value = "" if value is None else str(value)
    if value.startswith(("=", "+", "-", "@", "\t", "\r")):
        return "'" + value
    return value


def _csv_line(values):
    buffer = io.StringIO(newline="")
    csv.writer(buffer).writerow(values)
    return buffer.getvalue()


@history_bp.get("/history/export.csv")
def history_export():
    verdict, query, date_from, date_to = _filters()
    kwargs = dict(verdict=verdict, query=query, date_from=date_from, date_to=date_to)
    # Première page lue ici : elle fixe le nombre de pages et valide les filtres
    # avant l'envoi des en-têtes HTTP.
    first = history_service.list_history(page=1, per_page=100, **kwargs)

    def generate():
        # Export en flux : une page de 100 lignes en mémoire à la fois.
        yield "\ufeff" + _csv_line(EXPORT_COLUMNS)
        for page_number in range(1, first["pages"] + 1):
            page_data = first if page_number == 1 else history_service.list_history(
                page=page_number, per_page=100, **kwargs)
            for item in page_data["items"]:
                yield _csv_line([_safe_cell(item.get(k, "")) for k in EXPORT_COLUMNS])

    return Response(stream_with_context(generate()), mimetype="text/csv; charset=utf-8",
                    headers={"Content-Disposition": "attachment; filename=sql_shield_history.csv"})


@history_bp.get("/api/history")
def api_history():
    verdict, query, date_from, date_to = _filters()
    page = _int_arg("page", 1, maximum=1000000)
    per_page = _int_arg("per_page", 20, maximum=100)
    return jsonify(history_service.list_history(verdict=verdict, page=page,
        per_page=per_page, query=query, date_from=date_from, date_to=date_to))


@history_bp.get("/api/stats")
def api_stats():
    days = _int_arg("days", 14, maximum=365)
    return jsonify(history_service.stats(days=days))

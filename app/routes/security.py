"""Console SecureLogin : surveillance des connexions et tentatives d'intrusion."""
from datetime import datetime

from flask import Blueprint, Response, abort, redirect, render_template, url_for

from app import csrf_valid, get_detector
from app.auth import require_admin
from app.routes.history import _csv_line, _safe_cell
from app.services.highlight import highlight_segments
from src import securelogin

security_bp = Blueprint("security", __name__)
# Le journal contient les charges des attaquants : réservé à l'administrateur.
security_bp.before_request(require_admin)

EVENT_STYLE = {
    securelogin.EV_SUCCESS: "ok",
    securelogin.EV_FAILURE: "warn",
    securelogin.EV_LOCKED: "alert",
    securelogin.EV_INJECTION: "alert",
    securelogin.EV_BRUTE: "alert",
}


def _bars(counts, order=None):
    """Lignes d'un graphique en barres horizontales, triées par valeur décroissante."""
    items = [(k or "—", int(v)) for k, v in counts.items() if v]
    items.sort(key=(lambda kv: order.index(kv[0]) if kv[0] in order else len(order)) if order
               else (lambda kv: -kv[1]))
    peak = max((v for _, v in items), default=1) or 1
    return [{"label": k, "value": v, "pct": round(100 * v / peak, 1),
             "tone": EVENT_STYLE.get(k, "brand")} for k, v in items]


@security_bp.get("/securite")
def security_page():
    data = securelogin.summary()
    return render_template(
        "securite.html", active="security", data=data,
        alerts=securelogin.list_events(limit=4, events=securelogin.ALERTS),
        events=securelogin.list_events(limit=50),
        users=securelogin.list_users(),
        bars_event=_bars(data["by_event"]),
        bars_field=_bars(data["by_field"], order=[securelogin.FIELD_USERNAME, securelogin.FIELD_PASSWORD]),
        bars_decision=_bars(data["by_decision"], order=["regex+ml", "ml", "regex"]),
        event_style=EVENT_STYLE, refreshed=datetime.now().strftime("%H:%M:%S"),
        max_failures=securelogin.MAX_FAILURES, window=securelogin.WINDOW_MINUTES,
        threshold=getattr(get_detector(), "threshold", None))


@security_bp.post("/securite/simulation")
def security_replay():
    if not csrf_valid():
        abort(400)
    securelogin.replay_scenario(get_detector())
    return redirect(url_for("security.security_page"))


@security_bp.post("/securite/vider")
def security_clear():
    if not csrf_valid():
        abort(400)
    securelogin.clear_events()
    return redirect(url_for("security.security_page"))


EXPORT_COLUMNS = ("id", "created_at", "source", "ip", "username_input", "event", "result", "field",
                  "score_username", "score_password", "decision_source", "patterns", "password_used", "target")


@security_bp.get("/securite/export.csv")
def security_export():
    rows = securelogin.list_events()

    def generate():
        yield "﻿" + _csv_line(EXPORT_COLUMNS)
        for item in rows:
            item = {**item, "patterns": " ".join(item.get("patterns") or [])}
            yield _csv_line([_safe_cell(item.get(k, "")) for k in EXPORT_COLUMNS])

    return Response(generate(), mimetype="text/csv; charset=utf-8",
                    headers={"Content-Disposition": "attachment; filename=securelogin_journal.csv"})


def _intrusion_view(item):
    by_password = item.get("field") == securelogin.FIELD_PASSWORD
    payload = (item.get("password_used") if by_password else item.get("username_input")) or ""
    shown_password = item.get("password_used") or "••••••"
    return {
        **item,
        "by_password": by_password,
        "payload": payload,
        "segments": highlight_segments(payload),
        "vulnerable_sql": (f"SELECT * FROM users WHERE username = '{item.get('username_input', '')}'"
                           f" AND password = '{shown_password}'"),
        "score": item.get("score_password") if by_password else item.get("score_username"),
    }


@security_bp.get("/intrusions")
def intrusions_page():
    items = [_intrusion_view(e) for e in securelogin.list_events(limit=200, events=(securelogin.EV_INJECTION,))]
    data = securelogin.summary()
    return render_template("intrusions.html", active="intrusions", items=items, data=data)

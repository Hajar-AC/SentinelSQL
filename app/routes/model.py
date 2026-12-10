"""Page Modèle : performances, validation croisée et figures d'évaluation."""
from flask import Blueprint, abort, render_template, send_from_directory

from app.services.model_service import FIGURES, model_context
from src.config import FIGURES_DIR

model_bp = Blueprint("model", __name__)

_ALLOWED = {name for name, _, _ in FIGURES}


@model_bp.get("/model")
def model_page():
    return render_template("model.html", active="model", **model_context())


@model_bp.get("/figures/<name>")
def figure(name):
    """Sert uniquement les quatre figures d'évaluation connues."""
    if name not in _ALLOWED:
        abort(404)
    return send_from_directory(FIGURES_DIR, name, max_age=3600)

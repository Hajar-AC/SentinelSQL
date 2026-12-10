"""Routes du tableau de bord."""
from flask import Blueprint, render_template

from app.auth import is_admin
from app.services.dashboard_service import dashboard_context

dashboard_bp = Blueprint("dashboard", __name__)


@dashboard_bp.get("/")
def dashboard():
    context = dashboard_context()
    if not is_admin():
        # Les requêtes récentes ne sont montrées qu'à l'administrateur.
        context["history"] = {**context["history"], "recent": []}
    return render_template("dashboard.html", active="dashboard", **context)

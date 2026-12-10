"""Route de démonstration WAF (Bouclier OFF vs ON et mutations adverses)."""
from flask import Blueprint, render_template

waf_demo_bp = Blueprint("waf_demo", __name__)


@waf_demo_bp.get("/waf-demo")
def index():
    return render_template("waf_demo.html", active="waf_demo")

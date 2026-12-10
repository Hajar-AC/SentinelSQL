"""Historique des analyses (SQLite) pour le tableau de bord et l'API.

Toutes les requêtes SQL sont paramétrées : le texte analysé est stocké comme
donnée, jamais exécuté. Le schéma est migré automatiquement (anciennes bases).
"""

import json
import math
import os
import sqlite3
from pathlib import Path
from contextlib import closing
from datetime import date, datetime, timedelta

from src.config import ROOT_DIR

DB_PATH = Path(os.environ.get("SQL_SHIELD_DB_PATH", ROOT_DIR / "instance" / "history.db"))

MAX_STORED_QUERY = 300
PER_PAGE = 20

# Colonnes ajoutées après la première version du schéma (migration idempotente).
_EXTRA_COLUMNS = {
    "risk": "TEXT NOT NULL DEFAULT ''",
    "decision_source": "TEXT NOT NULL DEFAULT ''",
    "patterns": "TEXT NOT NULL DEFAULT '[]'",
}
_VERDICTS = {"attack": 1, "normal": 0}


def _connect():
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DB_PATH, timeout=10)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA busy_timeout = 10000")
    return conn


def init_db():
    with closing(_connect()) as conn:
        # WAL : lectures et écriture concurrentes (plusieurs workers) sans verrou bloquant.
        # Mode persistant dans le fichier ; ignoré si le système de fichiers ne le permet pas.
        try:
            conn.execute("PRAGMA journal_mode = WAL")
        except sqlite3.DatabaseError:
            pass
    with closing(_connect()) as conn, conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS analyses (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                created_at TEXT NOT NULL,
                query TEXT NOT NULL,
                prediction INTEGER NOT NULL,
                label TEXT NOT NULL,
                score REAL NOT NULL,
                source TEXT NOT NULL
            )""")
        existing = {row["name"] for row in conn.execute("PRAGMA table_info(analyses)")}
        for column, definition in _EXTRA_COLUMNS.items():
            if column not in existing:
                conn.execute(f"ALTER TABLE analyses ADD COLUMN {column} {definition}")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_analyses_created ON analyses (created_at)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_analyses_prediction ON analyses (prediction)")


def log_analysis(result, source="web"):
    patterns = json.dumps(list(result.get("matched_strong_patterns", [])), ensure_ascii=False)
    with closing(_connect()) as conn, conn:
        cursor = conn.execute(
            "INSERT INTO analyses (created_at, query, prediction, label, score, source,"
            " risk, decision_source, patterns) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
             result["query"][:MAX_STORED_QUERY],
             int(result["prediction"]), result["label"], float(result["score"]), source,
             result.get("risk", ""), result.get("decision_source", ""), patterns))
        return int(cursor.lastrowid)


def _row_to_item(row):
    item = dict(row)
    item["score_percentage"] = round(item["score"] * 100, 1)
    try:
        item["patterns"] = json.loads(item.get("patterns") or "[]")
    except ValueError:
        item["patterns"] = []
    return item


def get_summary(limit=5):
    with closing(_connect()) as conn:
        total = conn.execute("SELECT COUNT(*) FROM analyses").fetchone()[0]
        attacks = conn.execute(
            "SELECT COUNT(*) FROM analyses WHERE prediction = 1").fetchone()[0]
        recent = [_row_to_item(r) for r in conn.execute(
            "SELECT * FROM analyses ORDER BY id DESC LIMIT ?", (int(limit),))]
    return {"total": total, "attacks": attacks, "recent": recent}


def get_stats(days=14):
    """Activité par jour (jours sans analyse inclus) + origine des détections."""
    days = max(1, min(int(days), 365))
    today = date.today()
    first = today - timedelta(days=days - 1)
    with closing(_connect()) as conn:
        per_day = {
            r["day"]: (r["total"], r["attacks"])
            for r in conn.execute(
                "SELECT substr(created_at, 1, 10) AS day, COUNT(*) AS total,"
                " COALESCE(SUM(prediction), 0) AS attacks FROM analyses"
                " WHERE substr(created_at, 1, 10) >= ? GROUP BY day",
                (first.isoformat(),))
        }
        by_decision = {
            r["decision_source"]: r["n"]
            for r in conn.execute(
                "SELECT decision_source, COUNT(*) AS n FROM analyses"
                " WHERE prediction = 1 AND decision_source != ''"
                " AND substr(created_at, 1, 10) >= ? GROUP BY decision_source",
                (first.isoformat(),))
        }
    timeline = []
    for offset in range(days):
        day = (first + timedelta(days=offset)).isoformat()
        total, attacks = per_day.get(day, (0, 0))
        timeline.append({"day": day, "total": int(total), "attacks": int(attacks)})
    return {"timeline": timeline, "by_decision": by_decision}


def list_analyses(verdict=None, page=1, per_page=PER_PAGE, query=None,
                  date_from=None, date_to=None):
    """Historique paginé avec filtres sûrs (verdict, texte et dates ISO)."""
    per_page = max(1, min(int(per_page), 100))
    where_parts, params = [], []
    if verdict in _VERDICTS:
        where_parts.append("prediction = ?")
        params.append(_VERDICTS[verdict])
    if query and str(query).strip():
        # Recherche littérale : les jokers saisis ne deviennent pas des motifs SQL.
        term = str(query).strip()[:120]
        term = term.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        where_parts.append("query LIKE ? ESCAPE '\\'")
        params.append(f"%{term}%")
    if date_from:
        where_parts.append("date(created_at) >= date(?)")
        params.append(date_from)
    if date_to:
        where_parts.append("date(created_at) <= date(?)")
        params.append(date_to)
    where = (" WHERE " + " AND ".join(where_parts)) if where_parts else ""
    with closing(_connect()) as conn:
        total = conn.execute(f"SELECT COUNT(*) FROM analyses{where}", params).fetchone()[0]
        pages = max(1, math.ceil(total / per_page))
        page = max(1, min(int(page), pages))
        rows = conn.execute(
            f"SELECT * FROM analyses{where} ORDER BY id DESC LIMIT ? OFFSET ?",
            params + [per_page, (page - 1) * per_page]).fetchall()
    return {"total": total, "page": page, "pages": pages, "per_page": per_page,
            "query": query or "", "date_from": date_from or "", "date_to": date_to or "",
            "items": [_row_to_item(r) for r in rows]}


def clear_history():
    """Supprime tout l'historique et retourne le nombre de lignes supprimées."""
    with closing(_connect()) as conn, conn:
        return conn.execute("DELETE FROM analyses").rowcount

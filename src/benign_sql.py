"""Générateur de requêtes SQL LÉGITIMES (exemples négatifs difficiles).

Le dataset brut contient surtout, en classe 0, du texte quelconque
(adresses, logs, mots de passe...) et très peu de vraies requêtes SQL
normales. Sans ces exemples, le modèle apprend « ça ressemble à du SQL »
au lieu de « c'est une attaque » et produit des faux positifs.
"""

import random
import re

SCHEMA = {
    "users": ["id", "username", "email", "age", "city", "created_at"],
    "products": ["id", "name", "price", "stock", "category_id"],
    "orders": ["id", "user_id", "total", "status", "created_at"],
    "customers": ["id", "first_name", "last_name", "country", "phone"],
    "employees": ["id", "name", "salary", "department", "hired_at"],
    "articles": ["id", "title", "author", "views", "published"],
    "invoices": ["id", "customer_id", "amount", "paid", "due_date"],
}
WORDS = ["admin", "paris", "rabat", "agadir", "shipped", "pending", "books",
         "marrakech", "alice", "bob", "premium", "draft", "france", "maroc"]
JOINS = [("users", "orders", "user_id"), ("customers", "invoices", "customer_id"),
         ("products", "orders", "id")]


def _val(rng):
    return str(rng.randint(1, 5000)) if rng.random() < 0.5 else f"'{rng.choice(WORDS)}'"


def _cond(rng, table):
    col = rng.choice(SCHEMA[table])
    kind = rng.choice(["eq", "gt", "like", "between", "in"])
    if kind == "eq":
        return f"{col} = {_val(rng)}"
    if kind == "gt":
        return f"{col} {rng.choice(['>', '<', '>=', '<=', '!='])} {rng.randint(1, 9999)}"
    if kind == "like":
        return f"{col} LIKE '%{rng.choice(WORDS)}%'"
    if kind == "between":
        a = rng.randint(1, 500)
        return f"{col} BETWEEN {a} AND {a + rng.randint(1, 500)}"
    return f"{col} IN ({', '.join(str(rng.randint(1, 99)) for _ in range(3))})"


def _where(rng, table):
    parts = [_cond(rng, table)]
    if rng.random() < 0.4:
        parts.append(f"{rng.choice(['AND', 'OR'])} {_cond(rng, table)}")
    return " WHERE " + " ".join(parts)


def _one(rng):
    t = rng.choice(list(SCHEMA))
    cols = SCHEMA[t]
    kind = rng.choice(["select", "count", "insert", "update", "delete",
                       "join", "group", "order"])

    if kind == "select":
        sel = ", ".join(rng.sample(cols, rng.randint(1, min(3, len(cols))))) \
            if rng.random() < 0.8 else "*"
        q = f"SELECT {sel} FROM {t}{_where(rng, t)}"
    elif kind == "count":
        q = f"SELECT COUNT(*) FROM {t}{_where(rng, t)}"
    elif kind == "insert":
        c = rng.sample(cols[1:], 2)
        q = f"INSERT INTO {t} ({', '.join(c)}) VALUES ({_val(rng)}, {_val(rng)})"
    elif kind == "update":
        q = f"UPDATE {t} SET {rng.choice(cols[1:])} = {_val(rng)} WHERE id = {rng.randint(1, 9999)}"
    elif kind == "delete":
        q = f"DELETE FROM {t} WHERE id = {rng.randint(1, 9999)}"
    elif kind == "join":
        a, b, fk = rng.choice(JOINS)
        q = (f"SELECT x.{SCHEMA[a][1]}, y.{SCHEMA[b][1]} FROM {a} x "
             f"JOIN {b} y ON x.id = y.{fk}{_where(rng, a).replace('WHERE ', 'WHERE x.')}")
    elif kind == "group":
        c = rng.choice(cols[1:])
        q = f"SELECT {c}, COUNT(*) FROM {t} GROUP BY {c} HAVING COUNT(*) > {rng.randint(1, 20)}"
    else:
        q = f"SELECT * FROM {t}{_where(rng, t)} ORDER BY {rng.choice(cols)} {rng.choice(['ASC', 'DESC'])} LIMIT {rng.randint(1, 100)}"

    if rng.random() < 0.3:          # style « tokenisé » comme dans le dataset
        q = re.sub(r"([=(),<>])", r"  \1  ", q)
    if rng.random() < 0.15:
        q = q.lower()
    return q


def generate_benign_sql(n=3000, seed=42):
    rng = random.Random(seed)
    out, seen, tries = [], set(), 0
    while len(out) < n and tries < n * 20:
        tries += 1
        q = _one(rng)
        if q not in seen:
            seen.add(q)
            out.append(q)
    return out


# ======================================================================
# V2 : requêtes légitimes COMPLEXES (UNION légitimes, sous-requêtes, CTE,
# valeurs piégeuses, commentaires, idiomes...) avec catégorie.
# Objectif : le modèle doit apprendre que « UNION », « SELECT », « ; », « -- »
# ou « password » ne suffisent pas à faire une attaque.
# ======================================================================

import pandas as pd  # noqa: E402

TWINS = [   # groupes de tables « jumelles » (mêmes colonnes) : base des UNION légitimes
    (("customers", "suppliers", "partners"), ["name", "email", "city", "country", "phone"]),
    (("orders_2019", "orders_2020", "orders_2021", "orders_archive"),
     ["id", "total", "status", "created_at", "customer_id"]),
    (("products", "discontinued_products", "seasonal_products"),
     ["id", "name", "price", "category_id", "stock"]),
    (("employees", "interns", "former_employees"),
     ["first_name", "last_name", "department", "hired_at", "city"]),
    (("blog_posts", "tutorials", "webinars"), ["title", "author", "views", "published_at"]),
    (("leads", "newsletter_list", "customers"), ["email", "created_at", "country"]),
    (("invoices_q1", "invoices_q2", "invoices_q3", "invoices_q4"),
     ["id", "amount", "due_date", "paid"]),
    (("students", "teachers", "alumni"), ["first_name", "last_name", "email", "city"]),
    (("saved_items", "basket_items", "pending_items"), ["product_id", "user_id", "added_at"]),
    (("ventes_2022", "ventes_2023", "ventes_2024"), ["id", "montant", "ville", "client"]),
    (("users", "archived_users", "former_users"), ["username", "email", "created_at"]),
]
PLACES = ["Paris", "Rabat", "Agadir", "Lyon", "Fès", "Tanger", "France", "Maroc", "Spain"]
TAGS = ["client", "supplier", "active", "archive", "type_a", "web", "store"]
TRICKY = ["O''Brien", "it''s fine", "Salt & Pepper", "a -- b", "x; y", "select the best or leave",
          "union station", "drop zone", "1=1 is true", "semi;colon", "100% sure", "or else",
          "and then some", "hello /* world */", "Jean-Luc", "C:\\temp", "table or chair",
          "how to select a union rep", "where is my order"]
FREE_TABLES = ["customers", "orders", "products", "tickets", "students", "payments",
               "articles", "inventory", "reservations", "projects", "devices", "courses"]
FREE_COLS = ["id", "name", "status", "total", "city", "created_at", "category", "email",
             "price", "qty", "label", "score", "title", "country"]


def _lit(rng):
    return str(rng.randint(1, 3000)) if rng.random() < 0.5 else f"'{rng.choice(PLACES + TAGS)}'"


def _twin_cond(rng, cols):
    c = rng.choice(cols)
    return rng.choice([f"{c} = {_lit(rng)}", f"{c} LIKE '%{rng.choice(['a', 'er', 'on'])}%'",
                       f"{c} IS NOT NULL", f"{c} > {rng.randint(1, 500)}",
                       f"{c} IN ({_lit(rng)}, {_lit(rng)})"])


def _legit_union(rng):
    tables, cols = rng.choice(TWINS)
    a, b = rng.sample(tables, 2)
    chosen = rng.sample(cols, rng.randint(1, min(3, len(cols))))
    tag = rng.random() < 0.25
    sel_a = ", ".join((f"'{rng.choice(TAGS)}' AS source", *chosen) if tag else chosen)
    sel_b = ", ".join((f"'{rng.choice(TAGS)}'", *chosen) if tag else chosen)
    wa = f" WHERE {_twin_cond(rng, cols)}" if rng.random() < 0.45 else ""
    wb = f" WHERE {_twin_cond(rng, cols)}" if rng.random() < 0.45 else ""
    kw = rng.choice(["UNION", "UNION ALL"])
    sep = rng.choice([" ", " ", "\n"])
    q = f"SELECT {sel_a} FROM {a}{wa}{sep}{kw}{sep}SELECT {sel_b} FROM {b}{wb}"
    if rng.random() < 0.3:
        q = f"({q.split(sep + kw + sep)[0]}) {kw} ({q.split(sep + kw + sep)[1]})"
    if rng.random() < 0.4:
        q += f" ORDER BY {rng.choice(chosen if not tag else ['1', '2'])}"
    if rng.random() < 0.15:
        q += f" LIMIT {rng.randint(5, 100)}"
    return q


def _free_where(rng, n=None):
    parts = []
    for i in range(n or rng.randint(1, 3)):
        c = rng.choice(FREE_COLS)
        cond = rng.choice([f"{c} = {_lit(rng)}", f"{c} <> {_lit(rng)}",
                           f"{c} BETWEEN {rng.randint(1, 50)} AND {rng.randint(51, 900)}",
                           f"{c} LIKE '{rng.choice(['a', 'b', 'S'])}%'", f"{c} IS NULL",
                           f"{c} NOT IN ({_lit(rng)}, {_lit(rng)})",
                           f"{c} >= {rng.randint(1, 900)}"])
        parts.append(cond if i == 0 else f"{rng.choice(['AND', 'AND', 'OR'])} {cond}")
    return " WHERE " + " ".join(parts)


def _complex_one(rng):
    t, t2 = rng.sample(FREE_TABLES, 2)
    cols = rng.sample(FREE_COLS, rng.randint(1, 4))
    cat = rng.choices(
        ["union_legit", "select_complex", "where_1eq1", "join", "aggregate", "subquery",
         "cte_window", "dml", "ddl", "tricky_literals", "comments", "login_lookup",
         "case_coalesce"],
        [26, 12, 4, 8, 7, 8, 5, 9, 3, 8, 5, 3, 2])[0]

    if cat == "union_legit":
        q = _legit_union(rng)
    elif cat == "select_complex":
        q = f"SELECT {', '.join(cols)} FROM {t}{_free_where(rng)}"
        if rng.random() < 0.6:
            q += f" ORDER BY {rng.choice(cols)} {rng.choice(['ASC', 'DESC'])}"
        if rng.random() < 0.4:
            q += f" LIMIT {rng.randint(1, 100)}" + (f" OFFSET {rng.randint(0, 200)}" if rng.random() < 0.3 else "")
    elif cat == "where_1eq1":
        q = f"SELECT * FROM {t} WHERE 1=1" + "".join(
            f" AND {c} = {_lit(rng)}" for c in rng.sample(FREE_COLS, rng.randint(1, 3)))
    elif cat == "join":
        a, b = rng.sample(["a", "b", "c", "x", "y", "t1", "t2"], 2)
        q = (f"SELECT {a}.{cols[0]}, {b}.{rng.choice(FREE_COLS)} FROM {t} {a} "
             f"{rng.choice(['JOIN', 'INNER JOIN', 'LEFT JOIN'])} {t2} {b} ON {a}.id = {b}.{t[:-1]}_id"
             f"{_free_where(rng, 1).replace('WHERE ', 'WHERE ' + a + '.')}")
    elif cat == "aggregate":
        c = rng.choice(FREE_COLS)
        q = (f"SELECT {c}, {rng.choice(['COUNT(*)', 'SUM(total)', 'AVG(price)', 'MAX(score)'])} "
             f"FROM {t}{_free_where(rng, 1) if rng.random() < 0.5 else ''} GROUP BY {c}"
             f"{f' HAVING COUNT(*) > {rng.randint(1, 30)}' if rng.random() < 0.5 else ''}")
    elif cat == "subquery":
        q = rng.choice([
            f"SELECT {cols[0]} FROM {t} WHERE id IN (SELECT {t[:-1]}_id FROM {t2}{_free_where(rng, 1)})",
            f"SELECT * FROM {t} x WHERE EXISTS (SELECT 1 FROM {t2} y WHERE y.{t[:-1]}_id = x.id)",
            f"SELECT {cols[0]}, (SELECT COUNT(*) FROM {t2} y WHERE y.{t[:-1]}_id = x.id) AS n FROM {t} x",
            f"SELECT {cols[0]} FROM {t} WHERE total > (SELECT AVG(total) FROM {t})",
            f"SELECT * FROM {t} WHERE id NOT IN (SELECT {t[:-1]}_id FROM {t2})",
        ])
    elif cat == "cte_window":
        q = rng.choice([
            f"WITH r AS (SELECT * FROM {t}{_free_where(rng, 1)}) SELECT {cols[0]}, COUNT(*) FROM r GROUP BY {cols[0]}",
            f"SELECT {cols[0]}, RANK() OVER (PARTITION BY {rng.choice(FREE_COLS)} ORDER BY {rng.choice(FREE_COLS)} DESC) AS rk FROM {t}",
            f"SELECT {cols[0]}, ROW_NUMBER() OVER (ORDER BY {rng.choice(FREE_COLS)}) FROM {t}",
        ])
    elif cat == "dml":
        kind = rng.choice(["insert", "insert_multi", "update", "delete", "insert_select"])
        if kind == "insert":
            c = rng.sample(FREE_COLS[1:], 3)
            q = f"INSERT INTO {t} ({', '.join(c)}) VALUES ({_lit(rng)}, {_lit(rng)}, {_lit(rng)})"
        elif kind == "insert_multi":
            c = rng.sample(FREE_COLS[1:], 2)
            vals = ", ".join(f"({_lit(rng)}, {_lit(rng)})" for _ in range(rng.randint(2, 4)))
            q = f"INSERT INTO {t} ({', '.join(c)}) VALUES {vals}"
        elif kind == "update":
            sets = ", ".join(f"{c} = {_lit(rng)}" for c in rng.sample(FREE_COLS[1:], rng.randint(1, 3)))
            q = f"UPDATE {t} SET {sets}{_free_where(rng, rng.randint(1, 2))}"
        elif kind == "delete":
            q = f"DELETE FROM {t}{_free_where(rng, rng.randint(1, 2))}"
        else:
            q = f"INSERT INTO {t}_backup ({cols[0]}) SELECT {cols[0]} FROM {t}{_free_where(rng, 1)}"
    elif cat == "ddl":
        q = rng.choice([
            f"CREATE TABLE {t}_tmp (id INT PRIMARY KEY, {cols[0]} VARCHAR(100) NOT NULL)",
            f"ALTER TABLE {t} ADD COLUMN {rng.choice(['notes', 'flag', 'ref'])} VARCHAR(50)",
            f"CREATE INDEX idx_{t}_{cols[0]} ON {t} ({cols[0]})",
            f"DROP TABLE IF EXISTS {t}_tmp",
            f"CREATE VIEW v_{t} AS SELECT {cols[0]} FROM {t}",
        ])
    elif cat == "tricky_literals":
        val = rng.choice(TRICKY)
        c = rng.choice(["name", "title", "body", "label", "message", "question"])
        q = rng.choice([
            f"SELECT * FROM {t} WHERE {c} = '{val}'",
            f"SELECT * FROM {t} WHERE {c} LIKE '%{val}%'",
            f"INSERT INTO {t} ({c}) VALUES ('{val}')",
            f"UPDATE {t} SET {c} = '{val}' WHERE id = {rng.randint(1, 999)}",
        ])
    elif cat == "comments":
        base = f"SELECT {', '.join(cols)} FROM {t}{_free_where(rng, 1)}"
        q = rng.choice([
            f"{base} -- {rng.choice(['active only', 'monthly report', 'legacy query', 'used by dashboard'])}",
            f"/* {rng.choice(['report', 'export', 'cron job'])} */ {base}",
            f"{base} /* {rng.choice(['v2', 'needs index', 'tested'])} */",
            f"{base}; ",
        ])
    elif cat == "login_lookup":
        q = rng.choice([
            f"SELECT id, username FROM users WHERE username = '{rng.choice(WORDS)}' AND password_hash = '{rng.randint(10**11, 10**12)}abcdef'",
            f"SELECT * FROM users WHERE email = '{rng.choice(WORDS)}@example.com' AND active = 1",
            f"UPDATE users SET password = '{rng.choice(WORDS)}{rng.randint(100, 999)}' WHERE id = {rng.randint(1, 999)}",
            f"SELECT username, email FROM users WHERE id = {rng.randint(1, 999)}",
        ])
    else:  # case_coalesce
        q = (f"SELECT {cols[0]}, CASE WHEN {rng.choice(FREE_COLS)} > {rng.randint(1, 100)} "
             f"THEN 'high' ELSE 'low' END AS lvl, COALESCE({rng.choice(FREE_COLS)}, 'n/a') FROM {t}")

    # variations de forme
    r = rng.random()
    if r < 0.25:
        q = re.sub(r"([=(),<>])", r"  \1  ", q)
    elif r < 0.35:
        q = re.sub(r" (FROM|WHERE|UNION ALL|UNION|ORDER BY|GROUP BY) ", r"\n\1 ", q)
    if rng.random() < 0.12:
        q = q.lower()
    if rng.random() < 0.2 and not q.rstrip().endswith((";", "*/")) and "--" not in q:
        q += ";"
    return cat, q


def generate_complex_benign_sql(n=4000, seed=7):
    """DataFrame [query, label=0, category] de requêtes légitimes complexes."""
    rng = random.Random(seed)
    rows, seen, tries = [], set(), 0
    while len(rows) < n and tries < n * 30:
        tries += 1
        cat, q = _complex_one(rng)
        if q not in seen:
            seen.add(q)
            rows.append({"query": q, "label": 0, "category": cat})
    return pd.DataFrame(rows)

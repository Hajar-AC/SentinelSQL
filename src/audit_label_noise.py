"""Repère les étiquettes « attaque » douteuses du jeu d'entraînement (lecture seule).

Le dataset contient des mots isolés (« delete », « end », « s »…) étiquetés comme injection.
Ils pénalisent le rappel mesuré sans rien dire du modèle. Ce script NE MODIFIE PAS le jeu
de données (le découpage train/test doit rester identique) : il écrit la liste des
candidats à relire dans reports/label_noise_candidates.csv.

Utilisation : python -m src.audit_label_noise
"""
import re


from src.config import RAW_SQL_PATH, REPORTS_DIR
from src.data_loader import find_column, load_raw_dataset, normalize_labels, QUERY_CANDIDATES, LABEL_CANDIDATES
from src.features import strong_signals

_SQL_KEYWORDS = re.compile(
    r"\b(select|union|insert|update|delete|drop|exec|execute|sleep|waitfor|or|and|from|where)\b", re.I)
_META = re.compile(r"['\"`;#]|--|/\*|%[0-9a-f]{2}|0x[0-9a-f]+|=", re.I)


def reasons(query):
    out = []
    text = str(query).strip()
    if len(re.findall(r"\w+", text)) <= 1 and not _META.search(text):
        out.append("mot_isole_sans_syntaxe_sql")
    if len(text) <= 3:
        out.append("tres_court")
    if not strong_signals(text) and not _SQL_KEYWORDS.search(text) and not _META.search(text):
        out.append("aucun_signal_sql")
    return out


def main():
    df = load_raw_dataset(RAW_SQL_PATH)
    qcol = find_column(df.columns, QUERY_CANDIDATES)
    lcol = find_column(df.columns, LABEL_CANDIDATES)
    df = df[[qcol, lcol]].dropna().copy()
    df.columns = ["query", "label"]
    df["label"] = normalize_labels(df["label"])
    attacks = df[df["label"] == 1].drop_duplicates("query")
    attacks = attacks.assign(reasons=attacks["query"].map(lambda q: "|".join(reasons(q))))
    suspect = attacks[attacks["reasons"] != ""].sort_values("query")
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    out = REPORTS_DIR / "label_noise_candidates.csv"
    suspect.to_csv(out, index=False, encoding="utf-8-sig")
    print(f"Attaques distinctes : {len(attacks)} | candidats au bruit d'étiquette : {len(suspect)} "
          f"({len(suspect) / max(1, len(attacks)):.1%})")
    print(suspect["reasons"].value_counts().to_string())
    print(f"Écrit : {out}")


if __name__ == "__main__":
    main()

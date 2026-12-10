"""Repères visuels : localise dans la requête brute les fragments suspects.

Ces plages servent uniquement à l'affichage (surlignage). La décision reste
prise par src.predict ; les offsets portent sur le texte saisi par l'utilisateur.
"""
import re

_RULES = (
    ("union", "UNION SELECT : extraction de données d'une autre table",
     re.compile(r"\bunion\b(?:\s+all)?\s+select\b", re.I)),
    ("stacked", "Requête empilée : une seconde instruction est injectée",
     re.compile(r";\s*(?:drop|delete|insert|update|exec|execute|select|shutdown|create|alter|truncate)\b", re.I)),
    ("tautology", "Condition toujours vraie : contourne le filtre WHERE",
     re.compile(r"\b(?:or|and)\b\s*\(?\s*(['\"]?)(\w+)\1\s*=\s*\(?\s*(['\"]?)\2\3?|\bor\b\s+(?:true|1)\b", re.I)),
    ("time", "Fonction de délai : injection aveugle basée sur le temps",
     re.compile(r"\b(?:sleep|benchmark|pg_sleep|waitfor\s+delay)\b", re.I)),
    ("sensitive", "Accès aux métadonnées, fichiers ou procédures système",
     re.compile(r"\b(?:information_schema|load_file|into\s+(?:out|dump)file|xp_cmdshell|"
                r"extractvalue|updatexml|sys\.\w+|pg_catalog)\b|@@version", re.I)),
    ("comment", "Commentaire SQL : tronque la fin de la requête d'origine",
     re.compile(r"--[^\n]*|#[^\n]*|/\*.*?(?:\*/|$)", re.S)),
)


def highlight_spans(query):
    """Retourne des plages triées et sans chevauchement : [{start, end, kind, label}]."""
    text = str(query)
    taken, spans = [], []
    for kind, label, pattern in _RULES:
        for match in pattern.finditer(text):
            start, end = match.span()
            if end <= start or any(start < b and a < end for a, b in taken):
                continue
            taken.append((start, end))
            spans.append({"start": start, "end": end, "kind": kind, "label": label})
    return sorted(spans, key=lambda s: s["start"])


def highlight_segments(query):
    """Découpe le texte en morceaux [{text, kind, label}] pour un rendu côté serveur.

    Les morceaux sans repère ont kind=None ; Jinja échappe chaque morceau.
    """
    text = str(query)
    pos, parts = 0, []
    for span in highlight_spans(text):
        if span["start"] > pos:
            parts.append({"text": text[pos:span["start"]], "kind": None, "label": ""})
        parts.append({"text": text[span["start"]:span["end"]], "kind": span["kind"], "label": span["label"]})
        pos = span["end"]
    if pos < len(text):
        parts.append({"text": text[pos:], "kind": None, "label": ""})
    return parts

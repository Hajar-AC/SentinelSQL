"""Normalisation des requêtes (anti-évasion) et calcul du « squelette »
utilisé pour regrouper les quasi-doublons avant le découpage train/test."""

import re
from urllib.parse import unquote

_BLOCK_COMMENT = re.compile(r"/\*.*?\*/", re.S)
# Commentaire conditionnel MySQL : /*!50000UNION*/ est EXÉCUTÉ par MySQL.
# On garde donc son contenu au lieu de le supprimer (sinon : angle mort d'évasion).
_VERSIONED_COMMENT = re.compile(r"/\*!\d*(.*?)\*/", re.S)
_SPACES = re.compile(r"\s+")
# Les datasets mélangent « id = 5 » et « id=5 » : on supprime les espaces
# autour de la ponctuation SQL pour ne pas apprendre un artefact de format.
_AROUND_PUNCT = re.compile(r"\s*([=(),<>])\s*")
# « UNION+SELECT » : le « + » encode un espace dans une URL / un formulaire.
_KW = r"(?:union|select|all|distinct|from|where|and|or|order|group|by)"
_PLUS_AFTER_KW = re.compile(rf"(?i)\b({_KW})\+")
_PLUS_BEFORE_KW = re.compile(rf"(?i)\+(?={_KW}\b)")


def normalize_query(query, max_decode=2):
    """Décodage URL (jusqu'à 2 fois), conservation des commentaires MySQL
    conditionnels, suppression des commentaires /* */ (évasion UNION/**/SELECT),
    « + » interprété comme espace dans les requêtes encodées, format d'espaces
    canonique."""
    text = str(query)

    for _ in range(max_decode):
        decoded = unquote(text)
        if decoded == text:
            break
        text = decoded

    text = _VERSIONED_COMMENT.sub(r" \1 ", text)
    text = _BLOCK_COMMENT.sub(" ", text)
    if " " not in text and text.count("+") >= 2:      # requête entièrement « form-encoded »
        text = text.replace("+", " ")
    else:
        text = _PLUS_AFTER_KW.sub(r"\1 ", text)
        text = _PLUS_BEFORE_KW.sub(" ", text)
    text = _SPACES.sub(" ", text).strip()
    return _AROUND_PUNCT.sub(r"\1", text)


def _normalize_for_skeleton(query, max_decode=2):
    """Ancienne normalisation, GELÉE volontairement : les clés de groupe (squelettes)
    déterminent le découpage train/test. Les garder identiques garantit que le jeu
    de test est exactement le même avant/après amélioration (comparaison fiable)."""
    text = str(query)
    for _ in range(max_decode):
        decoded = unquote(text)
        if decoded == text:
            break
        text = decoded
    text = _BLOCK_COMMENT.sub(" ", text)
    text = _SPACES.sub(" ", text).strip()
    return _AROUND_PUNCT.sub(r"\1", text)


def skeleton(query):
    """Requête sans ses valeurs littérales : 'id = 5' et 'id = 7' donnent
    le même squelette. Sert de clé de groupe (anti-fuite de données)."""
    text = _normalize_for_skeleton(query).lower()
    text = re.sub(r"'[^']*'?", "'s'", text)
    text = re.sub(r'"[^"]*"?', '"s"', text)
    text = re.sub(r"\b0x[0-9a-f]+\b", "0", text)
    text = re.sub(r"\b\d+(?:\.\d+)?\b", "0", text)
    return _SPACES.sub(" ", text).strip()

"""Extraction de caractéristiques et règles Regex du détecteur d'injections SQL.

Sections : motifs suspects, gravité, caractéristiques lexicales/structurelles,
transformateurs scikit-learn (LexicalFeatures, HybridFeatures), explication des
motifs, et signatures fortes contextuelles (`strong_signals`) utilisées par le
détecteur Regex et par la décision hybride.
"""
import re
import numpy as np

from scipy.sparse import csr_matrix, hstack
from sklearn.base import BaseEstimator, TransformerMixin
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.preprocessing import MaxAbsScaler

from src.text_utils import normalize_query


# ============================================================
# 1. MOTIFS SUSPECTS
# ============================================================

_CONST = r"""(?:-?\d+(?:\.\d+)?|'[^']*'?|"[^"]*"?|true|false)"""

PATTERNS = {
    "single_quote": r"'",
    "double_quote": r'"',
    "semicolon": r";",
    "sql_comment": r"--|#|/\*|\*/",

    "union_select": (
        r"\bunion\b\s*(?:all\s+|distinct\s+)?\(?\s*select\b"
    ),

    "boolean_operator": r"\b(?:or|and)\b",
    "numeric_tautology": r"\b(\d+)\s*=\s*\1\b",

    "string_tautology": (
        r"""(['"])([^'"]*)\1\s*=\s*(['"])\2\3?"""
    ),

    "identifier_tautology": (
        r"\b([a-z_][a-z0-9_]*)\s*=\s*\1\b"
    ),

    "or_tautology": (
        r"\bor\b\s*(?:"
        r"(\d+)\s*=\s*\1\b"
        r"|(['\"])([^'\"]*)\2\s*=\s*(['\"])\3\4?"
        r"|([a-z_]\w*)\s*=\s*\5\b)"
    ),

    "time_function": (
        r"\b(?:sleep|pg_sleep|benchmark)\s*\("
        r"|\bwaitfor\s+delay\b"
        r"|\bdbms_pipe\.receive_message\b"
        r"|\bdbms_lock\.sleep\b"
    ),

    "schema_function": (
        r"\b(?:version|database|current_user|information_schema)\b"
        r"|@@version"
    ),

    "ddl_dml": (
        r"\b(?:drop|alter|insert|update|delete|truncate|create)\b"
    ),

    "url_encoding": r"%[0-9a-f]{2}",
    "hex_encoding": r"\b0x[0-9a-f]+\b",
    "subquery": r"\(\s*select\b",
    "concat_function": r"\bconcat\s*\(",
    "exec_command": r"\b(?:exec|execute)\b",

    "stacked_query": (
        r";\s*(?:select|insert|update|delete|drop|alter|create|truncate|"
        r"exec|execute|waitfor|shutdown|declare|grant|call)\b"
    ),

    "or_const_comparison": (
        rf"\bor\b\s*\(?\s*{_CONST}\s*"
        r"(?:=|<>|!=|<=|>=|<|>|\bnot\s+like\b|\blike\b|\bbetween\b|\bin\b)"
        r"|\bor\s+(?:true|not\s+0)\b"
    ),

    "and_const_comparison": (
        rf"\band\b\s*\(?\s*{_CONST}\s*"
        rf"(?:=|<>|!=|<=|>=|<|>)\s*{_CONST}"
    ),

    "where_const_comparison": (
        rf"\bwhere\b\s*{_CONST}\s*=\s*{_CONST}"
    ),

    "blind_extraction": (
        r"\b(?:substring|substr|mid)\s*\(\s*\(\s*select\b"
        r"|\b(?:ascii|ord)\s*\(\s*(?:substring|substr|mid)\s*\("
        r"|\b(?:and|or)\b\s*\(?\s*(?:select\b|exists\s*\(\s*select\b)"
        r"|\blength\s*\(\s*(?:database\s*\(|\(\s*select\b)"
        r"|\bif\s*\(\s*(?:ord|ascii|\(\s*select\b)"
    ),

    "error_function": (
        r"\b(?:extractvalue|updatexml|xmltype)\s*\("
        r"|\bctxsys\.\w+"
        r"|\butl_inaddr\.\w+"
        r"|\bfloor\s*\(\s*rand\s*\("
        r"|\bconvert\s*\(\s*int\s*,"
        r"|\bcast\s*\(.{0,80}?\bas\s+(?:int|integer|signed)\b"
    ),

    "sensitive_target": (
        r"\b(?:password|passwd|pwd|pass|user_pass|upass|pw|secret|token|api_key|"
        r"hash|salt|credit_card|card_number|cvv|ssn|authentication_string|"
        r"information_schema|sysobjects|syscolumns|sqlite_master|pg_catalog|"
        r"pg_shadow|mysql\.user|all_tables|user_tables|schemata|xp_cmdshell)\b"
    ),

    "versioned_comment": r"/\*!\d*",
    "empty_comment": r"/\*\s*\*/",
}

RAW_PATTERNS = {
    "sql_comment",
    "url_encoding",
    "versioned_comment",
    "empty_comment",
}

COMPILED = {
    name: re.compile(pattern, re.IGNORECASE)
    for name, pattern in PATTERNS.items()
}


# ============================================================
# 2. GRAVITE ET DESCRIPTIONS
# ============================================================

SEVERITY = {
    "single_quote": "low",
    "double_quote": "low",
    "semicolon": "low",
    "boolean_operator": "low",
    "ddl_dml": "low",

    "sql_comment": "medium",
    "schema_function": "medium",
    "subquery": "medium",
    "exec_command": "medium",
    "hex_encoding": "medium",
    "url_encoding": "medium",
    "concat_function": "medium",
    "and_const_comparison": "medium",
    "sensitive_target": "medium",
    "versioned_comment": "medium",
    "empty_comment": "medium",

    "union_select": "high",
    "numeric_tautology": "high",
    "string_tautology": "high",
    "identifier_tautology": "high",
    "or_tautology": "high",
    "time_function": "high",
    "stacked_query": "high",
    "or_const_comparison": "high",
    "blind_extraction": "high",
    "error_function": "high",

    "where_const_comparison": "low",
}

SEVERITY_ORDER = {
    "low": 0,
    "medium": 1,
    "high": 2,
}

DESCRIPTIONS = {
    "single_quote": "Apostrophe (peut fermer une chaîne SQL)",
    "double_quote": "Guillemet double",
    "semicolon": "Point-virgule (séparateur d'instructions)",
    "sql_comment": "Commentaire SQL pour couper la fin de la requête",
    "union_select": "UNION SELECT : extraction de données d'autres tables",
    "boolean_operator": "Opérateur logique AND / OR",
    "numeric_tautology": "Condition toujours vraie (1=1)",
    "string_tautology": "Condition toujours vraie entre chaînes",
    "identifier_tautology": "Condition toujours vraie entre identifiants",
    "or_tautology": "OR suivi d'une condition toujours vraie",
    "time_function": "Fonction de délai : injection aveugle temporelle",
    "schema_function": "Accès aux informations système ou schéma",
    "ddl_dml": "Instruction de modification SQL",
    "url_encoding": "Caractères encodés en URL",
    "hex_encoding": "Valeur hexadécimale",
    "subquery": "Sous-requête SQL",
    "concat_function": "Fonction CONCAT",
    "exec_command": "EXEC / EXECUTE : exécution de commande",
    "stacked_query": "Requêtes SQL empilées",
    "or_const_comparison": "OR suivi d'une comparaison de constantes",
    "and_const_comparison": "AND suivi d'une comparaison de constantes",
    "where_const_comparison": "Comparaison de constantes dans WHERE",
    "blind_extraction": "Extraction caractère par caractère",
    "error_function": "Fonction pouvant provoquer une erreur révélatrice",
    "sensitive_target": "Cible sensible ou information système",
    "versioned_comment": "Commentaire MySQL conditionnel",
    "empty_comment": "Commentaire vide utilisé comme espace",
}


# ============================================================
# 3. REGEX STRUCTURELLES
# ============================================================

_RE_SELECT = re.compile(r"\bselect\b")
_RE_UNION = re.compile(r"\bunion\b")
_RE_WHERE = re.compile(r"\bwhere\b")
_RE_OR = re.compile(r"\bor\b")
_RE_AND = re.compile(r"\band\b")
_RE_CMP = re.compile(r"<>|!=|<=|>=")
_RE_1EQ1 = re.compile(r"\b1\s*=\s*1\b")

_RE_UNION_SELECT = COMPILED["union_select"]
_RE_FROM = re.compile(r"\bfrom\b")
_RE_SELECT_WORD = re.compile(r"\bselect\b")
_RE_COMMENT_CUT = re.compile(r"--|#|/\*|;")

_RE_WHERE_EQ_TAIL = re.compile(
    r"[\w.]+=(?:-?\d+|'[^']*'?)\)*\s*$"
)

_PROBE_COL = re.compile(
    r"null|-?\d+|'[^']*'?|0x[0-9a-f]+|@@\w+|\w+\(\)|"
    r"current_user|current_database"
)

_RE_COMMENT_EMPTY_END = re.compile(
    r"(?:--[\s+\-]*|#\s*|/\*(?![\s\S]*\*/)[\s\S]*)$"
)

_RE_COMMENT_PROSE = re.compile(
    r"(?:--|#)\s+[a-z]{3,}(?:\s+[a-z']{2,})+$"
)

_RE_KEYWORD_CASE = re.compile(
    r"\b(?:union|select|from|where|and|or|insert|update|delete|"
    r"drop|sleep|waitfor|null|all)\b",
    re.I
)

_RE_PLUS_KW = re.compile(
    r"\b(?:union|select|from|where|and|or|all)\+",
    re.I
)

_RE_DOUBLE_ENC = re.compile(
    r"%25[0-9a-f]{2}",
    re.I
)


# ============================================================
# 4. NOUVELLES CARACTERISTIQUES v5
# ============================================================

_RE_ORACLE_NETWORK = re.compile(
    r"\b(?:utl_http|utl_inaddr|utl_tcp|utl_smtp|utl_ftp)\s*\.",
    re.I
)

_RE_FILE_ACCESS = re.compile(
    r"\b(?:bfilename|load_file|into\s+outfile|into\s+dumpfile)\b",
    re.I
)

_RE_SYSTEM_PROCEDURE = re.compile(
    r"\b(?:sp_addsrvrolemember|sp_addrolemember|"
    r"xp_cmdshell|sp_configure|sp_executesql)\b",
    re.I
)

_RE_OBFUSCATION_FUNCTION = re.compile(
    r"\b(?:elt|bin|ord|hex|char|ascii|unhex|"
    r"conv|substring|substr|mid)\s*\(",
    re.I
)

_RE_EXISTS_SUBQUERY = re.compile(
    r"\b(?:and|or|where|having)\b\s*\(?\s*"
    r"(?:not\s+)?exists\s*\(\s*select\b"
    r"|\bexists\s*\(\s*select\b",
    re.I
)

_RE_HEX_LITERAL = re.compile(
    r"\b0x[0-9a-f]{4,}\b",
    re.I
)

_RE_HEX_SQL_KEYWORDS = re.compile(
    r"(?:73656c656374|756e696f6e|"
    r"696e73657274|757064617465|"
    r"64656c657465|64726f70)",
    re.I
)


# ============================================================
# 5. CARACTERISTIQUES UNION
# ============================================================

def _union_features(lower):
    matches = list(_RE_UNION_SELECT.finditer(lower))

    if not matches:
        return {
            "union_present": 0,
            "union_no_leading_select": 0,
            "union_probe_cols": 0,
            "union_no_from": 0,
            "union_sensitive_after": 0,
            "union_after_where_eq": 0,
        }

    before = lower[:matches[0].start()]
    after = lower[matches[-1].end():]

    head = _RE_COMMENT_CUT.split(after, maxsplit=1)[0]
    cols_part = re.split(r"\bfrom\b", head, maxsplit=1)[0]

    cols = [
        column.strip()
        for column in cols_part.split(",")
        if column.strip()
    ]

    return {
        "union_present": 1,
        "union_no_leading_select": int(
            not _RE_SELECT_WORD.search(before)
        ),
        "union_probe_cols": int(
            bool(cols) and all(
                _PROBE_COL.fullmatch(column)
                for column in cols
            )
        ),
        "union_no_from": int(not _RE_FROM.search(head)),
        "union_sensitive_after": int(
            bool(COMPILED["sensitive_target"].search(after))
        ),
        "union_after_where_eq": int(
            " where " in f" {before}"
            and bool(_RE_WHERE_EQ_TAIL.search(before[-120:]))
        ),
    }


def _weird_case(text):
    return sum(
        1
        for match in _RE_KEYWORD_CASE.findall(text)
        if match not in (
            match.lower(),
            match.upper(),
            match.capitalize()
        )
    )


# ============================================================
# 6. EXTRACTION DES CARACTERISTIQUES LEXICALES
# ============================================================

def _lexical_features(raw):

    raw = str(raw)
    norm = normalize_query(raw)
    lower = norm.lower()

    size = max(len(norm), 1)

    f = {
        "query_length": len(norm),
        "word_count": len(norm.split()),
        "digit_count": sum(c.isdigit() for c in norm),

        "special_char_count": sum(
            not c.isalnum() and not c.isspace()
            for c in norm
        ),

        "single_quote_count": norm.count("'"),
        "double_quote_count": norm.count('"'),
        "semicolon_count": norm.count(";"),

        "special_ratio": sum(
            not c.isalnum() and not c.isspace()
            for c in norm
        ) / size,

        "percentage_ratio": raw.count("%") / max(len(raw), 1),

        "select_count": len(_RE_SELECT.findall(lower)),
        "union_count": len(_RE_UNION.findall(lower)),
        "where_count": len(_RE_WHERE.findall(lower)),
        "or_count": len(_RE_OR.findall(lower)),
        "and_count": len(_RE_AND.findall(lower)),

        "equal_count": norm.count("="),
        "comparison_count": len(_RE_CMP.findall(norm)),

        "contains_1_equal_1": int(
            bool(_RE_1EQ1.search(lower))
        ),

        "or_with_equal": int(
            bool(_RE_OR.search(lower)) and "=" in norm
        ),

        "union_with_select": int(
            "union" in lower and "select" in lower
        ),

        "normalization_changed": int(
            norm != raw.strip()
        ),
    }

    # Motifs regex existants
    for name, pattern in COMPILED.items():

        target = raw if name in RAW_PATTERNS else norm

        f[f"pattern_{name}"] = len(
            pattern.findall(target)
        )

    # --------------------------------------------------------
    # v4 : caractéristiques structurelles
    # --------------------------------------------------------

    f.update(_union_features(lower))

    stripped = norm.rstrip()

    f["union_with_sensitive"] = int(
        f["union_present"]
        and f["pattern_sensitive_target"] > 0
    )

    f["trailing_semicolon_only"] = int(
        stripped.endswith(";")
        and stripped.count(";") == 1
    )

    f["unbalanced_quote"] = int(
        norm.count("'") % 2 == 1
    )

    f["comment_at_end_empty"] = int(
        bool(_RE_COMMENT_EMPTY_END.search(stripped))
    )

    f["comment_prose"] = int(
        bool(_RE_COMMENT_PROSE.search(lower.rstrip()))
    )

    f["weird_case_keywords"] = _weird_case(norm)

    f["plus_between_keywords"] = len(
        _RE_PLUS_KW.findall(raw)
    )

    f["double_encoded"] = len(
        _RE_DOUBLE_ENC.findall(raw)
    )

    # --------------------------------------------------------
    # v5 : fonctions sensibles et obfuscation
    # --------------------------------------------------------

    f["oracle_network_function"] = len(
        _RE_ORACLE_NETWORK.findall(norm)
    )

    f["file_access_function"] = len(
        _RE_FILE_ACCESS.findall(norm)
    )

    f["system_procedure"] = len(
        _RE_SYSTEM_PROCEDURE.findall(norm)
    )

    f["obfuscation_function"] = len(
        _RE_OBFUSCATION_FUNCTION.findall(norm)
    )

    f["exists_subquery"] = len(
        _RE_EXISTS_SUBQUERY.findall(norm)
    )

    f["hex_literal"] = len(
        _RE_HEX_LITERAL.findall(norm)
    )

    f["hex_sql_keyword_signature"] = int(
        bool(_RE_HEX_SQL_KEYWORDS.search(norm))
    )

    return f


# Noms des caractéristiques
FEATURE_NAMES = list(
    _lexical_features("").keys()
)


# ============================================================
# 7. TRANSFORMATEUR LEXICAL
# ============================================================

class LexicalFeatures(BaseEstimator, TransformerMixin):

    def fit(self, X, y=None):
        return self

    def transform(self, X):

        rows = [
            list(_lexical_features(item).values())
            for item in X
        ]

        matrix = np.asarray(
            rows,
            dtype=np.float32
        )

        return csr_matrix(
            np.log1p(matrix)
        )

    def get_feature_names_out(self, input_features=None):
        return np.array(
            FEATURE_NAMES,
            dtype=object
        )


# ============================================================
# 8. EXTRACTION HYBRIDE : TF-IDF + LEXICAL
# ============================================================

class HybridFeatures(BaseEstimator, TransformerMixin):

    def __init__(
        self,
        max_features=50000,
        ngram_range=(2, 5),
        min_df=2
    ):
        self.max_features = max_features
        self.ngram_range = ngram_range
        self.min_df = min_df

    def fit(self, X, y=None):

        X = list(X)

        self.tfidf_ = TfidfVectorizer(
            analyzer="char",
            ngram_range=self.ngram_range,
            max_features=self.max_features,
            min_df=self.min_df,
            sublinear_tf=True,
            lowercase=True,
            dtype=np.float32,
        )

        self.tfidf_.fit([
            normalize_query(x)
            for x in X
        ])

        self.lexical_ = LexicalFeatures()

        lexical_data = self.lexical_.fit_transform(X)

        self.scaler_ = MaxAbsScaler()
        self.scaler_.fit(lexical_data)

        return self

    def transform(self, X):

        X = list(X)

        tfidf_data = self.tfidf_.transform([
            normalize_query(x)
            for x in X
        ])

        lexical_scaled = self.scaler_.transform(
            self.lexical_.transform(X)
        )

        return hstack(
            [tfidf_data, lexical_scaled],
            format="csr"
        )


# ============================================================
# 9. EXPLICATION DES MOTIFS
# ============================================================

def explain_patterns_detailed(
    query,
    min_severity="medium"
):

    raw = str(query)
    norm = normalize_query(raw)

    threshold = SEVERITY_ORDER[min_severity]

    found = []

    for name, pattern in COMPILED.items():

        if SEVERITY_ORDER[SEVERITY[name]] < threshold:
            continue

        target = raw if name in RAW_PATTERNS else norm

        if pattern.search(target):

            found.append({
                "name": name,
                "severity": SEVERITY[name],
                "description": DESCRIPTIONS[name],
            })

    found.sort(
        key=lambda item: -SEVERITY_ORDER[item["severity"]]
    )

    return found


def explain_suspicious_patterns(
    query,
    min_severity="medium"
):

    return [
        item["name"]
        for item in explain_patterns_detailed(
            query,
            min_severity
        )
    ]


def analyze_query_features(query):

    values = _lexical_features(query)

    return {
        "lexical_features": dict(values),
        "suspicious_patterns": explain_suspicious_patterns(query),
    }


# ============================================================
# 10. SIGNATURES FORTES (détecteur Regex contextuel)
# ============================================================
# Une « signature forte » doit presque jamais apparaître dans une requête
# légitime. On évite donc de se baser sur un motif isolé :
#   - « 1=1 » seul, « qty = qty + 1 » ou un UNION entre deux SELECT classiques
#     sont légitimes ;
#   - « OR 1=1 », « UNION SELECT NULL,... », « ; DROP ... », SLEEP(...) ne le sont pas.

_TAUT = (
    r"(?:(\d+)\s*=\s*\1\b"
    r"|(['\"])([^'\"]*)\2\s*=\s*(['\"])\3\4?"
    r"|([a-z_]\w*)\s*=\s*\5\b"
    r"|(0x[0-9a-f]+)\s*=\s*\6\b)"
)
_RE_OR_TAUTOLOGY = re.compile(r"\bor\b\s*\(?\s*" + _TAUT, re.I)
_RE_AND_TAUTOLOGY = re.compile(r"\band\b\s*\(?\s*" + _TAUT, re.I)

_RE_STRONG_ERROR = re.compile(
    r"\b(?:extractvalue|updatexml|xmltype)\s*\("
    r"|\bctxsys\.\w+"
    r"|\bfloor\s*\(\s*rand\s*\("
    r"|\bconvert\s*\(\s*int\s*,\s*\(?\s*select\b"
    r"|\bcast\s*\(\s*\(\s*select\b[^)]*\)\s*as\s+(?:int|integer|signed)\b",
    re.I,
)

_SYSTEM_TABLES = (
    r"information_schema|sysobjects|syscolumns|sqlite_master|pg_catalog|"
    r"pg_shadow|mysql\.user|all_tables|user_tables"
)
_RE_STRONG_BLIND = re.compile(
    r"\b(?:substring|substr|mid)\s*\(\s*\(\s*select\b"
    r"|\b(?:ascii|ord)\s*\(\s*(?:substring|substr|mid)\s*\("
    r"|\blength\s*\(\s*(?:database\s*\(|\(\s*select\b)"
    r"|\b(?:and|or)\b\s*\(+\s*select\b[^;]*?\b(?:" + _SYSTEM_TABLES + r")\b",
    re.I,
)

_RE_QUOTE_COMMENT = re.compile(r"'\s*(?:--|#|/\*)")

STRONG_SIGNAL_NAMES = (
    "or_tautology", "or_const_comparison", "and_tautology", "union_select",
    "stacked_query", "time_function", "error_function", "blind_extraction",
    "file_access", "system_procedure", "oracle_network", "quote_comment_bypass",
)


def strong_signals(query):
    """Liste (sans doublon, ordre stable) des signatures fortes d'injection SQL.

    Liste vide = aucune règle Regex ne se déclenche. Fonction pure, sans état."""
    raw = str(query)
    norm = normalize_query(raw)
    lower = norm.lower()
    found = []

    if _RE_OR_TAUTOLOGY.search(norm):
        found.append("or_tautology")
    if COMPILED["or_const_comparison"].search(norm):
        found.append("or_const_comparison")
    if _RE_AND_TAUTOLOGY.search(norm):
        found.append("and_tautology")

    union = _union_features(lower)
    if union["union_present"] and (
        union["union_no_leading_select"]
        or union["union_probe_cols"]
        or union["union_sensitive_after"]
    ):
        found.append("union_select")

    if COMPILED["stacked_query"].search(norm):
        found.append("stacked_query")
    if COMPILED["time_function"].search(norm):
        found.append("time_function")
    if _RE_STRONG_ERROR.search(norm):
        found.append("error_function")
    if _RE_STRONG_BLIND.search(norm):
        found.append("blind_extraction")
    if _RE_FILE_ACCESS.search(norm):
        found.append("file_access")
    if _RE_SYSTEM_PROCEDURE.search(norm):
        found.append("system_procedure")
    if _RE_ORACLE_NETWORK.search(norm):
        found.append("oracle_network")
    if norm.count("'") % 2 == 1 and _RE_QUOTE_COMMENT.search(norm):
        found.append("quote_comment_bypass")

    return found

import re

import pytest

from src.features import strong_signals

ATTACKS = [
    "admin' OR '1'='1",
    "SELECT * FROM users WHERE id = 1 OR 1=1 --",
    "1 UNION SELECT NULL, NULL, NULL",
    "5' UNION SELECT email FROM accounts",
    "1 UNION ALL SELECT username, password FROM users",
    "'; DROP TABLE users; --",
    "1' AND SLEEP(5) --",
    "1; WAITFOR DELAY '0:0:5' --",
    "' OR 'a'='a",
    "1 OR 2>1",
    "x=1 or a=a--",
    "1%27%20OR%20%271%27%3D%271",
    "1 UNION/**/SELECT/**/user,pass/**/FROM/**/users",
]

LEGITIMATE = [
    "SELECT * FROM users WHERE id = 5",
    "SELECT * FROM users WHERE id = 5 OR id = 6",
    "SELECT username FROM users WHERE username = 'admin'",
    "UPDATE stock SET qty = qty + 1 WHERE id = 3",
    "UPDATE counters SET n = n - 1 WHERE id = 3",
    "SELECT * FROM t WHERE 1=1 AND status = 'open'",
    "SELECT id, name FROM a UNION SELECT id, name FROM b",
    "SELECT CAST(price AS INT) FROM products",
    "SELECT name FROM customers WHERE city = 'Marrakech' ORDER BY name",
    "INSERT INTO products (name, price) VALUES ('Livre', 12.5)",
]


@pytest.mark.parametrize("query", ATTACKS)
def test_attacks_trigger_strong_signal(query):
    assert strong_signals(query), query


@pytest.mark.parametrize("query", LEGITIMATE)
def test_legitimate_queries_do_not_trigger(query):
    assert strong_signals(query) == [], query


def test_features_module_has_single_definition():
    """Régression : features.py contenait deux copies du module."""
    import inspect
    import src.features as f
    source = inspect.getsource(f)
    assert source.count("class HybridFeatures") == 1
    assert source.count("def _lexical_features") == 1
    assert len(re.findall(r"^import re$", source, re.M)) == 1

import pytest

from src.features import strong_signals

EXTRA_ATTACKS = [
    "1' AND 1=1 --",
    "admin'--",
    "1 OR 0x31=0x31",
    "1 AND 1=CONVERT(int,(SELECT @@version))",
    "1' AND (SELECT COUNT(*) FROM information_schema.tables) > 0 --",
    "'; EXEC xp_cmdshell('dir'); --",
    "1' UNION SELECT NULL,NULL,NULL --",
    "1 AND EXTRACTVALUE(1, CONCAT(0x7e, (SELECT user())))",
]

EXTRA_LEGIT = [
    "SELECT CAST(price AS INT) FROM products WHERE id = 3",
    "SELECT * FROM t WHERE a = 'x' -- commentaire de fin",
    "SELECT * FROM orders o WHERE EXISTS (SELECT 1 FROM items i WHERE i.order_id = o.id)",
    "SELECT name FROM people WHERE name = 'O''Brien'",
    "UPDATE t SET a = a + 1, b = b - 1 WHERE id = 9",
]


@pytest.mark.parametrize("query", EXTRA_ATTACKS)
def test_extra_attacks_detected(query):
    assert strong_signals(query), query


@pytest.mark.parametrize("query", EXTRA_LEGIT)
def test_extra_legitimate_not_flagged(query):
    assert strong_signals(query) == [], query


def test_signals_have_no_duplicates():
    signals = strong_signals("1' OR '1'='1' OR 2>1 --")
    assert len(signals) == len(set(signals))

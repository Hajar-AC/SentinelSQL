from src.text_utils import normalize_query, skeleton


def test_url_decoding_and_double_encoding():
    assert normalize_query("1%27%20OR%20%271%27%3D%271") == "1' OR '1'='1"
    assert normalize_query("%2527%2520OR%25201%253D1") == "' OR 1=1"


def test_comment_evasion_is_collapsed():
    assert normalize_query("UNION/**/SELECT").lower() == "union select"


def test_mysql_versioned_comment_keeps_payload():
    assert "union" in normalize_query("1 /*!50000UNION*/ SELECT 1").lower()


def test_skeleton_masks_literals():
    assert skeleton("SELECT * FROM t WHERE id = 5") == skeleton("SELECT * FROM t WHERE id = 99")
    assert skeleton("name = 'bob'") == skeleton("name = 'alice'")

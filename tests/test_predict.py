import pytest

from src.config import MAX_QUERY_LENGTH
from src.predict import HybridDetector, QueryValidator, RegexDetector, SQLInjectionDetector


def test_missing_model_gives_clear_error(tmp_path):
    with pytest.raises(FileNotFoundError, match="src.train"):
        SQLInjectionDetector(tmp_path / "absent.joblib")


@pytest.mark.parametrize("bad", ["", "   ", None, 123, ["x"]])
def test_validator_rejects_invalid_input(bad):
    with pytest.raises(ValueError):
        QueryValidator().validate(bad)


def test_validator_rejects_too_long_and_strips_nul():
    with pytest.raises(ValueError):
        QueryValidator().validate("a" * (MAX_QUERY_LENGTH + 1))
    assert QueryValidator().validate("  SELECT 1\x00 ") == "SELECT 1"


def test_hybrid_rule():
    assert HybridDetector.decide(0.9, 0.5, 0) == 1
    assert HybridDetector.decide(0.1, 0.5, 1) == 1
    assert HybridDetector.decide(0.1, 0.5, 0) == 0


def test_regex_detector_batch():
    hits = RegexDetector().predict_many(["SELECT 1", "admin' OR '1'='1"])
    assert list(hits) == [0, 1]


def test_predict_result_contract(detector):
    r = detector.predict("SELECT * FROM users WHERE id = 1 OR 1=1 --")
    for key in ("query", "prediction", "label", "risk", "score", "score_percentage",
                "threshold", "suspicious_patterns", "pattern_details", "verdicts",
                "matched_strong_patterns", "decision_source", "model"):
        assert key in r
    assert r["prediction"] == 1 and r["label"] == "SQL Injection"
    assert r["verdicts"]["regex"] == 1 and r["verdicts"]["hybrid"] == 1
    assert 0.0 <= r["score"] <= 1.0


def test_three_approaches_are_consistent_with_predict(detector):
    for q in ["SELECT * FROM users WHERE id = 5", "admin' OR '1'='1", "1 UNION SELECT NULL,NULL"]:
        r = detector.predict(q)
        assert r["verdicts"] == {"regex": detector.predict_regex(q),
                                 "ml": detector.predict_xgboost(q),
                                 "hybrid": detector.predict_hybrid(q)}
        assert detector.predict_hybrid(q) == int(
            detector.predict_regex(q) or detector.predict_xgboost(q))


def test_hybrid_never_misses_what_regex_catches(detector):
    assert detector.predict_hybrid("x' OR 'a'='a") == 1


def test_plain_query_is_normal(detector):
    assert detector.predict("SELECT * FROM users WHERE id = 5")["prediction"] == 0

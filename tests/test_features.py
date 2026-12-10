import numpy as np

from src.features import FEATURE_NAMES, HybridFeatures, LexicalFeatures, explain_patterns_detailed


def test_feature_names_match_matrix_width():
    matrix = LexicalFeatures().transform(["SELECT 1", "1 OR 1=1 --"])
    assert matrix.shape == (2, len(FEATURE_NAMES))
    assert np.isfinite(matrix.toarray()).all()


def test_hybrid_features_fit_transform_shapes():
    queries = ["SELECT * FROM t WHERE id = %d" % i for i in range(20)] + ["1 OR 1=1"] * 5
    feats = HybridFeatures(min_df=1, max_features=500).fit(queries)
    out = feats.transform(["SELECT 1", "x' OR '1'='1"])
    assert out.shape[0] == 2
    assert out.shape[1] > len(FEATURE_NAMES)


def test_empty_and_odd_inputs_do_not_crash():
    for value in ["", "   ", "\n", "%", "'" * 50, "é" * 100]:
        LexicalFeatures().transform([value])


def test_explain_orders_by_severity():
    details = explain_patterns_detailed("1' UNION SELECT NULL --", min_severity="low")
    severities = [d["severity"] for d in details]
    order = {"low": 0, "medium": 1, "high": 2}
    assert severities == sorted(severities, key=lambda s: -order[s])
    assert any(d["name"] == "union_select" for d in details)

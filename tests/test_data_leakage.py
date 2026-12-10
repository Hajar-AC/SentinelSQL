import pandas as pd

from src.data_loader import add_group_keys
from src.train import choose_threshold, split_train_test


def test_group_split_has_no_overlap():
    rows = []
    for i in range(300):
        rows.append({"query": f"SELECT * FROM tab{i} WHERE id = {i}", "label": 0})
        rows.append({"query": f"{i} OR col{i}=col{i}", "label": 1})
    df = add_group_keys(pd.DataFrame(rows))
    train, test = split_train_test(df)
    assert set(train["group_key"]).isdisjoint(test["group_key"])
    assert len(train) + len(test) == len(df)
    assert set(train["label"]) == {0, 1} and set(test["label"]) == {0, 1}


def test_choose_threshold_respects_min_recall():
    y = [0, 0, 0, 0, 1, 1, 1, 1]
    scores = [0.05, 0.1, 0.2, 0.6, 0.4, 0.7, 0.8, 0.9]
    t = choose_threshold(y, scores, min_recall=1.0)
    assert all(s >= t for s, label in zip(scores, y) if label == 1)


def test_choose_threshold_fallback_is_not_constant_half():
    y = [0, 0, 1, 1]
    t = choose_threshold(y, [0.9, 0.8, 0.1, 0.05], min_recall=0.99)
    assert 0.01 <= t <= 0.99

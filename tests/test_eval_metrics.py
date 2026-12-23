from evaluation.metrics import annotate, mcc


def test_mcc():
    assert mcc(10, 0, 0, 10) == 1.0
    assert mcc(0, 10, 10, 0) == -1.0
    assert mcc(5, 5, 5, 5) == 0.0
    assert mcc(0, 0, 3, 3) is None          # nothing predicted positive: undefined
    d = {"overall": {"tp": 6, "fp": 2, "fn": 4, "tn": 8}, "per": [{"tp": 1, "fp": 0, "fn": 0, "tn": 1}]}
    assert annotate(d) == 2 and d["overall"]["mcc"] == round((48 - 8) / (8 * 10 * 10 * 12) ** 0.5, 4)

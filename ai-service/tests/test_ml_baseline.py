import joblib

from ml.train_baseline import load_and_split_dataset, train_and_evaluate


def test_splits_have_zero_data_leakage():
    train_df, val_df, test_df = load_and_split_dataset()
    train_texts = set(train_df["clean_text"])
    val_texts = set(val_df["clean_text"])
    test_texts = set(test_df["clean_text"])

    assert train_texts.isdisjoint(val_texts)
    assert train_texts.isdisjoint(test_texts)
    assert val_texts.isdisjoint(test_texts)


def test_baseline_model_trains_and_meets_quality_bar(tmp_path):
    model_path = tmp_path / "baseline.joblib"
    metrics_path = tmp_path / "metrics.json"

    metrics = train_and_evaluate(model_path=model_path, metrics_path=metrics_path)

    assert model_path.exists()
    assert metrics_path.exists()
    assert metrics["test"]["f1_score"] >= 0.75
    assert metrics["test"]["precision"] >= 0.75
    assert len(metrics["test"]["confusion_matrix"]["matrix"]) == 2

    loaded = joblib.load(model_path)
    scam_prob = loaded.predict_proba(["Urgent: Pay Rs 1500 registration fee for guaranteed internship"])[0][1]
    safe_prob = loaded.predict_proba(["Hey, are we meeting at the library at 4 PM?"])[0][1]
    assert scam_prob > safe_prob

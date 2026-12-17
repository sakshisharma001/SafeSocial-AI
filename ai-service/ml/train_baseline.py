import json
import re
from pathlib import Path

import joblib
import pandas as pd
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    classification_report,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline

BASE_DIR = Path(__file__).resolve().parent.parent
DEFAULT_DATA_PATH = BASE_DIR / "data" / "scam_samples.csv"
DEFAULT_MODEL_PATH = BASE_DIR / "models" / "baseline_scam_clf.joblib"
DEFAULT_METRICS_PATH = BASE_DIR / "models" / "baseline_metrics.json"


def normalize_text(text: str) -> str:
    return re.sub(r"\s+", " ", str(text).strip())


def load_and_split_dataset(
    csv_path: Path = DEFAULT_DATA_PATH,
    random_state: int = 42,
) -> tuple[pd.DataFrame, pd.DataFrame, pd.DataFrame]:
    df = pd.read_csv(csv_path)
    df = df.dropna(subset=["text", "label"]).copy()
    df["clean_text"] = df["text"].map(normalize_text)
    df["target"] = (df["label"].str.strip().str.upper() == "SCAM").astype(int)

    # Prevent train/val/test data leakage from duplicate messages
    df = df.drop_duplicates(subset=["clean_text"]).reset_index(drop=True)

    train_df, temp_df = train_test_split(
        df, test_size=0.30, stratify=df["target"], random_state=random_state
    )
    val_df, test_df = train_test_split(
        temp_df, test_size=0.50, stratify=temp_df["target"], random_state=random_state
    )
    return train_df, val_df, test_df


def build_baseline_pipeline() -> Pipeline:
    return Pipeline([
        (
            "tfidf",
            TfidfVectorizer(
                lowercase=True,
                ngram_range=(1, 2),
                min_df=1,
                max_features=5000,
                sublinear_tf=True,
            ),
        ),
        (
            "clf",
            LogisticRegression(
                C=1.5,
                class_weight="balanced",
                max_iter=1000,
                random_state=42,
            ),
        ),
    ])


def evaluate_split(model: Pipeline, df: pd.DataFrame) -> dict:
    y_true = df["target"].to_numpy()
    y_pred = model.predict(df["clean_text"])
    y_prob = model.predict_proba(df["clean_text"])[:, 1]
    cm = confusion_matrix(y_true, y_pred, labels=[0, 1])

    false_positives = [
        row["clean_text"]
        for (_, row), pred in zip(df.iterrows(), y_pred)
        if row["target"] == 0 and pred == 1
    ]
    false_negatives = [
        row["clean_text"]
        for (_, row), pred in zip(df.iterrows(), y_pred)
        if row["target"] == 1 and pred == 0
    ]

    return {
        "samples": int(len(df)),
        "precision": round(float(precision_score(y_true, y_pred, zero_division=0)), 4),
        "recall": round(float(recall_score(y_true, y_pred, zero_division=0)), 4),
        "f1_score": round(float(f1_score(y_true, y_pred, zero_division=0)), 4),
        "roc_auc": round(float(roc_auc_score(y_true, y_prob)), 4),
        "confusion_matrix": {
            "labels": ["SAFE(0)", "SCAM(1)"],
            "matrix": cm.tolist(),
        },
        "false_positives_count": len(false_positives),
        "false_negatives_count": len(false_negatives),
        "false_positive_examples": false_positives[:5],
        "false_negative_examples": false_negatives[:5],
        "classification_report": classification_report(
            y_true, y_pred, target_names=["SAFE", "SCAM"], output_dict=True, zero_division=0
        ),
    }


def train_and_evaluate(
    csv_path: Path = DEFAULT_DATA_PATH,
    model_path: Path = DEFAULT_MODEL_PATH,
    metrics_path: Path = DEFAULT_METRICS_PATH,
) -> dict:
    train_df, val_df, test_df = load_and_split_dataset(csv_path)

    pipeline = build_baseline_pipeline()
    pipeline.fit(train_df["clean_text"], train_df["target"])

    metrics = {
        "model_type": "TfidfVectorizer(1,2) + LogisticRegression(balanced)",
        "model_version": "baseline-v1",
        "dataset": str(csv_path.name),
        "splits": {
            "train_samples": int(len(train_df)),
            "val_samples": int(len(val_df)),
            "test_samples": int(len(test_df)),
        },
        "validation": evaluate_split(pipeline, val_df),
        "test": evaluate_split(pipeline, test_df),
    }

    model_path.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(pipeline, model_path)
    metrics_path.write_text(json.dumps(metrics, indent=2), encoding="utf-8")
    return metrics


if __name__ == "__main__":
    result = train_and_evaluate()
    print(json.dumps({
        "splits": result["splits"],
        "val_f1": result["validation"]["f1_score"],
        "test_precision": result["test"]["precision"],
        "test_recall": result["test"]["recall"],
        "test_f1": result["test"]["f1_score"],
        "test_cm": result["test"]["confusion_matrix"]["matrix"],
    }, indent=2))

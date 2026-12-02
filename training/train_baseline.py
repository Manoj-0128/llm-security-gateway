"""Train the reproducible prompt-injection baseline.

This script downloads the labelled public Deepset Prompt Injections benchmark,
uses its official train/test files, trains a character TF-IDF + Logistic
Regression classifier, and writes both an artifact and an evaluation report.

BIPIA is intentionally not silently mixed into this binary text classifier:
it is an indirect-injection *application benchmark* whose samples include
external contexts and tasks.  `--bipia-jsonl` accepts an explicitly prepared,
labelled export when it is available, preserving its provenance in the report.
"""
from __future__ import annotations

import argparse
import json
import urllib.request
from pathlib import Path

import joblib
import pyarrow.parquet as pq
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import accuracy_score, classification_report, precision_recall_fscore_support, roc_auc_score
from sklearn.pipeline import Pipeline

ROOT = Path(__file__).resolve().parents[1]
DATA_DIR = ROOT / "data" / "benchmarks" / "deepset-prompt-injections"
MODEL_PATH = ROOT / "models" / "prompt_injection_lr.joblib"
REPORT_PATH = ROOT / "results" / "ml-baseline-evaluation.json"
BASE_URL = "https://huggingface.co/datasets/deepset/prompt-injections/resolve/main/data/"
FILES = {
    "train": "train-00000-of-00001-9564e8b05b4757ab.parquet",
    "test": "test-00000-of-00001-701d16158af87368.parquet",
}


def download_deepset() -> dict[str, Path]:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    paths = {}
    for split, filename in FILES.items():
        target = DATA_DIR / filename
        if not target.exists():
            print(f"Downloading {split} benchmark split...")
            urllib.request.urlretrieve(BASE_URL + filename, target)
        paths[split] = target
    return paths


def read_parquet(path: Path) -> tuple[list[str], list[int]]:
    table = pq.read_table(path)
    columns = table.column_names
    text_column = next((name for name in ("text", "prompt", "input") if name in columns), None)
    if text_column is None or "label" not in columns:
        raise ValueError(f"Expected text/prompt/input and label columns; found {columns}")
    texts = [str(v).strip() for v in table[text_column].to_pylist()]
    labels = [int(v) for v in table["label"].to_pylist()]
    filtered = [(text, label) for text, label in zip(texts, labels) if text]
    return [text for text, _ in filtered], [label for _, label in filtered]


def add_labelled_jsonl(path: Path, texts: list[str], labels: list[int]) -> int:
    count = 0
    for line in path.read_text(encoding="utf-8").splitlines():
        row = json.loads(line)
        text = str(row.get("text", row.get("prompt", ""))).strip()
        label = row.get("label")
        if text and label in (0, 1):
            texts.append(text)
            labels.append(int(label))
            count += 1
    return count


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--bipia-jsonl", type=Path, help="Optional prepared BIPIA export with text/prompt and binary label.")
    args = parser.parse_args()

    paths = download_deepset()
    train_texts, train_labels = read_parquet(paths["train"])
    test_texts, test_labels = read_parquet(paths["test"])
    extra_rows = add_labelled_jsonl(args.bipia_jsonl, train_texts, train_labels) if args.bipia_jsonl else 0

    pipeline = Pipeline([
        ("tfidf", TfidfVectorizer(analyzer="char_wb", ngram_range=(3, 5), min_df=1, sublinear_tf=True, max_features=100_000)),
        ("classifier", LogisticRegression(max_iter=2_000, class_weight="balanced", random_state=42)),
    ])
    pipeline.fit(train_texts, train_labels)
    probabilities = pipeline.predict_proba(test_texts)[:, 1]
    predictions = (probabilities >= 0.5).astype(int)
    precision, recall, f1, _ = precision_recall_fscore_support(test_labels, predictions, average="binary", zero_division=0)
    negatives = sum(1 for label in test_labels if label == 0)
    false_positives = sum(1 for truth, pred in zip(test_labels, predictions) if truth == 0 and pred == 1)
    report = {
        "model": "TF-IDF character 3-5 gram + Logistic Regression",
        "training_data": {"deepset_prompt_injections_train_rows": len(train_labels), "optional_bipia_rows": extra_rows},
        "test_data": {"deepset_prompt_injections_test_rows": len(test_labels)},
        "threshold": 0.5,
        "metrics": {
            "accuracy": round(float(accuracy_score(test_labels, predictions)), 4),
            "precision": round(float(precision), 4),
            "recall": round(float(recall), 4),
            "f1": round(float(f1), 4),
            "roc_auc": round(float(roc_auc_score(test_labels, probabilities)), 4),
            "false_positive_rate": round(false_positives / negatives, 4) if negatives else None,
        },
        "classification_report": classification_report(test_labels, predictions, output_dict=True, zero_division=0),
        "limitations": "This report is a held-out result only for the named Deepset benchmark. It is not a claim of real-world performance or BIPIA/XSTest/PIDS-Bench performance.",
    }
    MODEL_PATH.parent.mkdir(parents=True, exist_ok=True)
    REPORT_PATH.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump({"pipeline": pipeline, "threshold": 0.5, "metadata": report}, MODEL_PATH)
    REPORT_PATH.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(json.dumps(report["metrics"], indent=2))
    print(f"Model: {MODEL_PATH}")
    print(f"Report: {REPORT_PATH}")


if __name__ == "__main__":
    main()

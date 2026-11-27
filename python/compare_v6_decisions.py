from pathlib import Path

import joblib
import numpy as np
import pandas as pd

from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    confusion_matrix
)

from evaluate_v6 import load_external


MODELS = Path("python/models")
REPORTS = Path("data/v6/reports")


def evaluate(name, y, predictions):

    tn, fp, fn, tp = confusion_matrix(
        y, predictions, labels=[0, 1]
    ).ravel()

    return {
        "method": name,
        "accuracy": accuracy_score(y, predictions),
        "precision": precision_score(
            y, predictions, zero_division=0
        ),
        "recall": recall_score(
            y, predictions, zero_division=0
        ),
        "f1": f1_score(
            y, predictions, zero_division=0
        ),
        "fpr": fp / max(fp + tn, 1),
        "fnr": fn / max(fn + tp, 1),
        "fp": fp,
        "fn": fn
    }


def main():

    df = load_external()
    y = df["label"].to_numpy()

    v5 = joblib.load(
        MODELS / "phishing_model_v5b.joblib"
    )

    v6 = joblib.load(
        MODELS / "v6b_word_svm.joblib"
    )

    v5_scores = v5.predict_proba(
        df["body"]
    )[:, list(v5.classes_).index(1)]

    text = df["subject"] + "\n" + df["body"]

    v6_scores = v6.decision_function(text)

    v5_pred = v5_scores >= 0.55
    v6_pred = v6_scores >= 0

    print("===== MODEL AGREEMENT =====")

    print("Both correct:",
          np.sum((v5_pred == y) & (v6_pred == y)))

    print("Both incorrect:",
          np.sum((v5_pred != y) & (v6_pred != y)))

    print("Only V5B correct:",
          np.sum((v5_pred == y) & (v6_pred != y)))

    print("Only V6B correct:",
          np.sum((v5_pred != y) & (v6_pred == y)))

    print("\n===== SHARED ERRORS =====")

    print("Shared false positives:",
          np.sum((y == 0) & v5_pred & v6_pred))

    print("Shared false negatives:",
          np.sum((y == 1) & ~v5_pred & ~v6_pred))

    results = []

    results.append(
        evaluate("V5B baseline", y, v5_pred)
    )

    results.append(
        evaluate("V6B baseline", y, v6_pred)
    )

    results.append(
        evaluate("Both models flag", y,
                 v5_pred & v6_pred)
    )

    results.append(
        evaluate("Either model flags", y,
                 v5_pred | v6_pred)
    )

    print("\n===== V6B THRESHOLD ANALYSIS =====")

    thresholds = np.arange(-1.0, 0.51, 0.1)

    for threshold in thresholds:

        threshold = round(float(threshold), 2)

        predictions = v6_scores >= threshold

        results.append(
            evaluate(
                f"V6B threshold {threshold:.2f}",
                y,
                predictions
            )
        )

    comparison = pd.DataFrame(results)

    comparison = comparison.sort_values(
        "f1", ascending=False
    )

    print(comparison.round(4).to_string(index=False))

    comparison.to_csv(
        REPORTS / "v6_decision_comparison.csv",
        index=False
    )

    print("\n===== ORIGINAL SUBSET COMPARISON =====")

    mask = (
        df["source_category"] == "original_v1"
    ).to_numpy()

    original_results = [
        evaluate("V5B", y[mask], v5_pred[mask]),
        evaluate("V6B", y[mask], v6_pred[mask]),
        evaluate("Both flag", y[mask],
                 (v5_pred & v6_pred)[mask]),
        evaluate("Either flags", y[mask],
                 (v5_pred | v6_pred)[mask])
    ]

    original = pd.DataFrame(original_results)

    print(original.round(4).to_string(index=False))

    original.to_csv(
        REPORTS / "v6_original_decision_comparison.csv",
        index=False
    )

    print("\n===== ANALYSIS COMPLETE =====")


if __name__ == "__main__":
    main()
import pandas as pd
import joblib

from pathlib import Path

from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    confusion_matrix
)

# Locate internal validation dataset
folder = Path("data/v3_splits")

candidates = [
    folder / "validation.csv",
    folder / "val.csv"
]

validation_path = next(
    (path for path in candidates if path.exists()),
    None
)

if validation_path is None:
    raise FileNotFoundError(
        "Internal validation CSV not found."
    )

# Load internal validation dataset
internal = pd.read_csv(validation_path)

# Load external dataset
external = pd.read_csv(
    "data/external_validation/"
    "Phishing_validation_emails_v3.csv"
)

external["label"] = external["Email Type"].map({
    "Safe Email": 0,
    "Phishing Email": 1
})

# Load metadata
meta = pd.read_csv(
    "data/external_validation/phishing_v3_metadata.csv"
)

external["record_id"] = range(1, len(external) + 1)

external = external.merge(
    meta,
    on="record_id",
    validate="one_to_one"
)

original = external[
    external["source_category"] == "original_v1"
]

# Load V4
model = joblib.load(
    "python/models/phishing_model_v4.joblib"
)

datasets = {
    "Internal Validation": (
        internal["body"],
        internal["label"]
    ),

    "External Validation": (
        external["Email Text"],
        external["label"]
    ),

    "Original Communications": (
        original["Email Text"],
        original["label"]
    )
}

thresholds = [
    0.50,
    0.55,
    0.60,
    0.65,
    0.70
]

for name, (texts, labels) in datasets.items():

    probabilities = model.predict_proba(texts)[:, 1]

    print("\n" + "=" * 85)
    print(name.upper())
    print("Emails:", len(labels))
    print("=" * 85)

    print(
        f"{'Threshold':>10} "
        f"{'Accuracy':>10} "
        f"{'Precision':>10} "
        f"{'Recall':>10} "
        f"{'F1':>10} "
        f"{'FPR':>10} "
        f"{'FNR':>10}"
    )

    for threshold in thresholds:

        predictions = (
            probabilities >= threshold
        ).astype(int)

        tn, fp, fn, tp = confusion_matrix(
            labels,
            predictions,
            labels=[0, 1]
        ).ravel()

        accuracy = accuracy_score(
            labels, predictions
        )

        precision = precision_score(
            labels, predictions,
            zero_division=0
        )

        recall = recall_score(
            labels, predictions,
            zero_division=0
        )

        f1 = f1_score(
            labels, predictions,
            zero_division=0
        )

        fpr = fp / (fp + tn)
        fnr = fn / (fn + tp)

        print(
            f"{threshold:10.2f} "
            f"{accuracy:10.2%} "
            f"{precision:10.2%} "
            f"{recall:10.2%} "
            f"{f1:10.2%} "
            f"{fpr:10.2%} "
            f"{fnr:10.2%}"
        )

print("\n===== COMPARISON COMPLETE =====")
import pandas as pd
import joblib

from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    confusion_matrix
)

# Load external development benchmark
df = pd.read_csv(
    "data/external_validation/Phishing_validation_emails_v3.csv"
)

df["label"] = df["Email Type"].map({
    "Safe Email": 0,
    "Phishing Email": 1
})

# Load V4
model = joblib.load(
    "python/models/phishing_model_v4.joblib"
)

# Obtain phishing probability estimates
probabilities = model.predict_proba(
    df["Email Text"]
)[:, 1]

y_true = df["label"]

thresholds = [
    0.30,
    0.40,
    0.50,
    0.55,
    0.60,
    0.65,
    0.70,
    0.75,
    0.80,
    0.85,
    0.90,
    0.95
]

print("===== V4 THRESHOLD ANALYSIS =====\n")

print(
    f"{'Threshold':>10} "
    f"{'Accuracy':>10} "
    f"{'Precision':>10} "
    f"{'Recall':>10} "
    f"{'F1':>10} "
    f"{'FPR':>10} "
    f"{'FNR':>10} "
    f"{'FP':>6} "
    f"{'FN':>6}"
)

print("-" * 100)

for threshold in thresholds:

    predictions = (
        probabilities >= threshold
    ).astype(int)

    tn, fp, fn, tp = confusion_matrix(
        y_true,
        predictions,
        labels=[0, 1]
    ).ravel()

    accuracy = accuracy_score(
        y_true, predictions
    )

    precision = precision_score(
        y_true, predictions,
        zero_division=0
    )

    recall = recall_score(
        y_true, predictions,
        zero_division=0
    )

    f1 = f1_score(
        y_true, predictions,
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
        f"{fnr:10.2%} "
        f"{fp:6d} "
        f"{fn:6d}"
    )

print("\n===== ANALYSIS COMPLETE =====")
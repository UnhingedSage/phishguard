import pandas as pd
import joblib

from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    precision_score,
    recall_score,
    f1_score
)

# Load validation dataset only
df = pd.read_csv("data/v3_splits/validation.csv")

X = df["body"].fillna("")
y = df["label"].astype(int)

word_counts = X.str.split().str.len()

# Load both trained models
models = {
    "V3": joblib.load(
        "python/models/phishing_model_v3.joblib"
    ),
    "V4": joblib.load(
        "python/models/phishing_model_v4.joblib"
    )
}

results = {}

# Evaluate a model on a given dataset
def evaluate(actual, predicted):

    tn, fp, fn, tp = confusion_matrix(
        actual, predicted, labels=[0, 1]
    ).ravel()

    return {
        "Accuracy (%)": accuracy_score(
            actual, predicted
        ) * 100,

        "Precision (%)": precision_score(
            actual, predicted, zero_division=0
        ) * 100,

        "Recall (%)": recall_score(
            actual, predicted, zero_division=0
        ) * 100,

        "F1 Score (%)": f1_score(
            actual, predicted, zero_division=0
        ) * 100,

        "False Positives": fp,

        "False Negatives": fn,

        "False Positive Rate (%)":
            fp / (fp + tn) * 100,

        "False Negative Rate (%)":
            fn / (fn + tp) * 100
    }


# Compare overall and subgroup performance
for name, model in models.items():

    print(f"\nGenerating {name} predictions...")

    predictions = model.predict(X)

    overall = evaluate(y, predictions)

    # Emails containing 25 words or fewer
    short_mask = word_counts <= 25

    short_results = evaluate(
        y[short_mask],
        predictions[short_mask]
    )

    # Emails containing 26-50 words
    medium_mask = (
        (word_counts > 25) &
        (word_counts <= 50)
    )

    medium_results = evaluate(
        y[medium_mask],
        predictions[medium_mask]
    )

    overall["0-25 Word FPR (%)"] = (
        short_results["False Positive Rate (%)"]
    )

    overall["0-25 Word FNR (%)"] = (
        short_results["False Negative Rate (%)"]
    )

    overall["26-50 Word FPR (%)"] = (
        medium_results["False Positive Rate (%)"]
    )

    overall["26-50 Word FNR (%)"] = (
        medium_results["False Negative Rate (%)"]
    )

    results[name] = overall


# Create side-by-side comparison
comparison = pd.DataFrame(results)

comparison["Change (V4 - V3)"] = (
    comparison["V4"] - comparison["V3"]
)

print("\n===== MODEL V3 VS V4 =====")
print("Validation emails:", len(df))

print("\n" + comparison.round(2).to_string())
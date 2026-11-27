import pandas as pd
import joblib

from sklearn.metrics import accuracy_score, confusion_matrix

# Load Model V3
model = joblib.load("python/models/phishing_model_v3.joblib")

# Load validation dataset
df = pd.read_csv("data/v3_splits/validation.csv")

df["body"] = df["body"].fillna("")
df["label"] = df["label"].astype(int)

# Calculate email lengths
df["word_count"] = df["body"].str.split().str.len()

# Generate predictions
print("Generating predictions...")
df["prediction"] = model.predict(df["body"])

# Define non-overlapping email length groups
groups = [
    (0, 25),
    (26, 50),
    (51, 100),
    (101, 200),
    (201, 500),
    (501, float("inf"))
]

print("\n===== MODEL V3 SUBGROUP ANALYSIS =====")

for lower, upper in groups:

    subset = df[
        (df["word_count"] >= lower) &
        (df["word_count"] <= upper)
    ]

    if subset.empty:
        continue

    y = subset["label"]
    predictions = subset["prediction"]

    tn, fp, fn, tp = confusion_matrix(
        y, predictions, labels=[0, 1]
    ).ravel()

    accuracy = accuracy_score(y, predictions)

    fpr = fp / (fp + tn) if fp + tn > 0 else None
    fnr = fn / (fn + tp) if fn + tp > 0 else None

    print(f"\n===== {lower}-{upper} WORDS =====")

    print("Total emails:", len(subset))
    print("Legitimate emails:", tn + fp)
    print("Suspicious emails:", tp + fn)

    print(f"Accuracy: {accuracy * 100:.2f}%")

    print("False positives:", fp)
    print("False negatives:", fn)

    print("False positive rate:",
          f"{fpr * 100:.2f}%" if fpr is not None else "N/A")

    print("False negative rate:",
          f"{fnr * 100:.2f}%" if fnr is not None else "N/A")
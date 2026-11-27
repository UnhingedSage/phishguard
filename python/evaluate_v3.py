import pandas as pd
import joblib

from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix
)

# Load Model V3
model = joblib.load("python/models/phishing_model_v3.joblib")

# Load validation dataset (NOT training or test data)
df = pd.read_csv("data/v3_splits/validation.csv")

X = df["body"].fillna("")
y = df["label"].astype(int)

print("===== MODEL V3 EVALUATION =====")
print("Validation emails:", len(df))

# Generate predictions
predictions = model.predict(X)

# Calculate accuracy
accuracy = accuracy_score(y, predictions)

print("\nAccuracy:")
print(f"{accuracy * 100:.2f}%")

# Classification report
print("\nClassification Report:")
print(classification_report(
    y,
    predictions,
    labels=[0, 1],
    target_names=["Legitimate", "Suspicious"],
    zero_division=0
))

# Confusion matrix
print("\nConfusion Matrix:")
cm = confusion_matrix(y, predictions, labels=[0, 1])
print(cm)

# Extract individual results
tn, fp, fn, tp = cm.ravel()

print("\n===== DETAILED RESULTS =====")
print("True Negatives:", tn)
print("False Positives:", fp)
print("False Negatives:", fn)
print("True Positives:", tp)

print("\nFalse Positive Rate:")
print(f"{fp / (fp + tn) * 100:.2f}%")

print("\nFalse Negative Rate:")
print(f"{fn / (fn + tp) * 100:.2f}%")
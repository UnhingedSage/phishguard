import pandas as pd
import numpy as np
import joblib

from pathlib import Path
from sklearn.pipeline import Pipeline
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression

# Load training data only
train = pd.read_csv("data/v3_splits/train.csv")

X_train = train["body"].fillna("")
y_train = train["label"].astype(int)

print("===== MODEL V4 TRAINING =====")
print("Training emails:", len(train))

print("\nClass distribution:")
print(y_train.value_counts())

# Calculate the number of words in each email
word_counts = X_train.str.split().str.len()

# Assign a default weight of 1 to every email
sample_weights = np.ones(len(train))

# Identify short legitimate emails
very_short_legitimate = (
    (y_train == 0) & (word_counts <= 25)
)

short_legitimate = (
    (y_train == 0) &
    (word_counts > 25) &
    (word_counts <= 50)
)

# Increase the importance of short legitimate emails
sample_weights[very_short_legitimate] = 3.0
sample_weights[short_legitimate] = 1.5

print("\n===== SAMPLE WEIGHT DISTRIBUTION =====")

print("Weight 3.0:", np.sum(sample_weights == 3.0))
print("Weight 1.5:", np.sum(sample_weights == 1.5))
print("Weight 1.0:", np.sum(sample_weights == 1.0))

# Normalize weights to preserve the average weight
sample_weights = sample_weights / sample_weights.mean()

# Build the machine learning pipeline
model = Pipeline([
    ("tfidf", TfidfVectorizer(
        lowercase=True,
        ngram_range=(1, 2),
        max_features=100000,
        min_df=2,
        sublinear_tf=True
    )),
    ("classifier", LogisticRegression(
        max_iter=1000,
        class_weight="balanced",
        random_state=42
    ))
])

print("\nTraining Model V4...")

# Train using sample weights
model.fit(
    X_train,
    y_train,
    classifier__sample_weight=sample_weights
)

# Save V4 separately
model_path = Path(
    "python/models/phishing_model_v4.joblib"
)

model_path.parent.mkdir(
    parents=True,
    exist_ok=True
)

joblib.dump(model, model_path)

print("\nModel V4 trained successfully!")
print("Saved to:", model_path)
import pandas as pd
import joblib

from pathlib import Path
from sklearn.pipeline import Pipeline
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression

# Load training data only
train = pd.read_csv("data/v3_splits/train.csv")

X_train = train["body"].fillna("")
y_train = train["label"].astype(int)

print("===== MODEL V3 TRAINING =====")
print("Training emails:", len(train))

print("\nClass distribution:")
print(y_train.value_counts())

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

print("\nTraining Model V3...")

model.fit(X_train, y_train)

# Save V3 separately
model_path = Path("python/models/phishing_model_v3.joblib")
model_path.parent.mkdir(parents=True, exist_ok=True)

joblib.dump(model, model_path)

print("\nModel V3 trained successfully!")
print("Saved to:", model_path)
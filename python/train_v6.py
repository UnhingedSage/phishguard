import re
import time
import gc
import ipaddress
from pathlib import Path
from urllib.parse import urlsplit

import joblib
import numpy as np
import pandas as pd

from sklearn.pipeline import Pipeline
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.svm import LinearSVC
from sklearn.ensemble import RandomForestClassifier

from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    confusion_matrix,
    roc_auc_score,
    average_precision_score
)


DATA = Path("data/v6/processed")
REPORTS = Path("data/v6/reports")
MODELS = Path("python/models")

REPORTS.mkdir(parents=True, exist_ok=True)
MODELS.mkdir(parents=True, exist_ok=True)

SEED = 42

URL_PATTERN = re.compile(
    r"(?:https?://|www\.)[^\s<>\"']+",
    re.IGNORECASE
)

KEYWORDS = [
    "verify",
    "password",
    "account",
    "urgent",
    "suspended",
    "confirm",
    "login",
    "security",
    "payment",
    "click",
    "immediately",
    "update"
]


# --------------------------------------------------
# DATA LOADING
# --------------------------------------------------

def load_data(filename):

    df = pd.read_csv(
        DATA / filename,
        low_memory=False
    )

    df["body"] = df["body"].fillna("").astype(str)

    df["subject"] = (
        df["subject"].fillna("").astype(str)
    )

    df["label"] = df["label"].astype(int)

    return df


def combine_text(df):

    return df["subject"] + "\n" + df["body"]


# --------------------------------------------------
# STRUCTURAL FEATURE EXTRACTION
# --------------------------------------------------

def extract_features(body, subject):

    text = subject + "\n" + body
    lower = text.lower()

    words = text.split()
    urls = URL_PATTERN.findall(text)

    domains = set()

    ip_urls = 0
    https_urls = 0
    subdomain_counts = []

    for url in urls:

        try:

            if url.lower().startswith("www."):
                url = "http://" + url

            parsed = urlsplit(url)
            domain = parsed.hostname

            if not domain:
                continue

            domains.add(domain)

            subdomain_counts.append(
                max(0, domain.count(".") - 1)
            )

            if parsed.scheme.lower() == "https":
                https_urls += 1

            try:
                ipaddress.ip_address(domain)
                ip_urls += 1
            except ValueError:
                pass

        except ValueError:
            continue

    length = max(len(text), 1)
    word_count = max(len(words), 1)

    keyword_count = sum(
        len(re.findall(
            r"\b" + re.escape(word) + r"\b",
            lower
        ))
        for word in KEYWORDS
    )

    return {
        "character_count": len(text),
        "word_count": len(words),
        "subject_length": len(subject),
        "average_word_length": (
            sum(len(w) for w in words) / word_count
        ),
        "url_count": len(urls),
        "unique_domains": len(domains),
        "has_url": int(bool(urls)),
        "average_url_length": (
            np.mean([len(u) for u in urls])
            if urls else 0
        ),
        "maximum_url_length": (
            max(map(len, urls))
            if urls else 0
        ),
        "ip_url_count": ip_urls,
        "https_url_count": https_urls,
        "average_subdomain_count": (
            np.mean(subdomain_counts)
            if subdomain_counts else 0
        ),
        "uppercase_ratio": (
            sum(c.isupper() for c in text) / length
        ),
        "digit_ratio": (
            sum(c.isdigit() for c in text) / length
        ),
        "exclamation_count": text.count("!"),
        "question_count": text.count("?"),
        "dollar_count": text.count("$"),
        "keyword_count": keyword_count,
        "keyword_ratio": keyword_count / word_count
    }


def structural_matrix(df):

    records = [
        extract_features(body, subject)
        for body, subject in zip(
            df["body"],
            df["subject"]
        )
    ]

    return pd.DataFrame(records)


# --------------------------------------------------
# MODEL EVALUATION
# --------------------------------------------------

def evaluate(name, model, X, y, training_time):

    predictions = model.predict(X)

    if hasattr(model, "predict_proba"):

        scores = model.predict_proba(X)[:, 1]

    else:

        scores = model.decision_function(X)

    tn, fp, fn, tp = confusion_matrix(
        y,
        predictions,
        labels=[0, 1]
    ).ravel()

    return {
        "model": name,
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
        "roc_auc": roc_auc_score(y, scores),
        "average_precision": average_precision_score(
            y, scores
        ),
        "fpr": fp / max(fp + tn, 1),
        "fnr": fn / max(fn + tp, 1),
        "tn": int(tn),
        "fp": int(fp),
        "fn": int(fn),
        "tp": int(tp),
        "training_seconds": training_time
    }


# --------------------------------------------------
# MODEL DEFINITIONS
# --------------------------------------------------

def create_word_vectorizer():

    return TfidfVectorizer(
        lowercase=True,
        ngram_range=(1, 2),
        min_df=2,
        max_features=100000,
        sublinear_tf=True,
        dtype=np.float32
    )


def create_models():

    return {
        "v6a_logistic": Pipeline([
            ("tfidf", create_word_vectorizer()),
            ("classifier", LogisticRegression(
                max_iter=1000,
                class_weight="balanced",
                random_state=SEED
            ))
        ]),

        "v6b_word_svm": Pipeline([
            ("tfidf", create_word_vectorizer()),
            ("classifier", LinearSVC(
                class_weight="balanced",
                max_iter=5000,
                random_state=SEED
            ))
        ]),

        "v6c_character_svm": Pipeline([
            ("tfidf", TfidfVectorizer(
                analyzer="char_wb",
                ngram_range=(3, 5),
                min_df=3,
                max_features=60000,
                sublinear_tf=True,
                dtype=np.float32
            )),
            ("classifier", LinearSVC(
                class_weight="balanced",
                max_iter=5000,
                random_state=SEED
            ))
        ]),

        "v6d_random_forest": RandomForestClassifier(
            n_estimators=150,
            max_depth=20,
            min_samples_leaf=3,
            class_weight="balanced",
            random_state=SEED,
            n_jobs=4
        )
    }


# --------------------------------------------------
# MAIN TRAINING PROCESS
# --------------------------------------------------

def main():

    print("===== LOADING DATA =====")

    train = load_data("train.csv")
    validation = load_data("validation.csv")

    y_train = train["label"]
    y_val = validation["label"]

    X_train_text = combine_text(train)
    X_val_text = combine_text(validation)

    print("Training emails:", len(train))
    print("Validation emails:", len(validation))

    print("\n===== CLASS DISTRIBUTION =====")
    print(y_train.value_counts().sort_index())

    print("\n===== MAJORITY CLASS BASELINE =====")
    print(
        "Accuracy:",
        round((y_val == 0).mean() * 100, 2)
    )
    print("Phishing recall: 0%")

    models = create_models()

    results = []
    source_results = []

    for name, model in models.items():

        print("\n" + "=" * 60)
        print("TRAINING:", name)
        print("=" * 60)

        start = time.perf_counter()

        if name == "v6d_random_forest":

            print("Extracting structural features...")

            X_train = structural_matrix(train)
            X_val = structural_matrix(validation)

        else:

            X_train = X_train_text
            X_val = X_val_text

        model.fit(X_train, y_train)

        elapsed = time.perf_counter() - start

        result = evaluate(
            name,
            model,
            X_val,
            y_val,
            elapsed
        )

        results.append(result)

        print("\nValidation results:")

        for key, value in result.items():

            if isinstance(value, float):
                print(f"{key}: {value:.4f}")
            else:
                print(f"{key}: {value}")

        model_path = MODELS / f"{name}.joblib"

        joblib.dump(model, model_path)

        print("\nSaved:", model_path)

        # Evaluate each source separately.
        predictions = model.predict(X_val)

        source_frame = validation[
            ["source", "label"]
        ].copy()

        source_frame["prediction"] = predictions

        for source, subset in source_frame.groupby(
            "source"
        ):

            negatives = subset[subset.label == 0]
            positives = subset[subset.label == 1]

            source_results.append({
                "model": name,
                "source": source,
                "emails": len(subset),
                "legitimate": len(negatives),
                "phishing": len(positives),
                "fpr": (
                    negatives.prediction.mean()
                    if len(negatives) else np.nan
                ),
                "recall": (
                    positives.prediction.mean()
                    if len(positives) else np.nan
                )
            })

        if name == "v6d_random_forest":

            importance = pd.DataFrame({
                "feature": X_train.columns,
                "importance": model.feature_importances_
            })

            importance = importance.sort_values(
                "importance",
                ascending=False
            )

            print("\nStructural feature importance:")
            print(importance.to_string(index=False))

            importance.to_csv(
                REPORTS / "structural_importance.csv",
                index=False
            )

        # Save progress after each model.
        pd.DataFrame(results).to_csv(
            REPORTS / "v6_model_comparison.csv",
            index=False
        )

        pd.DataFrame(source_results).to_csv(
            REPORTS / "v6_source_performance.csv",
            index=False
        )

        del X_train, X_val
        gc.collect()

    # Historical V5B comparison.
    old_model_path = (
        MODELS / "phishing_model_v5b.joblib"
    )

    if old_model_path.exists():

        print("\n===== HISTORICAL V5B COMPARISON =====")
        print("Warning: prior corpus exposure.")

        old_model = joblib.load(old_model_path)

        scores = old_model.predict_proba(
            validation["body"]
        )[:, list(old_model.classes_).index(1)]

        predictions = (scores >= 0.55).astype(int)

        tn, fp, fn, tp = confusion_matrix(
            y_val,
            predictions,
            labels=[0, 1]
        ).ravel()

        results.append({
            "model": "v5b_historical",
            "accuracy": accuracy_score(
                y_val, predictions
            ),
            "precision": precision_score(
                y_val, predictions, zero_division=0
            ),
            "recall": recall_score(
                y_val, predictions, zero_division=0
            ),
            "f1": f1_score(
                y_val, predictions, zero_division=0
            ),
            "roc_auc": roc_auc_score(y_val, scores),
            "average_precision": average_precision_score(
                y_val, scores
            ),
            "fpr": fp / max(fp + tn, 1),
            "fnr": fn / max(fn + tp, 1),
            "tn": int(tn),
            "fp": int(fp),
            "fn": int(fn),
            "tp": int(tp),
            "training_seconds": 0
        })

    comparison = pd.DataFrame(results)

    comparison = comparison.sort_values(
        "f1",
        ascending=False
    )

    comparison.to_csv(
        REPORTS / "v6_model_comparison.csv",
        index=False
    )

    print("\n===== FINAL MODEL COMPARISON =====")

    print(comparison.round(4).to_string(index=False))

    print("\n===== SOURCE-SPECIFIC PERFORMANCE =====")

    print(
        pd.DataFrame(source_results)
        .round(4)
        .to_string(index=False)
    )

    print("\n===== TRAINING COMPLETE =====")
    print("Models:", MODELS.resolve())
    print("Reports:", REPORTS.resolve())


if __name__ == "__main__":
    main()
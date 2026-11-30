import gc
import hashlib
import time
from pathlib import Path

import joblib
import numpy as np
import pandas as pd

from sklearn.pipeline import Pipeline
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.svm import LinearSVC

from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    confusion_matrix,
    roc_auc_score,
    average_precision_score
)

from evaluate_v6 import load_external


V6 = Path("data/v6/processed")
V7 = Path("data/v7")

MODELS = Path("python/models")
REPORTS = V7 / "reports"

SEED = 42

MODELS.mkdir(parents=True, exist_ok=True)
REPORTS.mkdir(parents=True, exist_ok=True)


# --------------------------------------------------
# DATA PREPARATION
# --------------------------------------------------

def load_data(path):

    df = pd.read_csv(path, low_memory=False)

    df["body"] = df["body"].fillna("").astype(str)

    if "subject" not in df.columns:
        df["subject"] = ""

    df["subject"] = df["subject"].fillna("").astype(str)

    df["label"] = df["label"].astype(int)

    assert df["label"].isin([0, 1]).all()

    return df


def combine_text(df):

    return df["subject"] + "\n" + df["body"]


def prepare_training():

    original = load_data(V6 / "train.csv")

    additional = load_data(
        V7 / "processed/training_candidates.csv"
    )

    validation = load_data(V6 / "validation.csv")

    test = load_data(V6 / "test.csv")

    # Prevent accidental overlap with existing
    # validation and test partitions.

    for column in ["body_hash", "template_id"]:

        reserved = (
            set(validation[column])
            | set(test[column])
        )

        assert set(original[column]).isdisjoint(
            reserved
        )

        assert set(additional[column]).isdisjoint(
            reserved
        )

        assert set(original[column]).isdisjoint(
            set(additional[column])
        )

        print(f"{column}: separation PASSED")

    original["training_origin"] = "v6"

    additional["training_origin"] = "v7"

    train = pd.concat(
        [original, additional],
        ignore_index=True
    )

    before = len(train)

    train = train.drop_duplicates(
        subset=["body_hash"]
    )

    print("Additional duplicates removed:",
          before - len(train))

    train = train.sample(
        frac=1,
        random_state=SEED
    ).reset_index(drop=True)

    print("\n===== COMBINED TRAINING DATA =====")

    print("Emails:", len(train))

    print(pd.crosstab(
        train["training_origin"],
        train["label"]
    ).to_string())

    print("\nClass distribution:")

    print(train["label"].value_counts().sort_index())

    return train, validation


# --------------------------------------------------
# MODEL DEFINITIONS
# --------------------------------------------------

def create_vectorizer():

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
        "v7a_logistic": Pipeline([
            ("tfidf", create_vectorizer()),
            ("classifier", LogisticRegression(
                max_iter=1000,
                class_weight="balanced",
                random_state=SEED
            ))
        ]),

        "v7b_word_svm": Pipeline([
            ("tfidf", create_vectorizer()),
            ("classifier", LinearSVC(
                class_weight="balanced",
                max_iter=5000,
                random_state=SEED
            ))
        ])
    }


# --------------------------------------------------
# EVALUATION
# --------------------------------------------------

def get_scores(model, X):

    if hasattr(model, "predict_proba"):

        index = list(model.classes_).index(1)

        return model.predict_proba(X)[:, index]

    return model.decision_function(X)


def evaluate(name, dataset, y, scores, threshold):

    predictions = (scores >= threshold).astype(int)

    tn, fp, fn, tp = confusion_matrix(
        y, predictions, labels=[0, 1]
    ).ravel()

    return {
        "model": name,
        "dataset": dataset,
        "threshold": threshold,
        "emails": len(y),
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
        "tp": int(tp)
    }


def evaluate_selective(
    name, dataset, y, first, second
):

    y = np.asarray(y)

    first = np.asarray(first, dtype=bool)
    second = np.asarray(second, dtype=bool)

    green = ~first & ~second
    orange = first != second
    red = first & second

    definitive = green | red

    correct = (
        (green & (y == 0))
        | (red & (y == 1))
    )

    return {
        "architecture": name,
        "dataset": dataset,
        "emails": len(y),
        "green": int(green.sum()),
        "orange": int(orange.sum()),
        "red": int(red.sum()),
        "green_legitimate": int(
            (green & (y == 0)).sum()
        ),
        "green_phishing": int(
            (green & (y == 1)).sum()
        ),
        "orange_legitimate": int(
            (orange & (y == 0)).sum()
        ),
        "orange_phishing": int(
            (orange & (y == 1)).sum()
        ),
        "red_legitimate": int(
            (red & (y == 0)).sum()
        ),
        "red_phishing": int(
            (red & (y == 1)).sum()
        ),
        "coverage": definitive.mean(),
        "review_rate": orange.mean(),
        "selective_accuracy": (
            correct.sum() / max(definitive.sum(), 1)
        ),
        "red_precision": (
            (red & (y == 1)).sum()
            / max(red.sum(), 1)
        ),
        "screening_recall": (
            ((orange | red) & (y == 1)).sum()
            / max((y == 1).sum(), 1)
        ),
        "legitimate_alert_rate": (
            ((orange | red) & (y == 0)).sum()
            / max((y == 0).sum(), 1)
        )
    }


# --------------------------------------------------
# MAIN EXPERIMENT
# --------------------------------------------------

def main():

    print("===== V7 TRAINING =====")

    train, validation = prepare_training()

    external = load_external()

    datasets = {
        "internal_validation": validation,
        "external_v3": external,
        "original_v1": external.loc[
            external["source_category"] == "original_v1"
        ].copy(),
        "generated_v3": external.loc[
            external["source_category"] == "generated_v3"
        ].copy()
    }

    models = create_models()

    training_times = []

    for name, model in models.items():

        print("\n===== TRAINING:", name, "=====")

        start = time.perf_counter()

        model.fit(
            combine_text(train),
            train["label"]
        )

        elapsed = time.perf_counter() - start

        path = MODELS / f"{name}.joblib"

        joblib.dump(model, path)

        training_times.append({
            "model": name,
            "training_emails": len(train),
            "training_seconds": elapsed,
            "model_size_mb": (
                path.stat().st_size / 1024**2
            )
        })

        print("Training seconds:", round(elapsed, 2))
        print("Saved:", path)

        gc.collect()

    pd.DataFrame(training_times).to_csv(
        REPORTS / "training_summary.csv",
        index=False
    )

    # Existing model baselines.

    models["v5b_baseline"] = joblib.load(
        MODELS / "phishing_model_v5b.joblib"
    )

    models["v6b_baseline"] = joblib.load(
        MODELS / "v6b_word_svm.joblib"
    )

    models["v6a_baseline"] = joblib.load(
        MODELS / "v6a_logistic.joblib"
    )

    default_thresholds = {
        "v5b_baseline": 0.55,
        "v6a_baseline": 0.50,
        "v6b_baseline": 0.00,
        "v7a_logistic": 0.50,
        "v7b_word_svm": 0.00
    }

    results = []
    threshold_results = []
    selective_results = []
    template_results = []

    for dataset_name, df in datasets.items():

        print("\n===== EVALUATING:",
              dataset_name, "=====")

        y = df["label"].to_numpy()

        scores = {}
        predictions = {}

        for name, model in models.items():

            if name == "v5b_baseline":
                X = df["body"]
            else:
                X = combine_text(df)

            model_scores = get_scores(model, X)

            scores[name] = model_scores

            threshold = default_thresholds[name]

            predictions[name] = (
                model_scores >= threshold
            )

            results.append(evaluate(
                name,
                dataset_name,
                y,
                model_scores,
                threshold
            ))

        # Threshold exploration uses development
        # data only, never the temporal holdout.

        if dataset_name == "external_v3":

            threshold_grids = {
                "v7a_logistic": np.arange(
                    0.30, 0.81, 0.05
                ),
                "v7b_word_svm": np.arange(
                    -0.40, 0.41, 0.05
                )
            }

            for name, thresholds in threshold_grids.items():

                for threshold in thresholds:

                    threshold_results.append(evaluate(
                        name,
                        dataset_name,
                        y,
                        scores[name],
                        round(float(threshold), 2)
                    ))

            # Compare scenario-specific performance.

            for name, prediction in predictions.items():

                frame = df[
                    ["template_id", "label"]
                ].copy()

                frame["correct"] = (
                    prediction == y
                )

                for template, group in frame.groupby(
                    "template_id"
                ):

                    template_results.append({
                        "model": name,
                        "template": template,
                        "emails": len(group),
                        "accuracy": group["correct"].mean()
                    })

        # Compare three-level decision architectures.

        architectures = [
            (
                "V5B + V6B",
                "v5b_baseline",
                "v6b_baseline"
            ),
            (
                "V5B + V7B",
                "v5b_baseline",
                "v7b_word_svm"
            ),
            (
                "V7A + V7B",
                "v7a_logistic",
                "v7b_word_svm"
            ),
            (
                "V7A + V6B",
                "v7a_logistic",
                "v6b_baseline"
            )
        ]

        for name, first, second in architectures:

            selective_results.append(
                evaluate_selective(
                    name,
                    dataset_name,
                    y,
                    predictions[first],
                    predictions[second]
                )
            )

    comparison = pd.DataFrame(results)

    thresholds = pd.DataFrame(threshold_results)

    selective = pd.DataFrame(selective_results)

    templates = pd.DataFrame(template_results)

    comparison.to_csv(
        REPORTS / "model_comparison.csv",
        index=False
    )

    thresholds.to_csv(
        REPORTS / "threshold_analysis.csv",
        index=False
    )

    selective.to_csv(
        REPORTS / "selective_comparison.csv",
        index=False
    )

    templates.to_csv(
        REPORTS / "template_performance.csv",
        index=False
    )

    print("\n===== EXTERNAL MODEL COMPARISON =====")

    print(
        comparison.loc[
            comparison.dataset == "external_v3"
        ].sort_values(
            "f1", ascending=False
        ).round(4).to_string(index=False)
    )

    print("\n===== ORIGINAL SUBSET COMPARISON =====")

    print(
        comparison.loc[
            comparison.dataset == "original_v1"
        ].round(4).to_string(index=False)
    )

    print("\n===== BEST V7 THRESHOLDS =====")

    for name in [
        "v7a_logistic",
        "v7b_word_svm"
    ]:

        print(
            thresholds.loc[
                thresholds.model == name
            ].sort_values(
                "f1", ascending=False
            ).head(5).round(4).to_string(index=False)
        )

    print("\n===== THREE-LEVEL ARCHITECTURES =====")

    columns = [
        "architecture",
        "green",
        "orange",
        "red",
        "coverage",
        "selective_accuracy",
        "red_precision",
        "screening_recall",
        "legitimate_alert_rate",
        "green_phishing"
    ]

    print(
        selective.loc[
            selective.dataset == "external_v3",
            columns
        ].round(4).to_string(index=False)
    )

    print("\n===== TARGETED SCENARIO PERFORMANCE =====")

    targets = [
        "PHISH_BEC_CEO",
        "PHISH_VOICEMAIL",
        "PHISH_PAY_INVOICE",
        "PHISH_BANK_MSG",
        "SAFE_ORDER_CONF",
        "SAFE_RECEIPT"
    ]

    targeted = templates.loc[
        templates.template.isin(targets)
    ]

    print(
        targeted.pivot(
            index="template",
            columns="model",
            values="accuracy"
        ).round(4).to_string()
    )

    # Record holdout file fingerprints without
    # loading emails or evaluating predictions.

    manifest = []

    for path in sorted(
        (V7 / "holdout").glob("*.csv")
    ):

        manifest.append({
            "file": path.name,
            "sha256": hashlib.sha256(
                path.read_bytes()
            ).hexdigest(),
            "size_bytes": path.stat().st_size
        })

    pd.DataFrame(manifest).to_csv(
        REPORTS / "holdout_manifest.csv",
        index=False
    )

    print("\n===== V7 EXPERIMENT COMPLETE =====")
    print("Reports:", REPORTS.resolve())
    print("Temporal holdout evaluated: NO")
    print("Spam holdout evaluated: NO")


if __name__ == "__main__":
    main()
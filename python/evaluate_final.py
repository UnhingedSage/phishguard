import hashlib
import json
from pathlib import Path

import joblib
import numpy as np
import pandas as pd

from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    confusion_matrix,
    roc_auc_score,
    average_precision_score
)


ROOT = Path(__file__).resolve().parents[1]

CONFIG = ROOT / "python/config/model_config.json"

V7 = ROOT / "data/v7"
HOLDOUT = V7 / "holdout"
REPORTS = V7 / "reports"

MANIFEST = REPORTS / "holdout_manifest.csv"

REPORTS.mkdir(parents=True, exist_ok=True)


# --------------------------------------------------
# FILE INTEGRITY
# --------------------------------------------------

def sha256(path):

    return hashlib.sha256(
        path.read_bytes()
    ).hexdigest()


def verify_holdout():

    manifest = pd.read_csv(MANIFEST)

    required = {
        "temporal_holdout.csv",
        "spam_holdout.csv"
    }

    if not required.issubset(set(manifest["file"])):
        raise ValueError("Incomplete holdout manifest")

    print("===== HOLDOUT INTEGRITY =====")

    for _, row in manifest.iterrows():

        path = HOLDOUT / row["file"]

        if not path.exists():
            raise FileNotFoundError(path)

        if sha256(path) != row["sha256"]:
            raise ValueError(
                f"Holdout file changed: {path.name}"
            )

        print(path.name, "PASSED")


# --------------------------------------------------
# LOAD CONFIGURATION AND MODELS
# --------------------------------------------------

def load_configuration():

    with CONFIG.open(encoding="utf-8") as file:
        return json.load(file)


def load_model(settings):

    path = ROOT / settings["path"]

    if not path.exists():
        raise FileNotFoundError(path)

    model = joblib.load(path)

    if set(model.classes_) != {0, 1}:
        raise ValueError(
            f"Unexpected classes: {model.classes_}"
        )

    print("Loaded:", settings["name"])

    return model


def load_dataset(path):

    df = pd.read_csv(path, low_memory=False)

    df["body"] = df["body"].fillna("").astype(str)

    if "subject" not in df.columns:
        df["subject"] = ""

    df["subject"] = (
        df["subject"].fillna("").astype(str)
    )

    df["label"] = df["label"].astype(int)

    if df.empty:
        raise ValueError("Empty evaluation dataset")

    return df


# --------------------------------------------------
# PREDICTION
# --------------------------------------------------

def prepare_input(df, settings):

    if settings["input"] == "body":
        return df["body"]

    if settings["input"] == "subject_and_body":
        return df["subject"] + "\n" + df["body"]

    raise ValueError("Unsupported model input")


def predict(model, settings, df):

    X = prepare_input(df, settings)

    if settings["score_type"] == "probability_estimate":

        index = list(model.classes_).index(1)

        scores = model.predict_proba(X)[:, index]

    elif settings["score_type"] == "decision_margin":

        scores = model.decision_function(X)

        if model.classes_[1] != 1:
            scores = -scores

    else:

        raise ValueError("Unsupported score type")

    predictions = (
        scores >= settings["threshold"]
    ).astype(int)

    return scores, predictions


# --------------------------------------------------
# INDIVIDUAL MODEL EVALUATION
# --------------------------------------------------

def evaluate_binary(name, y, scores, predictions):

    tn, fp, fn, tp = confusion_matrix(
        y,
        predictions,
        labels=[0, 1]
    ).ravel()

    return {
        "model": name,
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


# --------------------------------------------------
# THREE-LEVEL DECISION ENGINE
# --------------------------------------------------

def combine_predictions(first, second):

    first = np.asarray(first, dtype=bool)
    second = np.asarray(second, dtype=bool)

    return np.select(
        [
            ~first & ~second,
            first != second,
            first & second
        ],
        [
            "LOW_RISK",
            "SUSPICIOUS",
            "HIGH_RISK"
        ],
        default="UNKNOWN"
    )


def evaluate_architecture(y, decisions):

    y = np.asarray(y)

    green = decisions == "LOW_RISK"
    orange = decisions == "SUSPICIOUS"
    red = decisions == "HIGH_RISK"

    definitive = green | red

    correct = (
        (green & (y == 0))
        | (red & (y == 1))
    )

    return {
        "emails": len(y),

        "low_risk": int(green.sum()),
        "suspicious": int(orange.sum()),
        "high_risk": int(red.sum()),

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
            correct.sum() / definitive.sum()
            if definitive.any() else np.nan
        ),

        "red_precision": (
            (red & (y == 1)).sum() / red.sum()
            if red.any() else np.nan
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
# MAIN EVALUATION
# --------------------------------------------------

def main():

    verify_holdout()

    config = load_configuration()

    primary_settings = config["primary_model"]
    secondary_settings = config["secondary_model"]

    print("\n===== FROZEN MODELS =====")

    primary = load_model(primary_settings)
    secondary = load_model(secondary_settings)

    print(
        "Primary threshold:",
        primary_settings["threshold"]
    )

    print(
        "Secondary threshold:",
        secondary_settings["threshold"]
    )

    # Save the exact evaluated model configuration.

    frozen = {
        "configuration": config,
        "configuration_sha256": sha256(CONFIG),
        "primary_model_sha256": sha256(
            ROOT / primary_settings["path"]
        ),
        "secondary_model_sha256": sha256(
            ROOT / secondary_settings["path"]
        ),
        "holdout_manifest_sha256": sha256(MANIFEST)
    }

    with (
        REPORTS / "final_evaluation_manifest.json"
    ).open("w", encoding="utf-8") as file:

        json.dump(frozen, file, indent=4)

    # Binary temporal holdout.

    temporal = load_dataset(
        HOLDOUT / "temporal_holdout.csv"
    )

    if set(temporal["label"]) != {0, 1}:
        raise ValueError("Invalid binary holdout")

    y = temporal["label"].to_numpy()

    print("\n===== TEMPORAL HOLDOUT =====")

    print("Emails:", len(temporal))
    print(temporal["label"].value_counts().sort_index())

    first_scores, first = predict(
        primary, primary_settings, temporal
    )

    second_scores, second = predict(
        secondary, secondary_settings, temporal
    )

    individual = pd.DataFrame([
        evaluate_binary(
            "V5B", y, first_scores, first
        ),
        evaluate_binary(
            "V7B", y, second_scores, second
        )
    ])

    print("\n===== INDIVIDUAL MODELS =====")
    print(individual.round(4).to_string(index=False))

    individual.to_csv(
        REPORTS / "final_individual_results.csv",
        index=False
    )

    decisions = combine_predictions(first, second)

    architecture = evaluate_architecture(
        y, decisions
    )

    print("\n===== THREE-LEVEL RESULTS =====")

    for key, value in architecture.items():

        if isinstance(value, (float, np.floating)):
            print(f"{key}: {value:.4f}")
        else:
            print(f"{key}: {value}")

    pd.DataFrame([architecture]).to_csv(
        REPORTS / "final_architecture_results.csv",
        index=False
    )

    decision_table = pd.crosstab(
        pd.Series(y, name="actual_label"),
        pd.Series(decisions, name="decision")
    ).reindex(
        index=[0, 1],
        columns=[
            "LOW_RISK",
            "SUSPICIOUS",
            "HIGH_RISK"
        ],
        fill_value=0
    )

    print("\n===== DECISION TABLE =====")
    print(decision_table.to_string())

    decision_table.to_csv(
        REPORTS / "final_decision_table.csv"
    )

    # Year-level aggregate results.

    year_frame = pd.DataFrame({
        "year": temporal["year"].to_numpy(),
        "label": y,
        "decision": decisions
    })

    year_summary = (
        year_frame.groupby(
            ["year", "label", "decision"]
        )
        .size()
        .reset_index(name="emails")
    )

    year_summary.to_csv(
        REPORTS / "final_year_results.csv",
        index=False
    )

    # Separate spam challenge.
    # Spam is not automatically phishing.

    spam = load_dataset(
        HOLDOUT / "spam_holdout.csv"
    )

    if set(spam["label"]) != {2}:
        raise ValueError("Invalid spam holdout")

    _, spam_first = predict(
        primary, primary_settings, spam
    )

    _, spam_second = predict(
        secondary, secondary_settings, spam
    )

    spam_decisions = combine_predictions(
        spam_first, spam_second
    )

    spam_results = []

    for decision in [
        "LOW_RISK",
        "SUSPICIOUS",
        "HIGH_RISK"
    ]:

        count = int(
            (spam_decisions == decision).sum()
        )

        spam_results.append({
            "decision": decision,
            "emails": count,
            "rate": count / len(spam)
        })

    spam_summary = pd.DataFrame(spam_results)

    print("\n===== SPAM CHALLENGE =====")
    print("Emails:", len(spam))

    print("V5B flag rate:", round(spam_first.mean(), 4))
    print("V7B flag rate:", round(spam_second.mean(), 4))

    print(spam_summary.round(4).to_string(index=False))

    spam_summary.to_csv(
        REPORTS / "final_spam_results.csv",
        index=False
    )

    print("\n===== FINAL EVALUATION COMPLETE =====")
    print("Models retrained: NO")
    print("Thresholds modified: NO")
    print("Reports:", REPORTS.resolve())


if __name__ == "__main__":
    main()
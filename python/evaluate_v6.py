from pathlib import Path

import joblib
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

from train_v6 import structural_matrix


DATA = Path("data/v6/processed")
MODELS = Path("python/models")
REPORTS = Path("data/v6/reports")

MODEL_NAMES = [
    "v6a_logistic",
    "v6b_word_svm",
    "v6c_character_svm",
    "v6d_random_forest"
]


def prepare(df):

    df = df.copy()

    df["body"] = df["body"].fillna("").astype(str)

    if "subject" not in df.columns:
        df["subject"] = ""

    df["subject"] = df["subject"].fillna("").astype(str)

    return df


def load_external():

    path = Path(
        "data/external_validation/"
        "Phishing_validation_emails_v3.csv"
    )

    metadata_path = path.parent / "phishing_v3_metadata.csv"

    df = pd.read_csv(path)
    metadata = pd.read_csv(metadata_path)

    df = df.rename(columns={
        "Email Text": "body",
        "Email Type": "email_type"
    })

    df["label"] = df["email_type"].map({
        "Safe Email": 0,
        "Phishing Email": 1
    })

    assert df["label"].notna().all()
    assert len(df) == len(metadata)

    assert (
        df["email_type"].tolist()
        == metadata["email_type"].tolist()
    ), "Metadata alignment error"

    df["source_category"] = metadata["source_category"]
    df["template_id"] = metadata["template_id"]

    return prepare(df)


def evaluate(model_name, dataset_name, df, predictions, scores):

    y = df["label"]

    tn, fp, fn, tp = confusion_matrix(
        y, predictions, labels=[0, 1]
    ).ravel()

    return {
        "model": model_name,
        "dataset": dataset_name,
        "emails": len(df),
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
        "fpr": fp / (fp + tn),
        "fnr": fn / (fn + tp),
        "fp": fp,
        "fn": fn
    }


def get_predictions(name, model, df, structural=None):

    if name == "v6d_random_forest":

        X = structural

        if X is None:
            X = structural_matrix(df)

    else:
        X = df["subject"] + "\n" + df["body"]

    predictions = model.predict(X)

    if hasattr(model, "predict_proba"):
        scores = model.predict_proba(X)[:, 1]
    else:
        scores = model.decision_function(X)

    return predictions, scores


def main():

    REPORTS.mkdir(parents=True, exist_ok=True)

    external = load_external()

    fraud = prepare(
        pd.read_csv(DATA / "fraud_challenge.csv")
    )

    spam = prepare(
        pd.read_csv(DATA / "spam_challenge.csv")
    )

    datasets = {
        "external_v3": external,
        "fraud_challenge": fraud,
        "spam_challenge": spam
    }

    results = []
    challenge_results = []
    template_results = []

    print("Extracting structural features...")

    structural = {
        name: structural_matrix(df)
        for name, df in datasets.items()
    }

    for name in MODEL_NAMES:

        print("\n" + "=" * 60)
        print("EVALUATING:", name)
        print("=" * 60)

        model = joblib.load(
            MODELS / f"{name}.joblib"
        )

        predictions, scores = get_predictions(
            name,
            model,
            external,
            structural["external_v3"]
        )

        results.append(evaluate(
            name,
            "external_v3",
            external,
            predictions,
            scores
        ))

        for category in external["source_category"].unique():

            mask = (
                external["source_category"] == category
            ).to_numpy()

            results.append(evaluate(
                name,
                category,
                external.loc[mask],
                predictions[mask],
                scores[mask]
            ))

        # Examine individual benchmark templates.
        frame = external[
            ["template_id", "label"]
        ].copy()

        frame["prediction"] = predictions

        frame["correct"] = (
            frame["label"] == frame["prediction"]
        )

        for template, group in frame.groupby("template_id"):

            template_results.append({
                "model": name,
                "template": template,
                "emails": len(group),
                "accuracy": group["correct"].mean()
            })

        # Challenge datasets have different label meanings.
        for dataset_name in [
            "fraud_challenge",
            "spam_challenge"
        ]:

            df = datasets[dataset_name]

            predictions, _ = get_predictions(
                name,
                model,
                df,
                structural[dataset_name]
            )

            flagged = int(predictions.sum())

            challenge_results.append({
                "model": name,
                "dataset": dataset_name,
                "emails": len(df),
                "flagged": flagged,
                "not_flagged": len(df) - flagged,
                "flag_rate": flagged / len(df)
            })

            print(
                f"{dataset_name}: "
                f"{flagged:,}/{len(df):,} flagged "
                f"({100 * flagged / len(df):.2f}%)"
            )

    comparison = pd.DataFrame(results)
    challenges = pd.DataFrame(challenge_results)
    templates = pd.DataFrame(template_results)

    comparison.to_csv(
        REPORTS / "v6_external_comparison.csv",
        index=False
    )

    challenges.to_csv(
        REPORTS / "v6_challenge_results.csv",
        index=False
    )

    templates.to_csv(
        REPORTS / "v6_template_performance.csv",
        index=False
    )

    print("\n===== EXTERNAL COMPARISON =====")
    print(comparison.round(4).to_string(index=False))

    print("\n===== CHALLENGE RESULTS =====")
    print(challenges.round(4).to_string(index=False))

    print("\n===== WEAKEST EXTERNAL TEMPLATES =====")

    for name in MODEL_NAMES:

        weakest = templates[
            templates["model"] == name
        ].sort_values("accuracy").head(5)

        print("\n", name)
        print(weakest.round(4).to_string(index=False))

    print("\n===== EVALUATION COMPLETE =====")


if __name__ == "__main__":
    main()
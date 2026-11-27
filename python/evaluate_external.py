import pandas as pd
import joblib

from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    confusion_matrix
)

# Load external dataset
df = pd.read_csv(
    "data/external_validation/Phishing_validation_emails_v3.csv"
)

# Load metadata
meta = pd.read_csv(
    "data/external_validation/phishing_v3_metadata.csv"
)

# Merge dataset and metadata
df["record_id"] = range(1, len(df) + 1)

df = df.merge(
    meta,
    on="record_id",
    validate="one_to_one"
)

assert len(df) == 2000
assert (df["Email Type"] == df["email_type"]).all()

# Convert labels to numerical values
df["label"] = df["Email Type"].map({
    "Safe Email": 0,
    "Phishing Email": 1
})

assert df["label"].notna().all()

# Prepare original and URL-masked text
df["original_text"] = df["Email Text"]

df["masked_text"] = df["Email Text"].str.replace(
    r"https?://[^\s<>]+|www\.[^\s<>]+",
    " URLTOKEN ",
    case=False,
    regex=True
)

# Load trained models
models = {
    "V3": joblib.load(
        "python/models/phishing_model_v3.joblib"
    ),
    "V4": joblib.load(
        "python/models/phishing_model_v4.joblib"
    )
}


def evaluate(y_true, y_pred):

    tn, fp, fn, tp = confusion_matrix(
        y_true,
        y_pred,
        labels=[0, 1]
    ).ravel()

    fpr = fp / (fp + tn) if fp + tn else 0
    fnr = fn / (fn + tp) if fn + tp else 0

    print(f"Accuracy:  {accuracy_score(y_true, y_pred):.2%}")

    print(f"Precision: {precision_score(y_true, y_pred, zero_division=0):.2%}")

    print(f"Recall:    {recall_score(y_true, y_pred, zero_division=0):.2%}")

    print(f"F1 Score:  {f1_score(y_true, y_pred, zero_division=0):.2%}")

    print(f"False Positive Rate: {fpr:.2%}")
    print(f"False Negative Rate: {fnr:.2%}")

    print("\nConfusion Matrix:")

    print([
        [int(tn), int(fp)],
        [int(fn), int(tp)]
    ])


# Evaluate each model
for model_name, model in models.items():

    print("\n" + "=" * 60)
    print(f"MODEL {model_name}")
    print("=" * 60)

    for text_column in ["original_text", "masked_text"]:

        print(f"\n===== INPUT: {text_column.upper()} =====")

        predictions = model.predict(df[text_column])

        df["prediction"] = predictions

        df["correct"] = (
            df["prediction"] == df["label"]
        )

        print("\n--- OVERALL PERFORMANCE ---")

        evaluate(
            df["label"],
            df["prediction"]
        )

        # Evaluate original and synthetic emails separately
        for source in ["original_v1", "generated_v3"]:

            subset = df[
                df["source_category"] == source
            ]

            print(f"\n--- SOURCE: {source.upper()} ---")

            print("Emails:", len(subset))

            evaluate(
                subset["label"],
                subset["prediction"]
            )

        # Evaluate template-level performance
        generated = df[
            df["source_category"] == "generated_v3"
        ]

        template_accuracy = (
            generated.groupby("template_id")["correct"]
            .mean()
        )

        print("\n--- TEMPLATE-LEVEL PERFORMANCE ---")

        print("Template groups:", len(template_accuracy))

        print(
            f"Average template accuracy: "
            f"{template_accuracy.mean():.2%}"
        )

        print("\nFive weakest templates:")

        print(
            template_accuracy.nsmallest(5)
            .map(lambda x: f"{x:.2%}")
            .to_string()
        )

print("\n===== EXTERNAL EVALUATION COMPLETE =====")
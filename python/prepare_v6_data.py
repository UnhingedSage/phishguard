import hashlib
import re
from pathlib import Path

import pandas as pd
from sklearn.model_selection import StratifiedGroupKFold


RAW = Path("data/v6/raw")
OUTPUT = Path("data/v6/processed")
REPORTS = Path("data/v6/reports")

SEED = 42

OUTPUT.mkdir(parents=True, exist_ok=True)
REPORTS.mkdir(parents=True, exist_ok=True)

URL_PATTERN = re.compile(
    r"(?:https?://|www\.)[^\s<>\"']+",
    re.IGNORECASE
)

EMAIL_PATTERN = re.compile(
    r"\b[\w.+-]+@[\w.-]+\.\w+\b"
)

NUMBER_PATTERN = re.compile(r"\d+")

SOURCE_RULES = {
    "Nazario": [1],
    "Enron": [0],
    "CEAS_08": [0],
    "SpamAssasin": [0],
    "Nigerian_Fraud": []
}


def normalize(text):
    return " ".join(str(text).casefold().split())


def fingerprint(text):
    return hashlib.sha256(
        text.encode("utf-8")
    ).hexdigest()


def create_template(text):
    text = normalize(text)

    text = URL_PATTERN.sub("[URL]", text)
    text = EMAIL_PATTERN.sub("[EMAIL]", text)
    text = NUMBER_PATTERN.sub("[NUMBER]", text)

    return text


def load_source(source):

    path = RAW / f"{source}.csv"

    df = pd.read_csv(path, low_memory=False)

    df.columns = df.columns.str.strip().str.lower()

    df["source"] = source

    df["label"] = pd.to_numeric(
        df["label"],
        errors="coerce"
    )

    df = df.dropna(subset=["body", "label"]).copy()

    df = df[df["label"].isin([0, 1])].copy()

    df["label"] = df["label"].astype(int)
    df["body"] = df["body"].astype(str)

    df = df[df["body"].str.strip().ne("")].copy()

    # Remove known mailbox administration messages.
    internal_message = df["body"].str.contains(
        "DON'T DELETE THIS MESSAGE",
        case=False,
        regex=False
    ) & df["body"].str.contains(
        "FOLDER INTERNAL DATA",
        case=False,
        regex=False
    )

    df = df[~internal_message].copy()

    # Preserve useful metadata where available.
    for column in [
        "subject", "sender", "receiver", "date", "urls"
    ]:
        if column not in df.columns:
            df[column] = ""

        df[column] = df[column].fillna("").astype(str)

    df["body_hash"] = (
        df["body"]
        .map(normalize)
        .map(fingerprint)
    )

    df["template_id"] = (
        df["body"]
        .map(create_template)
        .map(fingerprint)
    )

    columns = [
        "body",
        "label",
        "source",
        "subject",
        "sender",
        "receiver",
        "date",
        "urls",
        "body_hash",
        "template_id"
    ]

    return df[columns]


def summarize(df, name):

    print(f"\n===== {name.upper()} =====")

    print("Emails:", len(df))
    print("Unique templates:", df.template_id.nunique())

    print("\nLabel distribution:")
    print(df.label.value_counts().sort_index())

    print("\nSource distribution:")
    print(
        pd.crosstab(
            df["source"],
            df["label"]
        ).to_string()
    )

    return {
        "dataset": name,
        "emails": len(df),
        "legitimate": int((df.label == 0).sum()),
        "phishing": int((df.label == 1).sum()),
        "templates": df.template_id.nunique()
    }


def main():

    selected = []
    excluded = []

    print("===== LOADING SOURCE DATASETS =====")

    for source, allowed_labels in SOURCE_RULES.items():

        df = load_source(source)

        accepted = df[
            df.label.isin(allowed_labels)
        ].copy()

        rejected = df[
            ~df.label.isin(allowed_labels)
        ].copy()

        selected.append(accepted)
        excluded.append(rejected)

        print(
            f"{source}: "
            f"{len(accepted):,} selected, "
            f"{len(rejected):,} reserved"
        )

    data = pd.concat(selected, ignore_index=True)

    reserve = pd.concat(excluded, ignore_index=True)

    initial_count = len(data)

    # Detect conflicting labels across all sources.
    combined = pd.concat(
        [data, reserve],
        ignore_index=True
    )

    label_counts = (
        combined.groupby("body_hash")["label"]
        .nunique()
    )

    conflicting_hashes = set(
        label_counts[label_counts > 1].index
    )

    conflict_mask = data.body_hash.isin(
        conflicting_hashes
    )

    conflicts = data[conflict_mask].copy()

    data = data[~conflict_mask].copy()

    print("\n===== CLEANING =====")
    print("Initial selected emails:", initial_count)
    print("Conflicting body records removed:", len(conflicts))

    # Remove exact normalized duplicates.
    before = len(data)

    data = data.drop_duplicates(
        subset=["body_hash"]
    ).copy()

    print(
        "Normalized duplicates removed:",
        before - len(data)
    )

    # Identify ambiguous template groups.
    template_labels = (
        data.groupby("template_id")["label"]
        .nunique()
    )

    ambiguous_templates = set(
        template_labels[template_labels > 1].index
    )

    ambiguous_mask = data.template_id.isin(
        ambiguous_templates
    )

    ambiguous = data[ambiguous_mask].copy()

    data = data[~ambiguous_mask].copy()

    print(
        "Ambiguous template records reserved:",
        len(ambiguous)
    )

    # Limit the influence of repetitive templates.
    before = len(data)

    data = (
        data.sample(frac=1, random_state=SEED)
        .groupby("template_id", group_keys=False)
        .head(5)
        .reset_index(drop=True)
    )

    print(
        "Excess template records removed:",
        before - len(data)
    )

    # Create group-aware approximately 80/10/10 splits.
    splitter = StratifiedGroupKFold(
        n_splits=10,
        shuffle=True,
        random_state=SEED
    )

    folds = [
        indices
        for _, indices in splitter.split(
            data,
            data["label"],
            groups=data["template_id"]
        )
    ]

    test = data.iloc[folds[0]].copy()
    validation = data.iloc[folds[1]].copy()

    train_indices = [
        index
        for fold in folds[2:]
        for index in fold
    ]

    train = data.iloc[train_indices].copy()

    splits = {
        "train": train,
        "validation": validation,
        "test": test
    }

    print("\n===== LEAKAGE CHECKS =====")

    for column in ["body_hash", "template_id"]:

        train_keys = set(train[column])
        val_keys = set(validation[column])
        test_keys = set(test[column])

        assert train_keys.isdisjoint(val_keys)
        assert train_keys.isdisjoint(test_keys)
        assert val_keys.isdisjoint(test_keys)

        print(f"{column}: zero overlap")

    for name, split in splits.items():
        assert split["label"].nunique() == 2, (
            f"{name} is missing a class"
        )

    # Keep reserve examples separate from selected
    # training/evaluation templates.
    selected_templates = set(data.template_id)

    reserve = reserve[
        ~reserve.template_id.isin(selected_templates)
        & ~reserve.body_hash.isin(conflicting_hashes)
        & ~reserve.template_id.isin(ambiguous_templates)
    ].copy()

    reserve = reserve.drop_duplicates(
        subset=["body_hash"]
    )

    fraud = reserve[
        reserve.source == "Nigerian_Fraud"
    ].copy()

    general_spam = reserve[
        reserve.source != "Nigerian_Fraud"
    ].copy()

    summaries = []

    summaries.append(
        summarize(data, "complete_v6")
    )

    data.to_csv(
        OUTPUT / "complete_v6.csv",
        index=False
    )

    for name, split in splits.items():

        summaries.append(summarize(split, name))

        split.to_csv(
            OUTPUT / f"{name}.csv",
            index=False
        )

    fraud.to_csv(
        OUTPUT / "fraud_challenge.csv",
        index=False
    )

    general_spam.to_csv(
        OUTPUT / "spam_challenge.csv",
        index=False
    )

    conflicts.to_csv(
        OUTPUT / "conflicting_bodies.csv",
        index=False
    )

    ambiguous.to_csv(
        OUTPUT / "ambiguous_templates.csv",
        index=False
    )

    summaries.append(
        summarize(fraud, "fraud_challenge")
    )

    summaries.append(
        summarize(general_spam, "spam_challenge")
    )

    pd.DataFrame(summaries).to_csv(
        REPORTS / "preparation_summary.csv",
        index=False
    )

    print("\n===== PREPARATION COMPLETE =====")
    print("Processed files:", OUTPUT.resolve())
    print("Reports:", REPORTS.resolve())


if __name__ == "__main__":
    main()
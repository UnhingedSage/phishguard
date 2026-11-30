import hashlib
import json
import re
from pathlib import Path

import pandas as pd


DATA = Path("data")
V7 = DATA / "v7"

RAW = V7 / "raw"
PROCESSED = V7 / "processed"
HOLDOUT = V7 / "holdout"
REPORTS = V7 / "reports"

INPUT = RAW / "PhishFuzzer_emails_original_seed_v1.json"

for folder in [PROCESSED, HOLDOUT, REPORTS]:
    folder.mkdir(parents=True, exist_ok=True)


# Reserve recent emails before model development.
HOLDOUT_YEAR = 2024

URL_PATTERN = re.compile(
    r"(?:https?://|www\.)[^\s<>\"']+",
    re.IGNORECASE
)

EMAIL_PATTERN = re.compile(
    r"\b[\w.+-]+@[\w.-]+\.\w+\b"
)

NUMBER_PATTERN = re.compile(r"\d+")


# --------------------------------------------------
# NORMALIZATION
# --------------------------------------------------

def normalize(text):
    return " ".join(str(text).casefold().split())


def fingerprint(text):
    return hashlib.sha256(
        text.encode("utf-8")
    ).hexdigest()


def template(text):

    text = normalize(text)

    text = URL_PATTERN.sub("[URL]", text)
    text = EMAIL_PATTERN.sub("[EMAIL]", text)
    text = NUMBER_PATTERN.sub("[NUMBER]", text)

    return text


def normalize_columns(df):

    df.columns = (
        df.columns.str.strip()
        .str.lower()
        .str.replace(" ", "_")
    )

    return df


# --------------------------------------------------
# LOAD NEW DATASET
# --------------------------------------------------

def load_new_dataset():

    with INPUT.open(encoding="utf-8") as file:
        records = json.load(file)

    if isinstance(records, dict):

        candidates = [
            value for value in records.values()
            if isinstance(value, list)
            and value
            and isinstance(value[0], dict)
        ]

        if len(candidates) != 1:
            raise ValueError("Unsupported JSON structure")

        records = candidates[0]

    df = normalize_columns(pd.DataFrame(records))

    required = {
        "body", "type", "source",
        "year", "created_by", "original_id"
    }

    missing = required - set(df.columns)

    if missing:
        raise ValueError(f"Missing columns: {missing}")

    print("Original records:", len(df))

    df["body"] = df["body"].fillna("").astype(str)

    if "subject" not in df.columns:
        df["subject"] = ""

    df["subject"] = df["subject"].fillna("").astype(str)

    df["type"] = (
        df["type"].astype(str).str.strip().str.lower()
    )

    df["created_by"] = (
        df["created_by"]
        .astype(str)
        .str.strip()
        .str.lower()
        .replace({"huamn": "human"})
    )

    df["source"] = df["source"].fillna("unknown").astype(str)

    df["year"] = pd.to_numeric(
        df["year"], errors="coerce"
    )

    df["label"] = df["type"].map({
        "valid": 0,
        "phishing": 1,
        "spam": 2
    })

    if df["label"].isna().any():
        raise ValueError("Unexpected email type")

    df["label"] = df["label"].astype(int)

    before = len(df)

    df = df[
        df["body"].map(normalize).ne("")
    ].copy()

    print("Empty records removed:", before - len(df))

    df["body_hash"] = (
        df["body"].map(normalize).map(fingerprint)
    )

    df["template_id"] = (
        df["body"].map(template).map(fingerprint)
    )

    # Reserve groups with conflicting classifications.
    conflicts = (
        df.groupby("body_hash")["label"].nunique()
    )

    conflicting_hashes = set(
        conflicts[conflicts > 1].index
    )

    ambiguous = (
        df.groupby("template_id")["label"].nunique()
    )

    ambiguous_templates = set(
        ambiguous[ambiguous > 1].index
    )

    conflict_mask = (
        df["body_hash"].isin(conflicting_hashes)
        | df["template_id"].isin(ambiguous_templates)
    )

    print("Conflicting records reserved:",
          int(conflict_mask.sum()))

    df.loc[conflict_mask].to_csv(
        PROCESSED / "conflicting_records.csv",
        index=False
    )

    df = df.loc[~conflict_mask].copy()

    return df


# --------------------------------------------------
# PREVIOUS DATASET OVERLAP
# --------------------------------------------------

def find_body_column(columns):

    for candidate in [
        "body",
        "email_text",
        "text",
        "message",
        "content"
    ]:

        if candidate in columns:
            return candidate

    return None


def previous_datasets():

    paths = [
        DATA / "emails.csv",
        DATA / "Balanced_Dataset.csv",
        DATA / "clean_v3_dataset.csv",
        DATA / "Phishing_validation_emails.csv",
        DATA / "clean_validation_emails.csv",
        DATA / "augmentation/modern_emails.csv",
        DATA / "augmentation/raw/real_legitimate.csv"
    ]

    for folder in [
        DATA / "v3_splits",
        DATA / "v6/raw",
        DATA / "v6/processed",
        DATA / "external_validation",
        DATA / "augmentation/processed"
    ]:

        if folder.exists():
            paths.extend(sorted(folder.rglob("*.csv")))

    return list(dict.fromkeys(paths))


def audit_overlap(df):

    candidate_bodies = set(df["body_hash"])
    candidate_templates = set(df["template_id"])

    matched_bodies = set()
    matched_templates = set()

    reports = []

    for path in previous_datasets():

        if not path.exists():

            reports.append({
                "dataset": str(path),
                "status": "missing"
            })

            continue

        print("Checking:", path)

        file_bodies = set()
        file_templates = set()

        rows = 0

        try:

            for chunk in pd.read_csv(
                path,
                chunksize=5000,
                low_memory=False
            ):

                chunk = normalize_columns(chunk)

                column = find_body_column(chunk.columns)

                if column is None:
                    break

                bodies = chunk[column].dropna().astype(str)

                rows += len(bodies)

                for body in bodies:

                    body_hash = fingerprint(normalize(body))

                    if body_hash in candidate_bodies:
                        file_bodies.add(body_hash)

                    template_hash = fingerprint(template(body))

                    if template_hash in candidate_templates:
                        file_templates.add(template_hash)

            matched_bodies.update(file_bodies)
            matched_templates.update(file_templates)

            reports.append({
                "dataset": str(path),
                "status": "checked" if rows else "no_body_column",
                "rows_checked": rows,
                "shared_bodies": len(file_bodies),
                "shared_templates": len(file_templates)
            })

        except Exception as error:

            # Stop rather than silently accepting an
            # incomplete overlap audit.
            raise RuntimeError(
                f"Could not audit {path}"
            ) from error

    report = pd.DataFrame(reports)

    report.to_csv(
        REPORTS / "overlap_audit.csv",
        index=False
    )

    print("\n===== OVERLAP REPORT =====")
    print(report.to_string(index=False))

    df["previous_body_overlap"] = (
        df["body_hash"].isin(matched_bodies)
    )

    df["previous_template_overlap"] = (
        df["template_id"].isin(matched_templates)
    )

    return df


# --------------------------------------------------
# PARTITION DATA
# --------------------------------------------------

def prepare_partitions(df):

    # Missing dates cannot establish temporal independence.
    unknown_year = df["year"].isna()

    df.loc[unknown_year].to_csv(
        PROCESSED / "unknown_year.csv",
        index=False
    )

    # Any template containing a recent record is
    # excluded from the training candidates.
    recent = df["year"].ge(HOLDOUT_YEAR)

    recent_templates = set(
        df.loc[recent, "template_id"]
    )

    overlap = (
        df["previous_body_overlap"]
        | df["previous_template_overlap"]
    )

    df.loc[overlap].to_csv(
        PROCESSED / "previous_overlap.csv",
        index=False
    )

    eligible = df.loc[
        ~overlap & ~unknown_year
    ].copy()

    recent_data = eligible.loc[
        eligible["year"].ge(HOLDOUT_YEAR)
    ].copy()

    historical_data = eligible.loc[
        eligible["year"].lt(HOLDOUT_YEAR)
        & ~eligible["template_id"].isin(recent_templates)
    ].copy()

    # Deduplicate only after temporal separation.
    recent_data = recent_data.drop_duplicates(
        subset=["body_hash"]
    )

    historical_data = historical_data.drop_duplicates(
        subset=["body_hash"]
    )

    train = historical_data[
        historical_data["label"].isin([0, 1])
    ].copy()

    holdout = recent_data[
        recent_data["label"].isin([0, 1])
    ].copy()

    spam_holdout = recent_data[
        recent_data["label"] == 2
    ].copy()

    historical_spam = historical_data[
        historical_data["label"] == 2
    ].copy()

    # Ensure no shared normalized templates or bodies.
    for column in ["body_hash", "template_id"]:

        assert set(train[column]).isdisjoint(
            holdout[column]
        )

        assert set(train[column]).isdisjoint(
            spam_holdout[column]
        )

        assert set(holdout[column]).isdisjoint(
            spam_holdout[column]
        )

    assert not holdout["previous_body_overlap"].any()
    assert not holdout["previous_template_overlap"].any()

    partitions = {
        "training_candidates": train,
        "temporal_holdout": holdout,
        "spam_holdout": spam_holdout,
        "historical_spam": historical_spam
    }

    train.to_csv(
        PROCESSED / "training_candidates.csv",
        index=False
    )

    historical_spam.to_csv(
        PROCESSED / "historical_spam.csv",
        index=False
    )

    holdout.to_csv(
        HOLDOUT / "temporal_holdout.csv",
        index=False
    )

    spam_holdout.to_csv(
        HOLDOUT / "spam_holdout.csv",
        index=False
    )

    return partitions


# --------------------------------------------------
# REPORTING
# --------------------------------------------------

def summarize(name, df):

    print(f"\n===== {name.upper()} =====")

    print("Emails:", len(df))
    print("Templates:", df["template_id"].nunique())

    print("\nClass distribution:")
    print(df["type"].value_counts().to_string())

    print("\nYear distribution:")
    print(pd.crosstab(
        df["year"], df["type"]
    ).to_string())

    return {
        "partition": name,
        "emails": len(df),
        "legitimate": int((df.label == 0).sum()),
        "phishing": int((df.label == 1).sum()),
        "spam": int((df.label == 2).sum()),
        "templates": df["template_id"].nunique()
    }


def main():

    print("===== V7 DATA PREPARATION =====")

    print("Dataset SHA256:",
          hashlib.sha256(INPUT.read_bytes()).hexdigest())

    df = load_new_dataset()

    df = audit_overlap(df)

    print("\n===== TOTAL OVERLAP =====")

    print("Body overlap:",
          int(df.previous_body_overlap.sum()))

    print("Template overlap:",
          int(df.previous_template_overlap.sum()))

    print("Either overlap:",
          int((
              df.previous_body_overlap
              | df.previous_template_overlap
          ).sum()))

    partitions = prepare_partitions(df)

    summaries = []

    for name, partition in partitions.items():
        summaries.append(summarize(name, partition))

    summary = pd.DataFrame(summaries)

    summary.to_csv(
        REPORTS / "preparation_summary.csv",
        index=False
    )

    # Aggregate provenance information only.
    source_summary = (
        df.groupby(["source", "type", "year"])
        .size()
        .reset_index(name="emails")
    )

    source_summary.to_csv(
        REPORTS / "source_summary.csv",
        index=False
    )

    print("\n===== FINAL PARTITION SUMMARY =====")
    print(summary.to_string(index=False))

    print("\n===== LEAKAGE CHECKS =====")
    print("Body hash separation: PASSED")
    print("Template hash separation: PASSED")

    print("\n===== V7 PREPARATION COMPLETE =====")
    print("Training candidates:", PROCESSED.resolve())
    print("Reserved holdout:", HOLDOUT.resolve())
    print("Reports:", REPORTS.resolve())

    print("\nNo models were trained or evaluated.")


if __name__ == "__main__":
    main()
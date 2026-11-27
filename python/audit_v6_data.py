import pandas as pd
import re
import hashlib
from pathlib import Path

RAW_DIR = Path("data/v6/raw")
REPORT_DIR = Path("data/v6/reports")

REPORT_DIR.mkdir(parents=True, exist_ok=True)

URL_PATTERN = re.compile(
    r"https?://[^\s<>\"']+|www\.[^\s<>\"']+",
    re.IGNORECASE
)

EMAIL_PATTERN = re.compile(
    r"\b[\w.+-]+@[\w.-]+\.\w+\b"
)

NUMBER_PATTERN = re.compile(r"\d+")

TEXT_COLUMNS = [
    "body", "text", "email", "message",
    "email text", "content"
]

LABEL_COLUMNS = [
    "label", "class", "target",
    "email type", "spam", "type"
]


def normalize(text):
    return " ".join(str(text).casefold().split())


def create_template(text):
    text = normalize(text)
    text = URL_PATTERN.sub("[URL]", text)
    text = EMAIL_PATTERN.sub("[EMAIL]", text)
    text = NUMBER_PATTERN.sub("[NUMBER]", text)

    return text


def hash_text(text):
    return hashlib.sha256(
        text.encode("utf-8")
    ).hexdigest()


def find_column(columns, candidates):
    lookup = {
        str(col).strip().lower(): col
        for col in columns
    }

    for candidate in candidates:
        if candidate in lookup:
            return lookup[candidate]

    return None


def count_conflicts(df, column):
    counts = df.groupby(column)["label"].nunique()
    conflicts = counts[counts > 1]

    affected = df[column].isin(conflicts.index).sum()

    return len(conflicts), int(affected)


def audit_dataset(path):

    print("\n" + "=" * 65)
    print("DATASET:", path.name)
    print("=" * 65)

    df = pd.read_csv(path, low_memory=False)

    print("Total rows:", len(df))
    print("Columns:", df.columns.tolist())

    print("\nMissing values:")
    print(df.isna().sum().to_string())

    text_col = find_column(df.columns, TEXT_COLUMNS)
    label_col = find_column(df.columns, LABEL_COLUMNS)

    if text_col is None or label_col is None:
        raise ValueError(
            "Could not identify text or label column."
        )

    print("\nText column:", text_col)
    print("Label column:", label_col)

    print("\nOriginal label distribution:")
    print(
        df[label_col]
        .value_counts(dropna=False)
        .to_string()
    )

    metadata = [
        col for col in df.columns
        if col not in [text_col, label_col]
    ]

    print("\nAvailable metadata:", metadata)

    work = df[[text_col, label_col]].copy()
    work.columns = ["body", "label"]

    original_rows = len(work)

    work = work.dropna(subset=["body", "label"])

    work["body"] = work["body"].astype(str)
    work["label"] = (
        work["label"].astype(str).str.strip()
    )

    work = work[
        work["body"].str.strip().ne("")
    ].copy()

    valid_rows = len(work)

    work["normalized"] = work["body"].map(normalize)

    work["body_hash"] = work["normalized"].map(
        hash_text
    )

    work["template_hash"] = (
        work["body"]
        .map(create_template)
        .map(hash_text)
    )

    work["words"] = work["body"].str.split().str.len()

    work["has_url"] = work["body"].str.contains(
        URL_PATTERN,
        na=False
    )

    work["url_count"] = work["body"].str.count(
        URL_PATTERN
    )

    exact_duplicates = (
        valid_rows - work["body"].nunique()
    )

    normalized_duplicates = (
        valid_rows - work["body_hash"].nunique()
    )

    template_count = work["template_hash"].nunique()

    template_sizes = (
        work["template_hash"].value_counts()
    )

    exact_conflicts, exact_affected = count_conflicts(
        work, "body_hash"
    )

    template_conflicts, template_affected = (
        count_conflicts(work, "template_hash")
    )

    print("\n--- DATA QUALITY ---")
    print("Valid rows:", valid_rows)
    print("Invalid or missing rows:",
          original_rows - valid_rows)

    print("Exact duplicate bodies:", exact_duplicates)
    print("Normalized duplicates:", normalized_duplicates)
    print("Unique templates:", template_count)

    print("Largest template:",
          template_sizes.max() if valid_rows else 0)

    print("Top 10 template sizes:",
          template_sizes.head(10).tolist())

    print("\n--- LABEL CONSISTENCY ---")
    print("Conflicting normalized bodies:",
          exact_conflicts)

    print("Emails affected:", exact_affected)

    print("Conflicting normalized templates:",
          template_conflicts)

    print("Emails affected:", template_affected)

    print("\n--- EMAIL CHARACTERISTICS ---")

    characteristics = work.groupby("label").agg(
        emails=("body", "size"),
        median_words=("words", "median"),
        mean_words=("words", "mean"),
        url_share=("has_url", "mean"),
        average_urls=("url_count", "mean"),
        unique_templates=("template_hash", "nunique")
    )

    print(characteristics.round(4).to_string())

    characteristics.to_csv(
        REPORT_DIR / f"{path.stem}_characteristics.csv"
    )

    summary = {
        "dataset": path.name,
        "total_rows": original_rows,
        "valid_rows": valid_rows,
        "exact_duplicates": exact_duplicates,
        "normalized_duplicates": normalized_duplicates,
        "unique_templates": template_count,
        "largest_template": (
            int(template_sizes.max()) if valid_rows else 0
        ),
        "body_label_conflicts": exact_conflicts,
        "template_label_conflicts": template_conflicts,
        "median_words": work["words"].median(),
        "url_share": work["has_url"].mean(),
        "metadata_columns": ", ".join(metadata)
    }

    fingerprints = work[
        ["body_hash", "template_hash", "label"]
    ].copy()

    fingerprints["source"] = path.stem

    return summary, fingerprints


def main():

    files = sorted(RAW_DIR.glob("*.csv"))

    if not files:
        print("No CSV files found in", RAW_DIR)
        return

    summaries = []
    fingerprints = []
    failures = []

    for path in files:
        try:
            summary, hashes = audit_dataset(path)

            summaries.append(summary)
            fingerprints.append(hashes)

        except Exception as error:
            failures.append(path.name)
            print("ERROR:", path.name, error)

    if not summaries:
        print("No datasets were successfully audited.")
        return

    summary_df = pd.DataFrame(summaries)

    summary_df.to_csv(
        REPORT_DIR / "dataset_summary.csv",
        index=False
    )

    combined = pd.concat(
        fingerprints,
        ignore_index=True
    )

    sources = sorted(combined["source"].unique())

    overlap_results = []

    print("\n" + "=" * 65)
    print("CROSS-DATASET OVERLAP")
    print("=" * 65)

    for i, source_a in enumerate(sources):

        a = combined[combined.source == source_a]

        for source_b in sources[i + 1:]:

            b = combined[combined.source == source_b]

            body_overlap = len(
                set(a.body_hash) & set(b.body_hash)
            )

            template_overlap = len(
                set(a.template_hash) &
                set(b.template_hash)
            )

            overlap_results.append({
                "dataset_a": source_a,
                "dataset_b": source_b,
                "shared_bodies": body_overlap,
                "shared_templates": template_overlap
            })

    overlap_df = pd.DataFrame(overlap_results)

    print(overlap_df.to_string(index=False))

    overlap_df.to_csv(
        REPORT_DIR / "cross_dataset_overlap.csv",
        index=False
    )

    # Compare candidate sources with our previous corpus.
    old_path = Path("data/Balanced_Dataset.csv")

    if old_path.exists():

        old_hashes = set()

        for chunk in pd.read_csv(
            old_path,
            usecols=["body"],
            chunksize=10000
        ):
            old_hashes.update(
                chunk["body"]
                .dropna()
                .map(normalize)
                .map(hash_text)
            )

        print("\n===== OVERLAP WITH ORIGINAL CORPUS =====")

        old_results = []

        for source in sources:

            subset = combined[
                combined.source == source
            ]

            unique_bodies = set(subset.body_hash)

            shared = len(unique_bodies & old_hashes)

            percentage = (
                100 * shared / len(unique_bodies)
                if unique_bodies else 0
            )

            old_results.append({
                "dataset": source,
                "unique_bodies": len(unique_bodies),
                "shared_with_original": shared,
                "overlap_percent": percentage
            })

        old_df = pd.DataFrame(old_results)

        print(old_df.round(2).to_string(index=False))

        old_df.to_csv(
            REPORT_DIR / "original_corpus_overlap.csv",
            index=False
        )

    print("\n===== FINAL DATASET SUMMARY =====")
    print(summary_df.round(4).to_string(index=False))

    print("\nDatasets successfully audited:", len(summaries))
    print("Failed datasets:", failures)
    print("Reports saved to:", REPORT_DIR.resolve())


if __name__ == "__main__":
    main()
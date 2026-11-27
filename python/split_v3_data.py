import pandas as pd

from pathlib import Path
from sklearn.model_selection import GroupShuffleSplit

# Load cleaned dataset
df = pd.read_csv("data/clean_v3_dataset.csv")

print("===== MODEL V3 DATA SPLITTING =====")

# Normalize text for grouping
df["normalized"] = (
    df["body"]
    .fillna("")
    .str.lower()
    .str.replace(r"\s+", " ", regex=True)
    .str.strip()
)

# Group emails sharing the same first 100 characters
df["group"] = df["normalized"].str[:100]

# First split: 80% training, 20% remaining
splitter1 = GroupShuffleSplit(
    n_splits=1,
    test_size=0.20,
    random_state=42
)

train_idx, remaining_idx = next(
    splitter1.split(df, df["label"], groups=df["group"])
)

train = df.iloc[train_idx].copy()
remaining = df.iloc[remaining_idx].copy()

# Second split: remaining data into validation and test
splitter2 = GroupShuffleSplit(
    n_splits=1,
    test_size=0.50,
    random_state=42
)

val_idx, test_idx = next(
    splitter2.split(
        remaining,
        remaining["label"],
        groups=remaining["group"]
    )
)

validation = remaining.iloc[val_idx].copy()
test = remaining.iloc[test_idx].copy()

# Remove temporary columns before saving
columns = ["body", "label"]

output_dir = Path("data/v3_splits")
output_dir.mkdir(parents=True, exist_ok=True)

train[columns].to_csv(output_dir / "train.csv", index=False)
validation[columns].to_csv(output_dir / "validation.csv", index=False)
test[columns].to_csv(output_dir / "test.csv", index=False)

# Verify group separation
train_groups = set(train["group"])
val_groups = set(validation["group"])
test_groups = set(test["group"])

assert not (train_groups & val_groups)
assert not (train_groups & test_groups)
assert not (val_groups & test_groups)

print("\n===== SPLIT RESULTS =====")

for name, subset in [
    ("Training", train),
    ("Validation", validation),
    ("Testing", test)
]:
    print(f"\n{name} dataset:")
    print("Emails:", len(subset))
    print("Percentage:", f"{len(subset) / len(df) * 100:.2f}%")
    print("Class distribution:")
    print(subset["label"].value_counts())

print("\nPrefix-group overlap: 0")
print("\nDatasets saved to:", output_dir)
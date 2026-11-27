import pandas as pd
from pathlib import Path

# Load dataset
df = pd.read_csv("data/Balanced_Dataset.csv")

print("===== BEFORE CLEANING =====")
print("Total emails:", len(df))

# Keep only required columns
df = df[["body", "label"]].copy()

# Remove missing values
df = df.dropna(subset=["body", "label"])

# Remove empty emails
df["body"] = df["body"].astype(str).str.strip()
df = df[df["body"] != ""]

# Normalize labels
df["label"] = df["label"].astype(int)

# Remove exact duplicates
df = df.drop_duplicates(subset=["body", "label"])

# Check for conflicting labels
conflicts = (
    df.groupby("body")["label"].nunique() > 1
)

conflicting_bodies = conflicts[conflicts].index

print("\nConflicting email labels:", len(conflicting_bodies))

# Remove emails with conflicting labels
df = df[~df["body"].isin(conflicting_bodies)]

# Save cleaned dataset
output_path = Path("data/clean_v3_dataset.csv")

df.to_csv(output_path, index=False)

print("\n===== AFTER CLEANING =====")
print("Total emails:", len(df))

print("\nClass distribution:")
print(df["label"].value_counts())

print("\nRemaining duplicates:")
print(df.duplicated(subset=["body"]).sum())

print("\nSaved to:", output_path)
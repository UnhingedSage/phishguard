import csv
from pathlib import Path

path = Path(
    "data/augmentation/raw/real_legitimate.csv"
)

categories = [
    "banking",
    "security",
    "order_confirmation",
    "receipt",
    "recording",
    "onboarding",
    "payment",
    "authentication",
    "subscription",
    "delivery",
    "university",
    "newsletter"
]

print("===== LEGITIMATE EMAIL COLLECTOR =====")

while True:

    print("\nSelect an email category:\n")

    for i, category in enumerate(categories, 1):
        print(f"{i}. {category}")

    print("0. Exit")

    choice = input("\nCategory: ").strip()

    if choice == "0":
        break

    if not choice.isdigit():
        print("Invalid selection.")
        continue

    choice = int(choice)

    if not 1 <= choice <= len(categories):
        print("Invalid category.")
        continue

    category = categories[choice - 1]

    print("\nPaste the ANONYMIZED email body.")
    print("Type END on a separate line when finished.\n")

    lines = []

    while True:
        line = input()

        if line.strip() == "END":
            break

        lines.append(line)

    body = "\n".join(lines).strip()

    if not body:
        print("Empty email. Skipped.")
        continue

    confirm = input(
        "\nPersonal information removed? (y/n): "
    ).strip().lower()

    if confirm != "y":
        print("Email discarded.")
        continue

    with path.open(
        "a", newline="", encoding="utf-8"
    ) as file:

        writer = csv.writer(file)

        writer.writerow([
            body,
            0,
            category,
            "real_anonymized"
        ])

    print("\nEmail saved successfully.")

print("\n===== COLLECTION COMPLETE =====")
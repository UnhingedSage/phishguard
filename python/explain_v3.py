import joblib

# Load Model V3
model = joblib.load("python/models/phishing_model_v3.joblib")

vectorizer = model.named_steps["tfidf"]
classifier = model.named_steps["classifier"]

emails = [
    (
        "Legitimate bank statement",
        "Hello, your monthly bank statement is now available. "
        "You can view it by signing into your banking app as usual."
    ),
    (
        "Legitimate password notification",
        "Your account password was successfully changed. "
        "If you made this change, no further action is required."
    )
]

features = vectorizer.get_feature_names_out()

for title, email in emails:

    print(f"\n===== {title.upper()} =====")

    X = vectorizer.transform([email])

    # Calculate individual feature contributions
    contributions = X.multiply(classifier.coef_[0]).toarray()[0]

    active_indices = X.nonzero()[1]

    results = [
        (features[i], contributions[i])
        for i in active_indices
    ]

    results.sort(key=lambda x: x[1], reverse=True)

    prediction = model.predict([email])[0]
    probability = model.predict_proba([email])[0][1]

    print("Prediction:",
          "SUSPICIOUS" if prediction == 1 else "LEGITIMATE")

    print(f"Suspicious Score: {probability * 100:.2f}%")

    print("\nFeatures pushing toward SUSPICIOUS:")

    for feature, contribution in results[:10]:
        if contribution > 0:
            print(f"{feature:25} +{contribution:.4f}")

    print("\nFeatures pushing toward LEGITIMATE:")

    negative = sorted(results, key=lambda x: x[1])

    for feature, contribution in negative[:10]:
        if contribution < 0:
            print(f"{feature:25} {contribution:.4f}")

    print("\nIntercept:", round(classifier.intercept_[0], 4))
    print("Total decision score:", round(model.decision_function([email])[0], 4))
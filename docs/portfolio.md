# Portfolio and interview preparation

## Resume draft

**PhishGuard — Explainable Email Security Analyzer** | Java, Python, Swing, scikit-learn

- Developed an offline desktop email triage application integrating Java Swing and a Python security engine through structured JSON subprocess communication.
- Implemented MIME parsing, organizational-domain comparison, deceptive URL detection and attachment metadata checks with explainable evidence-based assessments.
- Evaluated TF-IDF Logistic Regression and Linear SVM models across development and temporal benchmarks; redesigned the assessment pipeline after identifying generalization limitations.
- Validated functionality with 50 passing automated checks and 80 controlled analyses; full-message analysis surfaced 48 findings absent from body-only rules.

Use only claims you can explain and accurately attribute your own contribution to. For Verafin, emphasize risk signals, false positives and evaluation integrity. For CoLab, emphasize interface design, cross-language integration, maintainability and testing.

## Interview questions

1. Why Java and Python? Explain Swing, Python ML tooling, JSON contract, process isolation and subprocess overhead.
2. Why not trust 94.4% accuracy? Explain development-set reuse, template leakage, source bias and temporal drift.
3. How does TF-IDF work? Explain term frequency, inverse document frequency, sparse vectors and n-grams. Contrast logistic probability estimates with SVM margins.
4. How does the risk policy work? Trace distinct review codes, strong indicators and identity/link corroboration through `risk.py`.
5. Why is insufficient evidence not safe? Missing metadata and undetected threats prevent a guarantee.
6. How do you protect privacy? Explain origin-only URL reporting, local processing, ignored private files and remaining sensitive fields.
7. What did the ablation prove? Structural evidence was available in controlled fixtures; it did not prove real-world accuracy.
8. What would you improve? Independent modern MIME validation, trusted authentication verification, model caching, GUI automation and end-to-end timing.

Practice tracing one synthetic EML from the parser to JSON and Swing, and one TF-IDF feature through a linear score. Be ready to explain which parts you implemented, which were assisted, and how you verified them.

## Screenshot checklist

Capture the running dashboard using a synthetic message and reserved example domains. Crop to the application window, avoid personal emails and tokens, and save as `docs/dashboard.png`. Add `![PhishGuard dashboard](docs/dashboard.png)` near the top of README only after the file exists. Do not publish screenshots containing private messages.

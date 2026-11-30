# Technical design

## Data flow

Java Swing collects text or an EML path and launches `security.triage` using the repository virtual environment. The backend passes arguments without shell interpolation, writes UTF-8 input, reads JSON output and uses a 90-second process timeout. Java 21 virtual threads handle subprocess streams. Input is limited to 20 MiB and output to 32 MiB. Gson parses the report for display. The timeout and output-limit edge cases have not been comprehensively tested.

Python parses MIME structure or plain text, checks sender identity, URL destinations and attachment metadata, then returns schema version 3. Organizational domains use an offline public suffix snapshot including private suffixes. Contextual similarity uses edit distance; a close spelling is a signal, not proof of impersonation. Authentication results are unverified claims. URL reports omit credentials, paths, query values and fragments; other report fields may remain private.

## Decision policy

`risk.py` collects distinct review-level finding codes. A deceptive double extension or unusual link scheme yields HIGH_CONCERN, as does corroboration between identity concerns and link concerns. Other review-level findings yield REVIEW_REQUIRED. No review-level findings yields INSUFFICIENT_EVIDENCE. Informational findings alone do not escalate. This is a deterministic policy, not a calibrated probability.

## Experimental ML

V5B uses body text, TF-IDF and Logistic Regression at threshold 0.55. V7B uses subject plus body, TF-IDF and Linear SVM at margin threshold 0.0. The SVM margin is not a probability. Signed feature contributions are sums of sparse TF-IDF values multiplied by corresponding classifier coefficients, excluding the intercept. They describe the linear model score, not causal evidence. The report includes aggregate contributions rather than raw vocabulary. The older dual-classifier decision rules in the model configuration belong to historical experiments and are not the current triage policy.

Models are optional and currently loaded from disk for each analysis. This simplifies deployment but adds latency. Missing artifacts do not prevent structural analysis. Future work could cache trusted models, improve error diagnostics, automate GUI tests and validate against independent MIME corpora.

# Evaluation and research history

## Historical classifiers

| Metric | V5B development | V5B temporal | V7B development | V7B temporal |
|---|---:|---:|---:|---:|
| Accuracy | 94.40% | 60.30% | 88.05% | 50.75% |
| Precision | 92.69% | 58.54% | 93.99% | 51.67% |
| Recall | 96.40% | 72.00% | 81.30% | 31.00% |
| F1 | 94.51% | 64.57% | 87.18% | 38.75% |

Development benchmark: 2,000 messages, repeatedly examined during model selection, predominantly generated examples. Temporal benchmark: 199 messages (100 phishing, 99 legitimate) from the PhishFuzzer seed collection, reserved using year and normalized body/template checks. It was evaluated after freezing the model configuration, but source-level and semantic independence were not established. These are historical classifier metrics, not the current application's accuracy.

Early experiments exposed duplicates, template concentration, ambiguous spam/phishing labels and source confounding. Later models used curated Nazario, Enron, CEAS and SpamAssassin sources and PhishFuzzer candidates. The historical scripts and aggregate reports preserve the investigation. Dataset acquisition and licensing must be reviewed before reproduction or redistribution; no complete clean-room training reproduction is claimed. The older dual-classifier architecture failed its temporal acceptance criteria. The final application uses structural evidence for assessments instead.

## Controlled metadata ablation

Source commit `799bae3`; evaluation commit `d7f0c03`. Eight notification bodies, five structural variants, 40 fixtures and 80 paired analyses. Body mode uses parser-extracted visible text; full mode retains original structure. Both models were available in all 80 analyses. Assessment invariance passed when ML was enabled/disabled.

| Mode | Alerts | Findings | Mean rule time |
|---|---:|---:|---:|
| Body | 0 | 0 | 0.147 ms |
| Full | 32 | 48 | 1.020 ms |

An alert means REVIEW_REQUIRED or HIGH_CONCERN. The additional mean rule time was 0.873 ms. Timing excludes parsing, model inference and subprocess communication. The aggregate counts do not establish individual fixture correctness or real-world sensitivity/specificity. Related fixtures are not independent observations. No real-email pilot was requested in this run. The optional pilot uses user-supplied labels and partial overlap checks; neither establishes independent ground truth.

## Tests

45 Python tests passed in 1.356 seconds; five Java backend checks passed. These verify specified behavior, not detection accuracy. Full timeout testing, automated GUI interaction, authentication verification and independent real-world validation remain future work.

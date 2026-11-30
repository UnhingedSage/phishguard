# PhishGuard Research Archive

This project originally began as a phishing email classifier
before evolving into an explainable email security analyzer.

## Historical Experiments

| Version | Research focus |
|---|---|
| V1 | Initial TF-IDF and Logistic Regression classifier |
| V2 | Expanded dataset and model evaluation |
| V3 | Dataset cleaning and grouped splitting |
| V4 | Weighted training and false-positive reduction |
| V5 | Modern email augmentation and threshold analysis |
| V6 | Dataset provenance and alternative classifiers |
| V7 | Temporal evaluation and classifier generalization |

## Research Locations

- `python/train*.py`: Historical training experiments.
- `python/evaluate*.py`: Model evaluation scripts.
- `python/compare*.py`: Comparative experiments.
- `python/prepare*.py`: Dataset preparation.
- `data/v6/reports/`: V6 research results.
- `data/v7/reports/`: V7 research results.
- `java/src/`: Legacy command-line application.

Historical scripts retain their original paths to preserve
dependencies and reproducibility.

## Final Application

The supported PhishGuard application uses:

- `java/desktop/`: Desktop interface.
- `python/security/`: Security analysis engine.
- `python/config/`: Experimental model configuration.
- `python/evaluation/`: Controlled evaluation framework.

Historical models are experimental and do not determine
the final security assessment.

See [Evaluation Documentation](../docs/evaluation.md)
for results and limitations.

# PhishGuard

**Offline, explainable email security triage | Java · Python · Machine Learning**

PhishGuard inspects pasted email text or original `.eml` messages and presents observable security indicators in a Java Swing desktop dashboard. It is a research prototype, not a production mail filter or a guarantee of safety.

## Highlights

- MIME parsing, sender and Reply-To domain analysis, contextual domain similarity, deceptive hyperlink checks and attachment metadata inspection.
- Offline public suffix extraction; no link visits or attachment execution.
- Three conservative assessments: `INSUFFICIENT_EVIDENCE`, `REVIEW_REQUIRED`, `HIGH_CONCERN`.
- Optional TF-IDF Logistic Regression and Linear SVM content analysis with signed feature contribution summaries.
- Structured JSON reports, local export and redacted URL destinations.
- 45 Python tests and five Java integration checks passed on the development machine.

## Architecture

```mermaid
flowchart TD
    A[Text or EML] --> B[Java Swing dashboard]
    B --> C[ProcessBuilder / Python CLI]
    C --> D[MIME or text parser]
    D --> E[Sender, URL and attachment checks]
    E --> F[Evidence-based assessment]
    D --> G[Optional experimental ML]
    F --> H[JSON report]
    G --> H
    H --> B
```

The ML branch does not determine the security assessment. See [technical design](docs/design.md) for the decision policy and implementation details.

## Quick start (Ubuntu)

Install Python with venv support, JDK 21 and Gson. From the repository root:

```bash
sudo apt install python3-venv openjdk-21-jdk libgoogle-gson-java
python3 -m venv .venv
source .venv/bin/activate
pip install tldextract==5.3.0
bash java/desktop/run.sh
```

The minimal rules-only installation needs `tldextract`; the full experimental ML environment uses `requirements.txt` and compatible Python/package versions. The exact clean-install compatibility of those pinned versions has not been independently verified. Uncheck ML in the dashboard to run rules only. If Gson is installed elsewhere, set `GSON_JAR` to its local jar path.

### CLI demo

```bash
printf '%s\n' 'Please review your account at https://bank.example@192.0.2.1/' | PYTHONPATH=python python -m security.triage --text --no-ml
PYTHONPATH=python python -m security.triage --eml /path/to/message.eml --no-ml
```

The first example uses reserved demonstration addresses and should produce `REVIEW_REQUIRED`. Never visit suspicious links or execute attachments.

### Optional models

The trained artifacts are excluded from Git. The rules-only application works without them. To reproduce the original ML experiments, obtain the documented datasets under their applicable terms and follow the historical training scripts; see [evaluation notes](docs/evaluation.md). The expected trusted local artifacts are `python/models/phishing_model_v5b.joblib` and `python/models/v7b_word_svm.joblib`. Never deserialize untrusted joblib files. Missing models are reported as unavailable rather than treated as evidence of safety.

## Evaluation

![Controlled metadata comparison](docs/metadata.png)

Forty controlled fixtures reuse eight notification bodies across five structural variants. Body-only rules produced zero alerts and zero findings; full-message rules produced 32 alerts and 48 findings. Mean rule processing time was 0.147 ms versus 1.020 ms, excluding parsing, ML and desktop communication. ML assessment invariance passed for all 80 paired analyses. These are controlled results, not real-world detection accuracy.

![Historical classifier comparison](docs/models.png)

Historical development accuracy fell from 94.40% to 60.30% for V5B and from 88.05% to 50.75% for V7B on a later temporal benchmark. This motivated the pivot to structural evidence. See [evaluation details](docs/evaluation.md) and the committed [aggregate reports](data/evaluation/reports/).

## Run tests and evaluation

```bash
source .venv/bin/activate
PYTHONPATH=python python -m unittest discover -s tests -v
bash tests/java/run.sh
PYTHONPATH=python python -m evaluation.run --no-ml
```

For the original ML-enabled controlled evaluation, omit `--no-ml` and use the trusted trained artifacts. The reported 50 checks passed on the development machine; GUI automation and full timeout testing remain outstanding.

## Limitations and privacy

Authentication headers are reported claims, not independently verified SPF/DKIM/DMARC results. No DNS or reputation checks are performed. Absence of findings does not establish authenticity. URL redaction does not anonymize the entire report: subjects, domains and attachment names can still be sensitive. Keep original emails, private reports and model artifacts out of Git. Independent labelled modern MIME validation remains outstanding. Historical datasets may overlap or contain source and label biases. See [evaluation details](docs/evaluation.md).

## Repository guide

| Path | Purpose |
|---|---|
| `java/desktop/` | Swing dashboard and Python subprocess bridge |
| `python/security/` | Parsing, structural analysis, risk policy and optional ML |
| `python/config/` | Experimental model configuration |
| `python/evaluation/` | Controlled and optional real-email evaluation |
| `tests/` | Python and Java checks |
| `data/v7/reports/` | Historical model evaluation |
| `docs/` | Design and evaluation documentation |

## Application Preview

![PhishGuard Dashboard](docs/dashboard.png)

*Analysis of a controlled email containing suspicious URL indicators.*

## Research History

See the [Research Archive](research/README.md) for historical experiments and the evolution of PhishGuard.

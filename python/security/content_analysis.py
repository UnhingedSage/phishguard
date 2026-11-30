"""Optional local models. Never load untrusted joblib artifacts."""
import json
import math
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]

def analyze_content(email, root=ROOT):
    result = {'status': 'unavailable', 'models': [], 'agreement': 'unknown',
              'limitations': ['Experimental content models; recent holdout accuracy was 60.30% (V5B) and 50.75% (V7B).',
                              'Scores do not establish authenticity and do not determine the security assessment.']}
    try:
        import joblib
        config = json.loads((root / 'python/config/model_config.json').read_text())
    except Exception:
        return result
    for key in ('primary_model', 'secondary_model'):
        item = {'name': key, 'status': 'unavailable'}
        try:
            spec = config[key]
            item['name'] = spec['name']
            text = email['body'] if spec['input'] == 'body' else email['subject'] + '\n' + email['body']
            if not text.strip():
                item['status'] = 'no_content'
            else:
                model = joblib.load(root / spec['path'])
                classes = list(model.classes_)
                if set(classes) != {0, 1}:
                    raise ValueError('Unexpected classes')
                if spec['score_type'] == 'probability_estimate':
                    score = float(model.predict_proba([text])[0, classes.index(1)])
                elif spec['score_type'] == 'decision_margin':
                    score = float(model.decision_function([text])[0]) * (1 if classes[1] == 1 else -1)
                else:
                    raise ValueError('Unknown score type')
                threshold = float(spec['threshold'])
                if not math.isfinite(score) or not math.isfinite(threshold):
                    raise ValueError('Nonfinite score')
                item.update(status='ok', score=score, score_type=spec['score_type'], threshold=threshold,
                            prediction='phishing_like' if score >= threshold else 'legitimate_like')
                # Report contribution totals, not raw vocabulary that may expose private content.
                try:
                    vector = model.named_steps['tfidf'].transform([text]).tocsr()
                    coef = model.named_steps['classifier'].coef_[0]
                    sign = 1 if classes[1] == 1 else -1
                    values = vector.data * coef[vector.indices] * sign
                    item['explanation'] = {'matched_features': int(vector.nnz),
                        'positive_contribution': float(values[values > 0].sum()),
                        'negative_contribution': float(values[values < 0].sum()),
                        'meaning': 'Signed contributions to raw logit or margin, excluding intercept; not causal evidence.'}
                except Exception:
                    item['explanation'] = {'status': 'unavailable'}
        except Exception:
            item['status'] = 'unavailable'
        result['models'].append(item)
    good = [m for m in result['models'] if m['status'] == 'ok']
    result['status'] = 'ok' if len(good) == 2 else 'partial' if good else 'unavailable'
    if len(good) == 2:
        result['agreement'] = 'agree' if good[0]['prediction'] == good[1]['prediction'] else 'disagree'
    return result

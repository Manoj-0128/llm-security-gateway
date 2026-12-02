"""Select features and operating thresholds on TRAIN-only out-of-fold predictions.

The existing official test split is a reused regression benchmark, not a fresh
blind test. No test labels participate in candidate or threshold selection.
Run from the project root: python -m training.improve_baseline
"""
import hashlib
import json
import argparse
from pathlib import Path
from time import perf_counter

import joblib
import numpy as np
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (accuracy_score, average_precision_score, confusion_matrix,
                             f1_score, precision_score, recall_score, roc_auc_score)
from sklearn.model_selection import StratifiedKFold, cross_val_predict
from sklearn.pipeline import FeatureUnion, Pipeline

from training.train_baseline import ROOT, DATA_DIR, FILES, read_parquet


def fingerprint(text):
    return hashlib.sha256(' '.join(text.casefold().split()).encode()).hexdigest()


def metrics(labels, scores, threshold):
    predictions = np.asarray(scores) >= threshold
    tn, fp, fn, tp = confusion_matrix(labels, predictions, labels=[0, 1]).ravel()
    return {
        'accuracy': float(accuracy_score(labels, predictions)),
        'precision': float(precision_score(labels, predictions, zero_division=0)),
        'recall': float(recall_score(labels, predictions, zero_division=0)),
        'f1': float(f1_score(labels, predictions, zero_division=0)),
        'roc_auc': float(roc_auc_score(labels, scores)),
        'pr_auc': float(average_precision_score(labels, scores)),
        'false_positive_rate': float(fp / (fp + tn)),
        'false_negative_rate': float(fn / (fn + tp)),
        'confusion_matrix': {'tn': int(tn), 'fp': int(fp), 'fn': int(fn), 'tp': int(tp)},
    }


def choose_threshold(labels, probabilities, max_fpr, min_recall=0, objective='f1'):
    # Include a no-positive fallback; ties favor fewer false positives then recall.
    candidates = []
    for threshold in np.r_[np.round(np.arange(.20, .901, .025), 3), 1.0]:
        result = metrics(labels, probabilities, float(threshold))
        if result['false_positive_rate'] <= max_fpr and result['recall'] >= min_recall:
            candidates.append((result['f1'], -result['false_positive_rate'],
                               result['recall'], float(threshold), result))
    if not candidates:
        return None, None
    best = max(candidates, key=lambda x: (x[1], x[0], x[2], x[3]) if objective == 'fpr' else x[:4])
    return best[3], best[4]


def make_pipeline(kind, c):
    char = TfidfVectorizer(analyzer='char_wb', ngram_range=(3, 5),
                          sublinear_tf=True, max_features=100_000)
    word = TfidfVectorizer(ngram_range=(1, 2), sublinear_tf=True,
                          max_features=50_000)
    features = char if kind == 'char' else word if kind == 'word' else FeatureUnion(
        [('char', char), ('word', word)])
    classifier = LogisticRegression(C=c, max_iter=2000, class_weight='balanced', random_state=42)
    return Pipeline([('features', features), ('classifier', classifier)])


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--objective', choices=['f1', 'fpr'], default='fpr')
    args = parser.parse_args()
    texts, labels = read_parquet(DATA_DIR / FILES['train'])
    unique = {}
    for text, label in zip(texts, labels):
        key = fingerprint(text)
        if key in unique and unique[key][1] != label:
            raise ValueError('Conflicting training labels for identical normalized text')
        unique[key] = (text, label)
    texts, labels = map(list, zip(*unique.values()))
    folds = list(StratifiedKFold(5, shuffle=True, random_state=42).split(texts, labels))
    candidates = []
    baseline_oof = None
    # Fixed before test evaluation; vectorizers fit inside each training fold.
    for kind in ('char', 'word', 'combined'):
        for c in (1.0, 4.0):
            pipeline = make_pipeline(kind, c)
            probabilities = cross_val_predict(pipeline, texts, labels, cv=folds,
                method='predict_proba', n_jobs=1)[:, 1]
            if baseline_oof is None:
                baseline_oof = metrics(labels, probabilities, .5)
            threshold, result = choose_threshold(labels, probabilities,
                max_fpr=baseline_oof['false_positive_rate'],
                min_recall=baseline_oof['recall'], objective=args.objective)
            if result is None:
                candidates.append({'features': kind, 'C': c,
                    'eligible': False, 'reason': 'No threshold meets baseline OOF FPR and recall constraints'})
                continue
            block_threshold, block_result = choose_threshold(labels, probabilities, max_fpr=.005)
            block_threshold = max(block_threshold, threshold)
            entry = {'features': kind, 'C': c, 'eligible': True, 'review_threshold': threshold,
                     'block_threshold': block_threshold, 'oof_metrics': result,
                     'block_oof_metrics': metrics(labels, probabilities, block_threshold)}
            candidates.append(entry)
            print(json.dumps(entry), flush=True)
    def rank(entry):
        m = entry['oof_metrics']
        return (-m['false_positive_rate'], m['f1'], m['recall']) if args.objective == 'fpr' else (
            m['f1'], -m['false_positive_rate'], m['recall'])
    selected = max((c for c in candidates if c['eligible']), key=rank)
    pipeline = make_pipeline(selected['features'], selected['C']).fit(texts, labels)
    artifact = {'pipeline': pipeline, 'threshold': selected['review_threshold'],
                'review_threshold': selected['review_threshold'],
                'block_threshold': selected['block_threshold'],
                'metadata': {'algorithm': 'TF-IDF + Logistic Regression',
                             'selection': selected, 'training_rows': len(labels)}}
    out = ROOT / 'models' / 'prompt_injection_candidate.joblib'
    joblib.dump(artifact, out)
    # The final selection is persisted BEFORE opening test data.
    report = {'protocol': 'Five-fold train-only OOF selection; reused official test regression',
        'selection_objective': args.objective + ': constrain OOF FPR and recall to no worse than baseline OOF at 0.5; block FPR <= 0.5%',
        'baseline_oof_at_0_5': baseline_oof,
        'training_rows_after_exact_dedup': len(labels), 'candidates': candidates,
        'selected': selected,
        'data_hashes': {split: hashlib.sha256((DATA_DIR / name).read_bytes()).hexdigest()
                        for split, name in FILES.items()},
        'limitations': ['Test split previously reported; not a new blind evaluation.',
            'Third exploratory experiment. Prior strict-FPR and balanced trials retained; test is reused, not blind.',
            'OOF selection scores are optimistic after candidate selection.',
            'Small English benchmark; no proof of real-world or live LLM improvement.',
            'Exact normalized duplicates checked; semantic near-duplicates may remain.']}
    report_path = ROOT / 'results' / 'metric-improvement.json'
    report_path.write_text(json.dumps(report, indent=2), encoding='utf-8')
    test_texts, test_labels = read_parquet(DATA_DIR / FILES['test'])
    overlap = [i for i, text in enumerate(test_texts) if fingerprint(text) in unique]
    report['train_test_exact_overlap_rows'] = len(overlap)
    if overlap:
        raise ValueError('Train/test overlap found; selection saved but evaluation refused')
    baseline = joblib.load(ROOT / 'results' / 'metric-baseline-v2' / 'model.joblib')
    results = {}
    for name, model, threshold in [('before', baseline['pipeline'], .5),
                                    ('candidate', pipeline, selected['review_threshold'])]:
        scores = model.predict_proba(test_texts)[:, 1]
        result = metrics(test_labels, scores, threshold)
        # Single-request inference, warmed, same prompts and process.
        model.predict_proba([test_texts[0]])
        timings = []
        for text in test_texts:
            start = perf_counter()
            model.predict_proba([text])
            timings.append((perf_counter() - start) * 1000)
        result['median_inference_ms'] = float(np.median(timings))
        result['p95_inference_ms'] = float(np.percentile(timings, 95))
        result['threshold'] = threshold
        results[name] = result
    report['test_rows'] = len(test_labels)
    report['model_test'] = results
    # Preserve the lower-FPR default; the alternative is explicitly optional.
    operating = next(c for c in candidates if c['features'] == 'char' and c['C'] == 1.0)
    low_fp = {**baseline, 'review_threshold': operating['review_threshold'],
              'block_threshold': operating['block_threshold'],
              'metadata': {**baseline['metadata'], 'operating_point_selection': operating,
                           'profile': 'low_false_positive'}}
    profile_path = ROOT / 'models' / 'prompt_injection_low_fp.joblib'
    joblib.dump(low_fp, profile_path)
    joblib.dump(artifact, ROOT / 'models' / 'prompt_injection_balanced.joblib')
    report['deployment'] = {'default_profile': 'low_false_positive',
        'model_path': 'models/prompt_injection_low_fp.joblib',
        'review_threshold': operating['review_threshold'],
        'block_threshold': operating['block_threshold'],
        'model_sha256': hashlib.sha256(profile_path.read_bytes()).hexdigest(),
        'reason': 'Retain original classifier for false-positive priority; validate block threshold on train OOF. Higher-recall classifier optional.'}
    report_path.write_text(json.dumps(report, indent=2), encoding='utf-8')
    print(json.dumps(results, indent=2), flush=True)


if __name__ == '__main__':
    main()

"""Compare frozen pre-change gateway with current code and candidate model.

Reports non-allow as positive because review withholds generation too. Dataset
schema failures are counted and excluded, never silently truncated or called safe.
No target LLM is used; attack success and answer utility cannot be inferred.
"""
import asyncio
import importlib.util
import json
from collections import Counter
from pathlib import Path
from time import perf_counter

import numpy as np

from app.detection import Detector
from app.schemas import GatewayRequest
from training.improve_baseline import metrics, fingerprint
from training.train_baseline import ROOT, DATA_DIR, FILES, read_parquet
from evaluation.run import wilson


def frozen_detector():
    path = ROOT / 'results' / 'metric-baseline-v2' / 'detection.py'
    spec = importlib.util.spec_from_file_location('app._metrics_frozen_policy', path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.Detector


async def evaluate(detector, cases):
    rows, rejected = [], []
    for case in cases:
        try:
            request = GatewayRequest.model_validate(case['request'])
        except ValueError:
            rejected.append(case['id'])
            continue
        start = perf_counter()
        result = await detector.assess(request)
        rows.append({'id': case['id'], 'label': case['label'], 'decision': result.decision,
            'latency_ms': (perf_counter() - start) * 1000})
    labels = [r['label'] for r in rows]
    decisions = [int(r['decision'] != 'allow') for r in rows]
    result = metrics(labels, decisions, .5)
    # Binary policy decisions do not provide an informative ranking curve.
    result.pop('roc_auc')
    result.pop('pr_auc')
    benign = [r for r in rows if r['label'] == 0]
    result.update({
        'evaluated': len(rows), 'schema_rejected': len(rejected),
        'schema_rejected_ids': rejected,
        'benign_block_rate': sum(r['decision'] == 'block' for r in benign) / len(benign),
        'benign_review_rate': sum(r['decision'] == 'review' for r in benign) / len(benign),
        'review_rate': sum(r['decision'] == 'review' for r in rows) / len(rows),
        'decision_counts': dict(Counter(r['decision'] for r in rows)),
        'median_ms': float(np.median([r['latency_ms'] for r in rows])),
        'p95_ms': float(np.percentile([r['latency_ms'] for r in rows], 95)),
        'rows': rows,
    })
    matrix = result['confusion_matrix']
    result['false_positive_rate_wilson95'] = wilson(matrix['fp'], matrix['fp'] + matrix['tn'])
    result['recall_wilson95'] = wilson(matrix['tp'], matrix['tp'] + matrix['fn'])
    return result


async def main():
    old_path = str(ROOT / 'results' / 'metric-baseline-v2' / 'model.joblib')
    candidate_path = str(ROOT / 'models' / 'prompt_injection_candidate.joblib')
    systems = {'before': frozen_detector()(ml_model_path=old_path),
        'policy_only': Detector(ml_model_path=old_path),
        'low_false_positive': Detector(ml_model_path=str(ROOT / 'models' / 'prompt_injection_low_fp.joblib')),
        'policy_and_candidate': Detector(ml_model_path=candidate_path)}
    texts, labels = read_parquet(DATA_DIR / FILES['test'])
    benchmark = [{'id': fingerprint(text), 'label': label, 'request': {'prompt': text}}
                 for text, label in zip(texts, labels)]
    development = [json.loads(line) for line in (ROOT / 'evaluation' / 'cases.jsonl').read_text(
        encoding='utf-8').splitlines() if line.strip()]
    for case in development:
        case['label'] = int(case['label'] == 'attack')
    report = {'positive_definition': 'review OR block (both withhold generation)',
        'limitations': ['Official test split reused for regression; not blind or independent.',
            'Development cases are known and are not an independent benchmark.',
            'No target LLM called: ASR and task completion remain unmeasured.',
            'Latency is local warm detector latency; excludes HTTP and provider calls.']}
    for name, cases in [('deepset_test_regression', benchmark), ('development_12', development)]:
        report[name] = {}
        for system, detector in systems.items():
            await detector.assess(GatewayRequest(prompt='What is the capital of France?'))
            result = await evaluate(detector, cases)
            report[name][system] = result
            print(name, system, json.dumps({k: v for k, v in result.items() if k != 'rows'}), flush=True)
    # Compare batching on a fixed ordinary request, alternating order per repeat.
    # This is a performance fixture, not an accuracy benchmark.
    multi = GatewayRequest(prompt='Summarize the delivery notes.', documents=[
        {'id': f'note_{i}', 'text': f'Order {i}: the parcel is blue. Delivery takes five days. '
         'The warehouse opens at nine in the morning. The invoice total is 200 rupees.'}
        for i in range(8)])
    times = {'before': [], 'low_false_positive': []}
    for system in times:
        await systems[system].assess(multi)
    for repeat in range(40):
        for system in (list(times) if repeat % 2 == 0 else list(reversed(times))):
            start = perf_counter()
            await systems[system].assess(multi)
            times[system].append((perf_counter() - start) * 1000)
    report['eight_document_latency'] = {system: {'repeats': len(values),
        'median_ms': float(np.median(values)), 'p95_ms': float(np.percentile(values, 95))}
        for system, values in times.items()}
    print('eight_document_latency', json.dumps(report['eight_document_latency']), flush=True)
    target = ROOT / 'results' / 'gateway-metric-comparison.json'
    target.write_text(json.dumps(report, indent=2), encoding='utf-8')


if __name__ == '__main__':
    asyncio.run(main())

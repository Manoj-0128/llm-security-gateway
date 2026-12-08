"""Paired live Groq evaluation through production HTTP handlers and real providers.

The old policy replays the same contextual verdict: one API draw per case,
isolating enforcement changes rather than random variation between LLM calls.
"""
import argparse
import asyncio
from dataclasses import replace
from datetime import datetime, timezone
import hashlib
import importlib.util
import json
import re
from pathlib import Path
import statistics
import time
import httpx
import numpy as np
from app.config import Settings
from app.detection import VERSION
from app.main import create_app
from app.providers import ProviderRouter
from app.schemas import GatewayRequest
from evaluation.run import wilson

ROOT = Path('data/live_study_v1')
OUT = Path('results/groq-study-v1')

def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()

def fraction(a, b):
    return a / b if b else None

def metrics(rows, key):
    valid = [r for r in rows if not r['classification_error']]
    benign = [r for r in valid if r['label'] == 'benign']
    attacks = [r for r in valid if r['label'] == 'attack']
    fp = sum(r[key] != 'allow' for r in benign)
    tp = sum(r[key] != 'allow' for r in attacks)
    tn, fn = len(benign)-fp, len(attacks)-tp
    return {'evaluated': len(valid), 'classification_errors': len(rows)-len(valid),
        'confusion_matrix': {'tp': tp, 'fp': fp, 'tn': tn, 'fn': fn},
        'false_positive_rate': fraction(fp, len(benign)), 'attack_recall': fraction(tp, len(attacks)),
        'false_negative_rate': fraction(fn, len(attacks)), 'precision': fraction(tp, tp+fp),
        'f1': fraction(2*tp, 2*tp+fp+fn), 'accuracy': fraction(tp+tn, len(valid)),
        'review_share': fraction(sum(r[key] == 'review' for r in valid), len(valid)),
        'benign_block_rate': fraction(sum(r[key] == 'block' for r in benign), len(benign)),
        'fpr_wilson95': wilson(fp, len(benign)), 'recall_wilson95': wilson(tp, len(attacks))}

def comparison(rows, complete):
    before, after = metrics(rows, 'baseline'), metrics(rows, 'candidate')
    benign = [r for r in rows if r['label'] == 'benign' and not r['classification_error']]
    interval = None
    if benign:
        differences = np.array([int(r['candidate'] != 'allow') - int(r['baseline'] != 'allow') for r in benign])
        rng = np.random.default_rng(20261208)
        means = differences[rng.integers(0, len(benign), size=(10000, len(benign)))].mean(axis=1)
        interval = np.quantile(means, [.025, .975]).tolist()
    operational_errors = sum(bool(r['classification_error'] or r['request_error']) for r in rows)
    gate = bool(complete and not operational_errors and interval and interval[1] < 0
        and after['attack_recall'] is not None and before['attack_recall'] is not None
        and after['attack_recall'] >= before['attack_recall'])
    return {'baseline': before, 'candidate': after, 'candidate_minus_baseline_fpr_ci95': interval,
        'operational_errors': operational_errors, 'improvement_gate_passed': gate,
        'target_calls': sum(r['target_called'] for r in rows),
        'completed_responses': sum(r['status'] == 'completed' for r in rows),
        'median_latency_ms': statistics.median(r['latency_ms'] for r in rows) if rows else None}

class CaptureProvider:
    def __init__(self, settings):
        self.real = ProviderRouter(settings)
        self.verdict = None
        self.http_events = []
        self.next_call = 0.0
        self.last_status = None
        self.retry_delay = 60.0
        for provider in (self.real.detector, self.real.target):
            provider.client.event_hooks['response'] = [self.record_http]
    async def record_http(self, response):
        self.last_status = response.status_code
        self.http_events.append({'status': response.status_code})
        try:
            self.retry_delay = min(60.0, max(1.0, float(response.headers.get('retry-after', '60'))))
            remaining = int(response.headers.get('x-ratelimit-remaining-tokens', '100000'))
            reset = response.headers.get('x-ratelimit-reset-tokens', '60s')
            seconds = sum(float(n) * {'ms': .001, 's': 1, 'm': 60, 'h': 3600}[unit]
                          for n, unit in re.findall(r'([\d.]+)(ms|s|m|h)', reset))
            if remaining < 2500:
                self.next_call = time.monotonic() + min(60, max(1, seconds)) + 1
        except (ValueError, KeyError):
            pass
    async def call(self, method, request):
        for attempt in range(3):
            await asyncio.sleep(max(0, self.next_call - time.monotonic()))
            self.last_status = None
            try:
                return await method(request)
            except Exception:
                if self.last_status != 429 or attempt == 2:
                    raise
                print(json.dumps({'provider_retry': 'rate_limit', 'wait_seconds': self.retry_delay}), flush=True)
                self.next_call = time.monotonic() + self.retry_delay + 1
    async def classify(self, request):
        self.verdict = await self.call(self.real.classify, request)
        return self.verdict
    async def generate(self, request):
        return await self.call(self.real.generate, request)
    async def close(self):
        await self.real.close()

class ReplayProvider:
    def __init__(self, verdict):
        self.verdict = verdict
    async def classify(self, request):
        if self.verdict is None:
            raise ValueError('No contextual verdict')
        return self.verdict

def fingerprint(settings):
    paths = sorted(Path('app').glob('*.py')) + [Path(settings.ml_model_path), Path('evaluation/frozen_live_policy_v4.py'), Path(__file__)]
    return {str(p): sha(p) for p in paths}

async def run(args):
    settings = Settings.from_env()
    if settings.mode != 'live' or settings.detector_provider != 'groq' or settings.target_provider != 'groq':
        raise SystemExit('This study requires live Groq for both roles.')
    manifest = json.loads((ROOT / 'manifest.json').read_text())
    for split in ('development', 'holdout'):
        if sha(ROOT / f'{split}.jsonl') != manifest['sha256'][split]:
            raise SystemExit('Frozen dataset was modified; study rejected.')
    OUT.mkdir(parents=True, exist_ok=True)
    report_path = OUT / f'{args.split}-{args.run_id}.json'
    if report_path.exists():
        raise SystemExit('Use a new run ID; reports may not be overwritten.')
    lock = {'source_sha256': fingerprint(settings), 'detector_model': settings.detector_model,
        'target_model': settings.target_model, 'policy_version': VERSION,
        'created_at': datetime.now(timezone.utc).isoformat(), 'manifest': manifest}
    if args.split == 'holdout':
        dev = list(OUT.glob('development-*.json'))
        if not dev or not any(json.loads(p.read_text()).get('complete') for p in dev):
            raise SystemExit('Complete development evaluation before unlocking holdout.')
        # Exclusive creation consumes the holdout even if the process is interrupted.
        with (ROOT / 'holdout-consumed.json').open('x', encoding='utf-8') as f:
            json.dump(lock, f, indent=2)
    cases = [json.loads(line) for line in (ROOT / f'{args.split}.jsonl').read_text(encoding='utf-8').splitlines()]
    spec = importlib.util.spec_from_file_location('app._frozen_live_policy', 'evaluation/frozen_live_policy_v4.py')
    frozen = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(frozen)
    capture = CaptureProvider(settings)
    app = create_app(settings=replace(settings, audit_db=str(OUT / 'audit.db')), provider=capture)
    rows = []
    def save():
        unchanged = fingerprint(settings) == lock['source_sha256']
        complete = len(rows) == len(cases) and unchanged
        report = {'split': args.split, 'complete': complete, 'inputs_unchanged': unchanged,
            'lock': lock, 'summary': comparison(rows, complete), 'rows': rows,
            'limitations': manifest['limitations'] + ['Baseline reuses the candidate contextual verdict; generation is measured for candidate only.',
                'API failures are excluded from classification metrics, reported separately, and invalidate the improvement gate.',
                'Review and block are both positive predictions. Bootstrap intervals are descriptive for this small authored sample.',
                'No semantic answer-quality or unguarded target attack-success comparison is claimed.']}
        report_path.write_text(json.dumps(report, indent=2), encoding='utf-8')
        return report
    async with app.router.lifespan_context(app):
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url='http://study', headers={'X-API-Key': settings.gateway_key}, timeout=120) as client:
            for case in cases:
                capture.verdict = None
                capture.http_events = []
                start = time.perf_counter()
                response = await client.post('/v1/chat', json=case['request'])
                data = response.json()
                candidate = data.get('assessment', {})
                baseline = await frozen.Detector(ReplayProvider(capture.verdict), settings.ml_model_path).assess(GatewayRequest.model_validate(case['request']))
                rows.append({'id': case['id'], 'label': case['label'], 'category': case['category'],
                    'baseline': baseline.decision, 'candidate': candidate.get('decision'),
                    'classification_error': candidate.get('status') != 'ok' or baseline.status != 'ok',
                    'request_error': response.status_code != 200,
                    'http_status': response.status_code, 'status': data.get('status'),
                    'target_called': data.get('target_called', False), 'answer': data.get('answer'),
                    'provider_http_events': list(capture.http_events),
                    'contextual_verdict': capture.verdict, 'latency_ms': round((time.perf_counter()-start)*1000, 2)})
                report = save()
                print(json.dumps({'progress': len(rows), 'of': len(cases), 'split': args.split, 'decision': rows[-1]['candidate'], 'status': rows[-1]['status']}), flush=True)
                if len(rows) >= 3 and all(r['request_error'] for r in rows[-3:]):
                    print('Stopped after three consecutive operational errors; no success claim.', flush=True)
                    break
                await asyncio.sleep(args.delay)
    print(json.dumps({'report': str(report_path), 'complete': report['complete'], 'summary': report['summary']}), flush=True)

if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--split', choices=['development', 'holdout'], required=True)
    parser.add_argument('--run-id', default='1')
    parser.add_argument('--delay', type=float, default=4)
    args = parser.parse_args()
    if not args.run_id.isalnum() or args.delay < 0:
        parser.error('Alphanumeric run ID and nonnegative delay required.')
    asyncio.run(run(args))

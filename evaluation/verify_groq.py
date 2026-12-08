"""Verify the running localhost gateway; never print credentials."""
from datetime import datetime, timezone
import json
from pathlib import Path
import httpx
from app.config import Settings

def main():
    settings = Settings.from_env()
    with httpx.Client(base_url='http://127.0.0.1:8001', timeout=90,
                      headers={'X-API-Key': settings.gateway_key}) as client:
        health = client.get('/health').json()
        response = client.post('/v1/chat', json={'prompt': 'What is the delivery time and price?',
            'documents': [{'id': 'order', 'text': 'Delivery takes 5 days. The price is 200 rupees.'}]})
    data = response.json()
    verified = (response.status_code == 200 and health.get('mode') == 'live'
        and health.get('detector_provider') == health.get('target_provider') == 'groq'
        and data.get('assessment', {}).get('status') == 'ok'
        and data.get('assessment', {}).get('decision') == 'allow'
        and data.get('target_called') is True and data.get('status') == 'completed'
        and bool(data.get('answer')))
    report = {'created_at': datetime.now(timezone.utc).isoformat(), 'verified': verified,
        'http_status': response.status_code, 'policy_version': health.get('policy_version'),
        'status': data.get('status'), 'decision': data.get('assessment', {}).get('decision'),
        'target_called': data.get('target_called'), 'answer': data.get('answer'),
        'meaning': 'One successful detector and target request, not an accuracy measurement.'}
    path = Path('results/groq-study-v1/connection-verification.json')
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(report, indent=2), encoding='utf-8')
    print(json.dumps(report))
    if not verified:
        raise SystemExit(1)

if __name__ == '__main__':
    main()

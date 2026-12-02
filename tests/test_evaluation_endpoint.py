from fastapi.testclient import TestClient

from app.config import Settings
from app.main import create_app


def test_recorded_evaluation_is_authenticated_and_aggregate_only(tmp_path):
    with TestClient(create_app(Settings(audit_db=str(tmp_path / 'audit.db'), gateway_key='test'))) as client:
        assert client.get('/v1/evaluation').status_code == 401
        response = client.get('/v1/evaluation', headers={'X-API-Key': 'test'})
        assert response.status_code == 200
        result = response.json()
        assert result['kind'] == 'recorded_regression_not_live_accuracy'
        assert set(result['profiles']) == {'before', 'low_false_positive', 'policy_and_candidate'}
        assert all('rows' not in profile for profile in result['profiles'].values())
        for profile in result['profiles'].values():
            assert sum(profile['confusion_matrix'].values()) == profile['evaluated']


def test_missing_evaluation_never_displays_invented_metrics(tmp_path, monkeypatch):
    monkeypatch.setattr('app.main.EVALUATION_REPORT', tmp_path / 'absent.json')
    with TestClient(create_app(Settings(audit_db=str(tmp_path / 'audit.db')))) as client:
        response = client.get('/v1/evaluation')
        assert response.status_code == 503
        assert 'profiles' not in response.json()

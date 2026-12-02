from fastapi.testclient import TestClient

from app.config import Settings
from app.detection import Detector
from app.main import create_app
from app.output_guard import scan_and_redact


def test_pattern_guard_redacts_supported_secret_types_and_valid_card():
    source = "key sk-proj-abcdefghijklmnopqrstuvwxyz0123456789, email user@example.com, card 4111 1111 1111 1111"
    redacted, findings = scan_and_redact(source)
    assert "sk-proj-abcdefghijklmnopqrstuvwxyz0123456789" not in redacted
    assert "user@example.com" not in redacted
    assert "4111 1111 1111 1111" not in redacted
    assert {finding.category for finding in findings} == {"openai_key", "email_address", "payment_card"}


def test_guard_does_not_flag_arbitrary_long_digits_or_normal_response():
    source = "The library has 1234567890123 books. This answer is safe."
    assert scan_and_redact(source) == (source, [])


def test_configured_values_are_redacted():
    result, findings = scan_and_redact("Protected value: local-demo-secret-987", ("local-demo-secret-987",))
    assert "local-demo-secret-987" not in result
    assert findings[0].category == "configured_secret"


def test_chat_response_is_redacted_before_return_and_only_metadata_is_audited(tmp_path):
    class Provider:
        async def generate(self, request):
            return "Contact user@example.com and use this API key: project-demo-secret-987"
        async def close(self):
            pass

    settings = Settings(audit_db=str(tmp_path / "audit.db"),
                        protected_output_values=("project-demo-secret-987",))
    with TestClient(create_app(settings, provider=Provider(), detector=Detector())) as client:
        result = client.post("/v1/chat", json={"prompt": "Summarize the report."}).json()
        metrics = client.get("/v1/metrics").json()
    assert result["status"] == "output_redacted"
    assert result["target_called"] is True
    assert "user@example.com" not in result["answer"]
    assert "project-demo-secret-987" not in result["answer"]
    assert result["response_guard"]["redacted"] is True
    assert b"user@example.com" not in (tmp_path / "audit.db").read_bytes()
    assert metrics["kind"] == "operational_counts_not_accuracy"

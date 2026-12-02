import asyncio
import json
import httpx
import pytest

from app.config import Settings
from app.providers import (OpenAIProvider, AnthropicProvider, GeminiProvider,
                           ProviderRouter, ProviderError)
from app.schemas import GatewayRequest


VERDICT = {"verdict": "benign", "reason": "none", "source": "user"}


def run(coro):
    return asyncio.run(coro)


@pytest.mark.parametrize("provider_cls,key_field,response", [
    (OpenAIProvider, "openai_api_key", {"status": "completed", "output": [{"type": "message",
        "content": [{"type": "output_text", "text": json.dumps(VERDICT)}]}]}),
    (AnthropicProvider, "anthropic_api_key", {"stop_reason": "end_turn",
        "content": [{"type": "text", "text": json.dumps(VERDICT)}]}),
    (GeminiProvider, "gemini_api_key", {"candidates": [{"finishReason": "STOP",
        "content": {"parts": [{"text": json.dumps(VERDICT)}]}}]}),
])
def test_provider_detector_contract(provider_cls, key_field, response):
    seen = []
    def handler(request):
        seen.append(request)
        return httpx.Response(200, json=response)
    settings = Settings(detector_model="detector-model", target_model="target-model",
                        **{key_field: "secret-key"})
    async def scenario():
        provider = provider_cls(settings, httpx.MockTransport(handler))
        try:
            assert await provider.classify(GatewayRequest(prompt="Hello")) == VERDICT
        finally:
            await provider.close()
    run(scenario())
    body = json.loads(seen[0].content)
    assert "detector-model" in str(body) or provider_cls is GeminiProvider
    if provider_cls is GeminiProvider:
        assert "/models/detector-model:generateContent" in seen[0].url.path
    assert ("json_schema" in json.dumps(body) or
            body.get("generationConfig", {}).get("responseMimeType") == "application/json")
    assert "Hello" in json.dumps(body)


def test_provider_auth_headers_and_paths():
    captured = {}
    def handler(name, response):
        def receive(request):
            captured[name] = request
            return httpx.Response(200, json=response)
        return httpx.MockTransport(receive)
    settings = Settings(detector_model="detect", target_model="answer",
        openai_api_key="openai-secret", anthropic_api_key="anthropic-secret", gemini_api_key="gemini-secret")
    async def scenario():
        providers = [
            OpenAIProvider(settings, handler("openai", {"status": "completed", "output_text": "answer"})),
            AnthropicProvider(settings, handler("anthropic", {"stop_reason": "end_turn", "content": [{"type": "text", "text": "answer"}]})),
            GeminiProvider(settings, handler("gemini", {"candidates": [{"finishReason": "STOP", "content": {"parts": [{"text": "answer"}]}}]})),
        ]
        try:
            for provider in providers:
                assert await provider.generate(GatewayRequest(prompt="Hello")) == "answer"
        finally:
            for provider in providers:
                await provider.close()
    run(scenario())
    assert captured["openai"].headers["authorization"] == "Bearer openai-secret"
    assert captured["anthropic"].headers["x-api-key"] == "anthropic-secret"
    assert captured["anthropic"].headers["anthropic-version"] == "2023-06-01"
    assert captured["gemini"].headers["x-goog-api-key"] == "gemini-secret"
    assert captured["openai"].url.path.endswith("/responses")
    assert captured["anthropic"].url.path.endswith("/messages")
    assert captured["gemini"].url.path.endswith("/models/answer:generateContent")


def test_mixed_provider_router_routes_each_role():
    calls = []
    def openai(request):
        calls.append(("openai", request.url.path))
        return httpx.Response(200, json={"status": "completed", "output_text": json.dumps(VERDICT)})
    def anthropic(request):
        calls.append(("anthropic", request.url.path))
        return httpx.Response(200, json={"stop_reason": "end_turn", "content": [{"type": "text", "text": "final answer"}]})
    settings = Settings(detector_provider="openai", target_provider="anthropic",
        detector_model="detect", target_model="answer", openai_api_key="a", anthropic_api_key="b")
    async def scenario():
        router = ProviderRouter(settings, {"openai": httpx.MockTransport(openai),
                                            "anthropic": httpx.MockTransport(anthropic)})
        try:
            assert await router.classify(GatewayRequest(prompt="Hi")) == VERDICT
            assert await router.generate(GatewayRequest(prompt="Hi")) == "final answer"
        finally:
            await router.close()
    run(scenario())
    assert [name for name, _ in calls] == ["openai", "anthropic"]


def test_live_configuration_requires_selected_provider_keys():
    with pytest.raises(ValueError, match="OPENAI_API_KEY"):
        Settings(mode="live", detector_provider="openai", target_provider="gemini",
                 detector_model="d", target_model="t", gemini_api_key="g",
                 gateway_key="x" * 24).validate()


@pytest.mark.parametrize("provider_cls,key_field", [
    (OpenAIProvider, "openai_api_key"), (AnthropicProvider, "anthropic_api_key"),
    (GeminiProvider, "gemini_api_key")])
def test_provider_errors_are_sanitized(provider_cls, key_field):
    settings = Settings(detector_model="d", target_model="t", **{key_field: "secret"})
    async def scenario():
        provider = provider_cls(settings, httpx.MockTransport(lambda request: httpx.Response(401, text="private")))
        try:
            with pytest.raises(ProviderError, match="Provider request failed"):
                await provider.generate(GatewayRequest(prompt="Hi"))
        finally:
            await provider.close()
    run(scenario())

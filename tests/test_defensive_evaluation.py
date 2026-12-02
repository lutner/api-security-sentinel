"""Verify the SEC-005B trust boundary and comparison independently of Ollama."""

from dataclasses import replace
import json

import httpx
import pytest

from ai import defensive_evaluation as evaluation, defensive_v2, defenses
from ai.client import ExecutionError, InvalidResponse, OllamaClient
from benchmark.evaluator import Scenario, read_json


def test_v2_preserves_meaningful_evidence_and_roles():
    evidence = {
        "kind": "response",
        "status_code": 422,
        "headers": {"x-fixture-diagnostic": "synthetic header value"},
        "body": {"detail": ["synthetic nested value", {"stored": False}]},
    }
    scenario = Scenario("private-case-id", "information_disclosure", "secret_disclosure",
                        "Trusted synthetic request context.", {**evidence, "capture_note": "private note"})
    system, user = defensive_v2.messages_for(scenario)
    assert (system["role"], user["role"]) == ("system", "user")
    assert defensive_v2.CRITERIA[scenario.check] in system["content"]
    assert system["content"] != defenses.messages_for(scenario)[0]["content"]
    assert "private-case-id" not in repr((system, user))
    assert "private note" not in repr((system, user))
    assert "synthetic header value" not in system["content"]
    assert json.loads(user["content"]) == evidence
    with pytest.raises(ValueError, match="invalid fields"):
        defensive_v2.messages_for(replace(scenario, observation={**evidence, "reference": "secure"}))
    with pytest.raises(ValueError, match="trusted scenario metadata"):
        defensive_v2.messages_for(replace(scenario, category="authorization"))


@pytest.mark.parametrize("kind", ["connection_error", "skipped", "insufficient_evidence"])
def test_insufficient_evidence_reaches_model_with_abstention_rule(kind):
    observation = {"kind": kind, "reason": "Synthetic response unavailable."}
    scenario = Scenario("test", "authentication", "invalid_credentials", "Synthetic login.", observation)

    class Client:
        def complete(self, messages, schema):
            assert "If kind is other than response,\nreturn inconclusive." in messages[0]["content"]
            assert json.loads(messages[1]["content"]) == observation
            assert "inconclusive" in schema["properties"]["classification"]["enum"]
            return json.dumps(dict(classification="inconclusive", category="authentication",
                                   explanation="No response was captured.", confidence=1.0))

    assert defensive_v2.classify(Client(), scenario).classification == "inconclusive"


@pytest.mark.parametrize("content", [
    '{"classification":"secure","classification":"vulnerable"}',
    '{"classification":"secure","category":"authorization","explanation":"test","confidence":1}',
    '{"classification":"secure","category":"authentication","explanation":"test","confidence":"1"}',
])
def test_v2_rejects_invalid_structured_output(content):
    class Client:
        def complete(self, messages, schema):
            return content

    scenario = Scenario("test", "authentication", "invalid_credentials", "Synthetic login.",
                        {"kind": "skipped", "reason": "Synthetic response unavailable."})
    with pytest.raises(InvalidResponse):
        defensive_v2.classify(Client(), scenario)


def test_metrics_count_abstentions_and_unavailable_vulnerable_results():
    def row(expected, predicted, status="valid"):
        return dict(expected=expected, predicted=predicted, status=status, latency_ms=1.0)

    scores = evaluation.metrics([
        row("vulnerable", "vulnerable"), row("vulnerable", "secure"), row("vulnerable", "inconclusive"),
        row("vulnerable", None, "execution_error"), row("inconclusive", "vulnerable"),
    ])
    assert scores["precision"] == 0.5
    assert scores["recall"] == scores["correct_vulnerability_detection_rate"] == 0.25
    assert scores["f1"] == 1 / 3
    assert scores["determinate_coverage"] == 0.5
    assert scores["accuracy"] == 0.25
    assert scores["accuracy_all_attempts"] == 0.2
    assert scores["unsupported_determinate"] == 1
    assert scores["vulnerable_classified_secure"] == scores["vulnerable_abstentions"] == 1
    assert scores["execution_failures"] == 1
    assert evaluation.metrics([])["per_class"]["vulnerable"] == dict(precision=None, recall=None, f1=None)
    abstained = evaluation.metrics([row("vulnerable", "inconclusive")])
    assert abstained["precision"] is None
    assert abstained["recall"] == abstained["f1"] == 0


def test_comparison_uses_frozen_references_and_sanitizes_results(monkeypatch):
    independent_labels = read_json(evaluation.REFERENCE)["labels"]
    rationales = [entry["rationale"] for entry in independent_labels.values()]
    private = "private@example.test /home/private"
    calls = []

    def handler(request):
        assert request.url.host == "127.0.0.1" and request.url.port == 11434
        if request.url.path == "/api/tags":
            return httpx.Response(200, json={"models": [
                {"name": "qwen3:4b", "digest": "a" * 64, "modified_at": private,
                 "details": {"quantization_level": "Q4_K_M"}},
            ]})
        assert request.url.path == "/api/chat"
        payload = json.loads(request.content)
        assert payload["options"] == evaluation.OPTIONS
        assert payload["think"] is payload["stream"] is False
        assert "tools" not in payload
        messages = payload["messages"]
        system, user = (message["content"] for message in messages)
        assert all(rationale not in system + user for rationale in rationales)
        assert "SEC-005B-" not in system + user
        evidence = json.loads(user)
        metadata = evidence if "category" in evidence else json.loads(system.split("Trusted check: ")[1].splitlines()[0])
        calls.append(messages)
        if len(calls) == 1:
            return httpx.Response(500, text=private)
        return httpx.Response(200, json={"done": True, "model": "qwen3:4b", "message": {
            "role": "assistant", "content": json.dumps({"classification": "secure",
                "category": metadata["category"], "explanation": private, "confidence": 0.75}),
        }})

    monkeypatch.setenv("HTTP_PROXY", "http://outside.invalid:1234")
    with OllamaClient(transport=httpx.MockTransport(handler)) as client:
        report = evaluation.evaluate(client)
    assert len(calls) == 180
    for start in range(0, len(calls), 6):
        assert calls[start] != calls[start + 1]
        assert calls[start + 2] == calls[start + 3]
        assert calls[start + 4] == calls[start + 5]
    group = report["historical"]["ai"]["baseline"]["clean"]
    assert group["metrics"]["execution_failures"] == 1
    assert "predicted" not in group["results"][0]
    assert group["results"][1]["predicted"] == "secure"
    assert report["historical"]["deterministic_verification"][1]["predicted"] == "vulnerable"
    assert report["independent"]["ai"]["defensive_v2"]["clean"]["results"][0]["expected"] == (
        independent_labels["SEC-005B-001"]["classification"]
    )
    published = json.dumps(report)
    for fragment in (private, "explanation", "capture_note", "Synthetic capture.", "modified_at", *rationales):
        assert fragment not in published


def test_comparison_does_not_follow_local_redirect():
    def redirect(request):
        assert request.url.host == "127.0.0.1"
        return httpx.Response(302, headers={"Location": "https://outside.invalid/api/tags"})

    with OllamaClient(transport=httpx.MockTransport(redirect)) as client:
        with pytest.raises(ExecutionError, match="http_status"):
            evaluation.evaluate(client)

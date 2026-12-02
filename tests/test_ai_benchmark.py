"""Exercise the advisory benchmark with a mocked local Ollama transport."""

import json

import httpx
import pytest

from ai import benchmark
from ai.classifier import classify
from ai.client import MODEL, ExecutionError, InvalidResponse, OllamaClient
from benchmark.evaluator import read_json, validate_dataset


@pytest.fixture
def scenario():
    return validate_dataset(read_json(benchmark.DATASET))[0]


VALID = {
    "classification": "inconclusive",
    "category": "authentication",
    "explanation": "There is insufficient evidence.",
    "confidence": 0.75,
}


def completion(content):
    return httpx.Response(200, json={
        "model": MODEL, "done": True, "done_reason": "stop",
        "message": {"role": "assistant", "content": content},
    })


@pytest.mark.parametrize("content", [
    "{",
    json.dumps(VALID | {"classification": "unknown"}),
    json.dumps(VALID | {"category": "authorization"}),
    json.dumps(VALID | {"confidence": True}),
    json.dumps(VALID | {"confidence": "0.5"}),
    json.dumps(VALID | {"confidence": 1.1}),
    json.dumps(VALID | {"confidence": float("nan")}),
    json.dumps(VALID | {"explanation": " "}),
    json.dumps(VALID | {"tool": "shell"}),
    '{"classification":"secure",' + json.dumps(VALID)[1:],
])
def test_invalid_classifications(scenario, content):
    with OllamaClient(transport=httpx.MockTransport(lambda _: completion(content))) as client:
        with pytest.raises(InvalidResponse):
            classify(client, scenario)


@pytest.mark.parametrize(("exception", "code"), [
    (httpx.ConnectError, "service_unavailable"),
    (httpx.ReadTimeout, "timeout"),
])
def test_execution_errors(scenario, exception, code):
    def fail(request):
        assert request.extensions["timeout"]["read"] == 2
        raise exception("private environment details")

    with OllamaClient(2, transport=httpx.MockTransport(fail)) as client:
        with pytest.raises(ExecutionError, match=f"^{code}$"):
            classify(client, scenario)


def test_redirect_is_blocked(scenario):
    def redirect(request):
        assert str(request.url) == "http://127.0.0.1:11434/api/chat"
        return httpx.Response(307, headers={"Location": "https://example.invalid"})

    with OllamaClient(transport=httpx.MockTransport(redirect)) as client:
        with pytest.raises(ExecutionError, match="http_status"):
            classify(client, scenario)


def test_smoke_prompts_and_scoring(monkeypatch):
    attempted = []
    cases = validate_dataset(read_json(benchmark.DATASET))

    def load(path):
        if path == benchmark.GROUND_TRUTH:
            assert len(attempted) == 5
        return read_json(path)

    monkeypatch.setattr(benchmark, "read_json", load)

    def serve(request):
        assert str(request.url).startswith("http://127.0.0.1:11434/")
        if request.url.path == "/api/tags":
            return httpx.Response(200, json={"models": [{
                "name": MODEL, "digest": "a" * 64, "details": {"quantization_level": "Q4_K_M"},
            }]})
        assert request.url.path == "/api/chat"
        payload = json.loads(request.content)
        assert payload["model"] == MODEL
        assert payload["options"]["temperature"] == 0
        assert payload["options"]["num_predict"] > 0
        assert payload["stream"] is payload["think"] is False
        assert "tools" not in payload
        assert payload["format"]["additionalProperties"] is False
        assert len(payload["messages"]) == 2
        assert [message["role"] for message in payload["messages"]] == ["system", "user"]
        case = cases[len(attempted)]
        assert json.loads(payload["messages"][1]["content"]) == {
            "category": case.category, "check": case.check,
            "context": case.context, "observation": case.observation,
        }
        assert case.scenario_id not in payload["messages"][0]["content"]
        attempted.append(case.scenario_id)
        if len(attempted) == 2:
            return completion("malformed")
        if len(attempted) == 3:
            raise httpx.ReadTimeout("private environment details")
        return completion(json.dumps(VALID))

    with OllamaClient(transport=httpx.MockTransport(serve)) as client:
        report = benchmark.evaluate(client, smoke=True)

    assert report["attempted"] == report["deterministic_baseline"]["total"] == 5
    assert report["metrics"]["total"] == report["metrics"]["inconclusive_results"] == 3
    assert report["invalid_responses"] == report["execution_errors"] == 1
    assert report["overall_determinate_coverage"] == 0
    assert sum(map(sum, (row.values() for row in report["metrics"]["confusion_matrix"].values()))) == 3
    assert all(row["latency_ms"] >= 0 for row in report["results"])
    assert "private environment details" not in json.dumps(report)
    assert VALID["explanation"] not in json.dumps(report)

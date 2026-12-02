"""SEC-002 client and offline response contract tests."""

from dataclasses import asdict
import json
import logging

import httpx
import pytest

from engine.__main__ import check_health, main
from engine.checks import SECURITY_CONTRACTS, Status, evaluate_disclosure
from engine.client import LaboratoryClient, ORIGIN, ScopeError


def unexpected_request(_request):
    pytest.fail("A blocked request reached the transport")


@pytest.mark.parametrize("target", [
    "https://127.0.0.1:8000", "http://localhost:8000", "http://[::1]:8000",
    "http://127.0.0.1:8001", "http://example.test", "http://127.0.0.1:8000@other.test",
    "http://127.0.0.1:8000?query", "http://127.0.0.1:8000/#fragment",
    "http://127.0.0.1:8000/other", "http://127.1:8000", "//127.0.0.1:8000",
])
def test_configured_target_is_exact(target):
    with pytest.raises(ScopeError):
        LaboratoryClient(target, 5, transport=httpx.MockTransport(unexpected_request))


def test_destination_is_checked_after_request_construction(monkeypatch):
    monkeypatch.setattr("engine.client.HEALTH_PATH", "http://other.test/health")
    with LaboratoryClient(ORIGIN, 5, transport=httpx.MockTransport(unexpected_request)) as client:
        with pytest.raises(ScopeError):
            client.health()


@pytest.mark.parametrize("timeout", [0, -1, float("inf"), float("nan")])
def test_invalid_timeout_is_rejected(timeout):
    with pytest.raises(ValueError, match="Timeout"):
        LaboratoryClient(ORIGIN, timeout, transport=httpx.MockTransport(unexpected_request))


def test_environment_proxy_use_is_disabled(monkeypatch):
    monkeypatch.setenv("HTTP_PROXY", "http://proxy.test:8080")
    monkeypatch.setenv("ALL_PROXY", "http://proxy.test:8081")
    monkeypatch.delenv("NO_PROXY", raising=False)
    with LaboratoryClient(ORIGIN, 5) as client:
        assert client._client.trust_env is False
        assert client._client.follow_redirects is False


@pytest.mark.parametrize("location", ["http://other.test/health", f"{ORIGIN}/other"])
def test_redirect_is_never_followed(location):
    seen = []

    def respond(request):
        seen.append((request.method, str(request.url)))
        return httpx.Response(302, headers={"Location": location})

    with LaboratoryClient(ORIGIN, 3, transport=httpx.MockTransport(respond)) as client:
        result = check_health(client)
    assert seen == [("GET", f"{ORIGIN}/health")]
    assert result.status == Status.FAIL
    assert result.evidence["status_code"] == 302


@pytest.mark.parametrize(("error", "observed"), [
    (httpx.ConnectError, "HTTP transport failed"),
    (httpx.ReadTimeout, "HTTP request timed out"),
])
def test_transport_errors_are_sanitized(error, observed):
    def respond(request):
        assert request.extensions["timeout"] == dict.fromkeys(
            ("connect", "read", "write", "pool"), 2.5,
        )
        raise error("unexpected-secret", request=request)

    with LaboratoryClient(ORIGIN, 2.5, transport=httpx.MockTransport(respond)) as client:
        result = check_health(client)
    assert result.status == Status.ERROR
    assert result.observed == observed
    assert result.duration_ms >= 0
    assert "unexpected-secret" not in json.dumps(asdict(result))


@pytest.mark.parametrize(("body", "expected"), [
    (b'{"status":"ok"}', Status.PASS),
    (b'{"status":"ok","extra":"unexpected-secret"}', Status.FAIL),
    (b"unexpected-secret", Status.FAIL),
    (b" " * 4097, Status.FAIL),
])
def test_health_response_checks(body, expected):
    def respond(_request):
        return httpx.Response(200, stream=httpx.ByteStream(body))

    with LaboratoryClient(ORIGIN, 5, transport=httpx.MockTransport(respond)) as client:
        result = check_health(client)
    assert result.status == expected
    assert "unexpected-secret" not in json.dumps(asdict(result))


@pytest.mark.parametrize(("test_id", "code", "body", "challenge"), [
    ("002", 200, {"username": "alice", "role": "user"}, None),
    ("003", 401, {"detail": "Authentication failed"}, "Bearer"),
    ("004", 401, {"detail": "Authentication failed"}, "Bearer"),
    ("005", 401, {"detail": "Authentication failed"}, "Bearer"),
    ("006", 200, {"id": "00000000-0000-4000-8000-000000000001", "owner": "alice",
                  "title": "Synthetic document", "body": "Fixture content"}, None),
    ("007", 404, {"detail": "Document not found"}, None),
    ("008", 404, {"detail": "Document not found"}, None),
    ("009", 403, {"detail": "Administrator access required"}, None),
    ("010", 200, [{"username": "alice", "role": "user"}, {"username": "bob", "role": "user"},
                  {"username": "admin", "role": "admin"}], None),
    ("011", 422, {"detail": "Invalid request"}, None),
])
def test_offline_security_contracts(test_id, code, body, challenge):
    contract = next(item for item in SECURITY_CONTRACTS if item.test_id == f"SEC-002-{test_id}")
    assert contract.evaluate(code, body, challenge=challenge, duration_ms=0).status == Status.PASS
    assert contract.evaluate(500, body, challenge=challenge, duration_ms=0).status == Status.FAIL
    assert contract.evaluate(code, {}, challenge=challenge, duration_ms=0).status == Status.FAIL
    if challenge:
        assert contract.evaluate(code, body, duration_ms=0).status == Status.FAIL


@pytest.mark.parametrize("location", ["body", "header", "none", "missing markers"])
def test_disclosure_detection_never_serializes_secrets(location):
    password = b"fixture-password"
    token = b"fixture.header.signature"
    result = evaluate_disclosure(
        status_code=422, body={"detail": "Invalid request"},
        raw_body=password if location == "body" else b'{"detail":"Invalid request"}',
        headers=((b"x-fixture", token),) if location == "header" else (),
        markers=() if location == "missing markers" else (password, token),
        duration_ms=1,
    )
    expected = {"none": Status.PASS, "missing markers": Status.ERROR}.get(location, Status.FAIL)
    assert result.status == expected
    report_text = json.dumps(asdict(result))
    assert password.decode() not in report_text
    assert token.decode() not in report_text


@pytest.mark.parametrize(("outcome", "exit_code"), [("PASS", 0), ("FAIL", 1), ("ERROR", 1)])
def test_cli_writes_sanitized_reports(monkeypatch, tmp_path, caplog, outcome, exit_code):
    def respond(_request):
        if outcome == "ERROR":
            raise httpx.ConnectError("unexpected-secret")
        body = b'{"status":"ok"}' if outcome == "PASS" else b"unexpected-secret"
        return httpx.Response(
            200, stream=httpx.ByteStream(body),
            extensions={"reason_phrase": b"unexpected-secret"},
        )

    monkeypatch.setattr(
        "engine.__main__.LaboratoryClient",
        lambda target, timeout: LaboratoryClient(target, timeout, transport=httpx.MockTransport(respond)),
    )
    output = tmp_path / "report.json"
    with caplog.at_level(logging.DEBUG):
        assert main(["--target", ORIGIN, "--output", str(output)]) == exit_code
    raw_report = output.read_text()
    report = json.loads(raw_report)
    assert report["execution_mode"] == "live_health"
    assert report["target"] == ORIGIN
    assert report["summary"][outcome] == 1
    assert report["summary"]["SKIPPED"] == 11
    assert report["summary"]["total"] == 12
    assert len({result["test_id"] for result in report["results"]}) == 12
    assert report["results"][0]["status"] == outcome
    assert "unexpected-secret" not in raw_report
    assert "unexpected-secret" not in caplog.text


def test_cli_rejects_target_without_echoing_credentials(tmp_path, capsys):
    output = tmp_path / "report.json"
    with pytest.raises(SystemExit) as exc:
        main(["--target", "http://alice:unexpected-secret@other.test", "--output", str(output)])
    assert exc.value.code == 2
    assert not output.exists()
    assert "unexpected-secret" not in capsys.readouterr().err

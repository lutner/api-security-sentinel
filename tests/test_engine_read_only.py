"""Live read-only orchestration using a deterministic HTTP transport."""

import json
import logging

import httpx
import pytest

from engine.__main__ import main
from engine.client import LaboratoryClient, ORIGIN, ScopeError

PASSWORD = "synthetic-password-for-tests"
TOKEN = "fixture.header.signature"


@pytest.mark.parametrize(("scenario", "expected", "request_count"), [
    ("success", ("PASS", "PASS", "PASS"), 4),
    ("limited", ("ERROR", "SKIPPED", "SKIPPED"), 2),
    ("missing", ("ERROR", "SKIPPED", "SKIPPED"), 1),
    ("transport", ("ERROR", "SKIPPED", "SKIPPED"), 2),
    ("wrong identity", ("PASS", "FAIL", "SKIPPED"), 3),
    ("wrong owner", ("PASS", "PASS", "FAIL"), 4),
])
def test_read_only_report(monkeypatch, tmp_path, caplog, scenario, expected, request_count):
    calls = []

    def respond(request):
        calls.append((request.method, request.url.raw_path))
        assert request.url.host == "127.0.0.1"
        assert request.url.port == 8000
        match request.url.path:
            case "/health":
                code, body = 200, {"status": "ok"}
            case "/auth/login":
                assert json.loads(request.content) == {"username": "alice", "password": PASSWORD}
                assert "Authorization" not in request.headers
                if scenario == "transport":
                    raise httpx.ConnectError(PASSWORD)
                code = 429 if scenario == "limited" else 200
                body = {"access_token": TOKEN, "token_type": "bearer", "expires_in": 600}
            case "/users/me":
                assert request.headers["Authorization"] == f"Bearer {TOKEN}"
                code, body = 200, {"username": "bob" if scenario == "wrong identity" else "alice", "role": "user"}
            case "/documents":
                assert request.headers["Authorization"] == f"Bearer {TOKEN}"
                code, body = 200, [{
                    "id": "00000000-0000-4000-8000-000000000001",
                    "owner": "bob" if scenario == "wrong owner" else "alice",
                    "title": PASSWORD, "body": TOKEN,
                }]
            case _:
                pytest.fail("Unexpected route")
        return httpx.Response(code, stream=httpx.ByteStream(json.dumps(body).encode()),
                              extensions={"reason_phrase": PASSWORD.encode()})

    monkeypatch.delenv("SEC001_ALICE_PASSWORD", raising=False)
    if scenario != "missing":
        monkeypatch.setenv("SEC001_ALICE_PASSWORD", PASSWORD)
    monkeypatch.setattr(
        "engine.__main__.LaboratoryClient",
        lambda target, timeout: LaboratoryClient(target, timeout, transport=httpx.MockTransport(respond)),
    )
    output = tmp_path / "report.json"
    with caplog.at_level(logging.DEBUG):
        assert main(["--target", ORIGIN, "--read-only", "--output", str(output)]) == (scenario != "success")
    assert calls == [
        ("GET", b"/health"), ("POST", b"/auth/login"), ("GET", b"/users/me"),
        ("GET", b"/documents?limit=1"),
    ][:request_count]
    raw = output.read_text()
    report = json.loads(raw)
    assert report["execution_mode"] == "live_read_only"
    results = {result["test_id"]: result for result in report["results"]}
    assert tuple(results[f"SEC-002-{item}"]["status"] for item in ("013", "002", "014")) == expected
    assert len(results) == 14
    assert results["SEC-002-008"]["status"] == "SKIPPED"
    assert all(secret not in raw + caplog.text for secret in (PASSWORD, TOKEN))


@pytest.mark.parametrize(("method", "path"), [
    ("DELETE", "/documents"), ("POST", "/admin/users"), ("GET", "/documents?limit=50"),
])
def test_additional_routes_and_methods_are_rejected(method, path):
    def block(_request):
        pytest.fail("Out-of-scope request reached transport")

    with LaboratoryClient(ORIGIN, 5, transport=httpx.MockTransport(block)) as client:
        with pytest.raises(ScopeError):
            client._request(method, path)


@pytest.mark.parametrize(("scenario", "expected"), [
    ("success", ("PASS", "PASS")),
    ("missing", ("ERROR", "SKIPPED")),
    ("limited", ("ERROR", "SKIPPED")),
    ("transport", ("ERROR", "SKIPPED")),
    ("denied", ("PASS", "FAIL")),
    ("bad inventory", ("PASS", "FAIL")),
])
def test_authorized_admin_read(monkeypatch, tmp_path, caplog, scenario, expected):
    admin_password = "synthetic-administrator-password"
    admin_token = "admin.fixture.signature"
    admin_calls = []

    def respond(request):
        code = 200
        match request.url.path:
            case "/health":
                body = {"status": "ok"}
            case "/auth/login":
                credentials = json.loads(request.content)
                if credentials["username"] == "admin":
                    admin_calls.append(request.method)
                    assert credentials["password"] == admin_password
                    if scenario == "transport":
                        raise httpx.ConnectError(admin_password)
                    code = 429 if scenario == "limited" else 200
                    token = admin_token
                else:
                    token = TOKEN
                body = {"access_token": token, "token_type": "bearer", "expires_in": 600}
            case "/users/me":
                body = {"username": "alice", "role": "user"}
            case "/documents":
                body = [{"id": "00000000-0000-4000-8000-000000000001", "owner": "alice",
                         "title": "Synthetic", "body": "Fixture"}]
            case "/admin/users":
                admin_calls.append(request.method)
                assert str(request.url) == f"{ORIGIN}/admin/users"
                assert request.headers["Authorization"] == f"Bearer {admin_token}"
                code = 403 if scenario == "denied" else 200
                body = [
                    {"username": "alice", "role": "user"},
                    {"username": "bob", "role": "user"},
                    {"username": "admin", "role": "admin"},
                ]
                if scenario == "bad inventory":
                    body[0]["password"] = admin_password
            case _:
                pytest.fail("Unexpected route")
        return httpx.Response(code, stream=httpx.ByteStream(json.dumps(body).encode()),
                              extensions={"reason_phrase": admin_token.encode()})

    monkeypatch.setenv("SEC001_ALICE_PASSWORD", PASSWORD)
    monkeypatch.delenv("SEC001_ADMIN_PASSWORD", raising=False)
    if scenario != "missing":
        monkeypatch.setenv("SEC001_ADMIN_PASSWORD", admin_password)
    monkeypatch.setattr(
        "engine.__main__.LaboratoryClient",
        lambda target, timeout: LaboratoryClient(target, timeout, transport=httpx.MockTransport(respond)),
    )
    output = tmp_path / "report.json"
    with caplog.at_level(logging.DEBUG):
        assert main(["--target", ORIGIN, "--read-only", "--include-admin", "--output", str(output)]) == (
            0 if scenario == "success" else 1
        )
    raw = output.read_text()
    report = json.loads(raw)
    assert report["execution_mode"] == "live_read_only_with_admin"
    results = {result["test_id"]: result for result in report["results"]}
    assert len(report["results"]) == len(results) == 15
    assert tuple(results[key]["status"] for key in ("SEC-002-015", "SEC-002-010")) == expected
    assert results["SEC-002-009"]["status"] == "SKIPPED"
    assert admin_calls == (
        [] if scenario == "missing" else ["POST"] if expected[1] == "SKIPPED" else ["POST", "GET"]
    )
    assert all(secret not in raw + caplog.text for secret in (admin_password, admin_token, PASSWORD, TOKEN))

"""Live positive controls for the lab's synthetic accounts."""

from dataclasses import replace
import json
import re
from time import perf_counter
from uuid import UUID

import httpx

from .checks import AUTH, OBJECT_AUTH, SECURITY_CONTRACTS, Contract, Result, Status
from .client import LaboratoryClient, ScopeError

IDENTITY = SECURITY_CONTRACTS[0]
LOGIN = Contract("SEC-002-013", "Synthetic Alice login succeeds", AUTH, 200, None)
DOCUMENTS = Contract("SEC-002-014", "Alice can list an owned document", OBJECT_AUTH, 200, None)
REQUIRED_IDS = {IDENTITY.test_id, LOGIN.test_id, DOCUMENTS.test_id}
ADMIN_LOGIN = Contract("SEC-002-015", "Synthetic administrator login succeeds", AUTH, 200, None)
ADMIN_USERS = SECURITY_CONTRACTS[8]
ADMIN_REQUIRED_IDS = {ADMIN_LOGIN.test_id, ADMIN_USERS.test_id}
EXPECTED = {
    ADMIN_LOGIN.test_id: "HTTP 200 and a bearer token with the documented lifetime",
    LOGIN.test_id: "HTTP 200 and a bearer token with the documented lifetime",
    DOCUMENTS.test_id: "HTTP 200 and one well-formed Alice-owned document",
}


def record_result(contract, status, observed, started=None, evidence=None):
    duration = 0.0 if started is None else (perf_counter() - started) * 1000
    record = contract.result(status, observed, duration, evidence)
    return replace(record, expected=EXPECTED.get(contract.test_id, record.expected))

def observe(contract, request, assertion):
    started = perf_counter()
    try:
        code, raw = request()
    except httpx.TimeoutException:
        return record_result(contract, Status.ERROR, "HTTP request timed out", started), None
    except (httpx.RequestError, ScopeError):
        return record_result(contract, Status.ERROR, "HTTP request failed or was blocked by scope", started), None
    if code == 429 and contract in (LOGIN, ADMIN_LOGIN):
        return record_result(contract, Status.ERROR, "Login rate limited; no retry attempted",
                      started, {"status_code": code}), None
    try:
        body = json.loads(raw) if raw is not None else None
    except (ValueError, RecursionError):
        body = None
    passed = code == 200 and assertion(body)
    return record_result(contract, Status.PASS if passed else Status.FAIL,
                  "Response matched the contract" if passed else "Response differed from the contract",
                  started, {"status_code": code, "contract_matches": passed}), body if passed else None


def run_read_only(client: LaboratoryClient, password: str | None, health: Result) -> list[Result]:
    if health.status != Status.PASS or not password or not 16 <= len(password) <= 128:
        reason = "Health prerequisite failed" if health.status != Status.PASS else (
            "Synthetic Alice password is missing or outside the documented length range"
        )
        return [
            record_result(LOGIN, Status.ERROR, reason),
            record_result(IDENTITY, Status.SKIPPED, "Successful login required"),
            record_result(DOCUMENTS, Status.SKIPPED, "Successful login and identity verification required"),
        ]

    login, body = observe(LOGIN, lambda: client.login(password), valid_login)
    if body is None:
        return [login, record_result(IDENTITY, Status.SKIPPED, "Successful login required"),
                record_result(DOCUMENTS, Status.SKIPPED, "Successful login and identity verification required")]
    token = body["access_token"]
    identity, _ = observe(IDENTITY, lambda: client.identity(token), lambda value: value == IDENTITY.body)
    if identity.status != Status.PASS:
        return [login, identity, record_result(DOCUMENTS, Status.SKIPPED, "Alice identity verification required")]
    documents, _ = observe(DOCUMENTS, lambda: client.documents(token), valid_documents)
    return [login, identity, documents]


def run_admin_read(client: LaboratoryClient, password: str | None, health: Result) -> list[Result]:
    if health.status != Status.PASS:
        login = record_result(ADMIN_LOGIN, Status.ERROR, "Health prerequisite failed")
        body = None
    elif not password or not 16 <= len(password) <= 128:
        login = record_result(
            ADMIN_LOGIN, Status.ERROR, "Synthetic administrator password is missing or outside the documented length range",
        )
        body = None
    else:
        login, body = observe(ADMIN_LOGIN, lambda: client.login_admin(password), valid_login)

    if body is None:
        return [login, record_result(ADMIN_USERS, Status.SKIPPED, "Successful administrator login required")]
    inventory, _ = observe(
        ADMIN_USERS, lambda: client.admin_users(body["access_token"]), lambda value: value == ADMIN_USERS.body,
    )
    return [login, inventory]


def valid_login(body: object) -> bool:
    if not isinstance(body, dict) or set(body) != {"access_token", "token_type", "expires_in"}:
        return False
    token = body["access_token"]
    return (
        body["token_type"] == "bearer" and type(body["expires_in"]) is int and body["expires_in"] == 600
        and isinstance(token, str) and len(token) <= 2048
        and re.fullmatch(r"[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+", token) is not None
    )


def valid_documents(body: object) -> bool:
    if not isinstance(body, list) or len(body) != 1 or not isinstance(body[0], dict):
        return False
    document = body[0]
    if set(document) != {"id", "owner", "title", "body"} or document["owner"] != "alice":
        return False
    if not all(isinstance(document[field], str) for field in ("id", "title", "body")):
        return False
    try:
        UUID(document["id"])
    except ValueError:
        return False
    return True

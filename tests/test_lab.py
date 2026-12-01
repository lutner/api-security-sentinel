import base64
import secrets
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
from time import time
from uuid import UUID

import jwt
import pytest
from fastapi.testclient import TestClient

from lab.main import BODY_LIMIT, create_app, current_account, main
from lab.security import ACCOUNTS, AUDIENCE, ISSUER, TOKEN_LIFETIME
from lab.store import DOCUMENT_QUOTA

ALICE_DOCUMENT = f"/documents/{UUID(int=1)}"
BOB_DOCUMENT = f"/documents/{UUID(int=2)}"
MISSING_DOCUMENT = f"/documents/{UUID(int=3)}"


@pytest.fixture
def settings(monkeypatch):
    key = secrets.token_bytes(64)
    monkeypatch.setenv("SEC001_JWT_KEY", base64.b64encode(key).decode())
    passwords = {}
    for username, _, variable in ACCOUNTS:
        passwords[username] = secrets.token_urlsafe(24)
        monkeypatch.setenv(variable, passwords[username])
    return key, passwords


@pytest.fixture
def client(settings):
    with TestClient(create_app(), base_url="http://127.0.0.1") as session:
        yield session


def login(client, settings, username):
    response = client.post("/auth/login", json={"username": username, "password": settings[1][username]})
    assert response.status_code == 200
    assert response.headers["cache-control"] == "no-store"
    payload = response.json()
    assert payload["token_type"] == "bearer"
    assert payload["expires_in"] == TOKEN_LIFETIME
    return {"Authorization": f"Bearer {payload['access_token']}"}


@pytest.mark.parametrize(("username", "role"), [("alice", "user"), ("bob", "user"), ("admin", "admin")])
def test_successful_authentication(client, settings, username, role):
    response = client.get("/users/me", headers=login(client, settings, username))
    assert response.status_code == 200
    assert response.json() == {"username": username, "role": role}


def test_incorrect_password_and_unknown_user_are_indistinguishable(client):
    password = secrets.token_urlsafe(24)
    known, unknown = [
        client.post("/auth/login", json={"username": name, "password": password})
        for name in ("alice", "unknown")
    ]
    assert known.status_code == unknown.status_code == 401
    assert known.json() == unknown.json()
    assert known.headers["www-authenticate"] == unknown.headers["www-authenticate"] == "Bearer"


@pytest.mark.parametrize("kind", ["missing", "malformed", "bad_signature", "expired",
                                  "wrong_issuer", "wrong_audience", "missing_exp",
                                  "unknown_subject", "future_iat", "long_lifetime"])
def test_invalid_bearer_tokens(client, settings, kind):
    claims = access_claims()
    now = claims["iat"]
    key, _ = settings
    if kind == "bad_signature":
        key = secrets.token_bytes(32)
    elif kind == "expired":
        claims.update(iat=now - 100, exp=now - 1)
    elif kind == "wrong_issuer":
        claims["iss"] = "other"
    elif kind == "wrong_audience":
        claims["aud"] = "other"
    elif kind == "missing_exp":
        del claims["exp"]
    elif kind == "unknown_subject":
        claims["sub"] = "unknown"
    elif kind == "future_iat":
        claims.update(iat=now + 60, exp=now + 120)
    elif kind == "long_lifetime":
        claims["exp"] = now + TOKEN_LIFETIME + 1
    token = "invalid" if kind == "malformed" else jwt.encode(claims, key, algorithm="HS256")
    headers = {} if kind == "missing" else {"Authorization": f"Bearer {token}"}
    response = client.get("/users/me", headers=headers)
    assert response.status_code == 401
    assert response.headers["www-authenticate"] == "Bearer"


def access_claims():
    now = int(time())
    return {"sub": "alice", "iss": ISSUER, "aud": AUDIENCE, "iat": now, "exp": now + 60}


def signed_headers(key, claims, algorithm="HS256"):
    return {"Authorization": f"Bearer {jwt.encode(claims, key, algorithm=algorithm)}"}


def test_wrong_algorithm_with_same_key_and_claims(client, settings):
    key, _ = settings
    claims = access_claims()
    allowed = signed_headers(key, claims)
    wrong = signed_headers(key, claims, algorithm="HS384")
    assert jwt.decode(
        wrong["Authorization"].removeprefix("Bearer "),
        key, algorithms=["HS384"], issuer=ISSUER, audience=AUDIENCE,
    ) == claims
    assert client.get("/users/me", headers=allowed).status_code == 200
    response = client.get("/users/me", headers=wrong)
    assert response.status_code == 401
    assert response.headers["www-authenticate"] == "Bearer"


@pytest.mark.parametrize("claim", ["sub", "iss", "aud", "iat"])
def test_missing_required_claim(client, settings, claim):
    claims = access_claims()
    del claims[claim]
    response = client.get("/users/me", headers=signed_headers(settings[0], claims))
    assert response.status_code == 401
    assert response.json() == {"detail": "Authentication failed"}


@pytest.mark.parametrize("claim", ["iat", "exp"])
@pytest.mark.parametrize("invalid_type", ["numeric-string", "float", "boolean", "null", "object", "list"])
def test_invalid_timestamp_type(client, settings, claim, invalid_type):
    claims = access_claims()
    original = claims[claim]
    claims[claim] = {
        "numeric-string": str(original), "float": original + 0.5,
        "boolean": True, "null": None, "object": {}, "list": [],
    }[invalid_type]
    response = client.get("/users/me", headers=signed_headers(settings[0], claims))
    assert response.status_code == 401
    assert response.json() == {"detail": "Authentication failed"}


def test_oversized_signed_token(client, settings):
    key, _ = settings
    claims = access_claims()
    short = signed_headers(key, {**claims, "padding": "x"})
    large_claims = {**claims, "padding": "x" * 2048}
    oversized = signed_headers(key, large_claims)
    token = oversized["Authorization"].removeprefix("Bearer ")
    assert len(token) > 2048
    assert jwt.decode(token, key, algorithms=["HS256"], issuer=ISSUER, audience=AUDIENCE) == large_claims
    assert client.get("/users/me", headers=short).status_code == 200
    response = client.get("/users/me", headers=oversized)
    assert response.status_code == 401
    assert response.json() == {"detail": "Authentication failed"}


def test_token_role_claim_cannot_override_account_permissions(client, settings):
    claims = access_claims()
    alice = signed_headers(settings[0], {**claims, "role": "admin"})
    admin = signed_headers(settings[0], {**claims, "sub": "admin", "role": "user"})
    assert client.get("/users/me", headers=alice).json() == {"username": "alice", "role": "user"}
    assert client.get("/admin/users", headers=alice).status_code == 403
    assert client.get(BOB_DOCUMENT, headers=alice).status_code == 404
    assert client.get("/users/me", headers=admin).json() == {"username": "admin", "role": "admin"}
    assert client.get("/admin/users", headers=admin).status_code == 200


def test_owner_can_list_read_create_and_delete(client, settings):
    headers = login(client, settings, "alice")
    assert [doc["owner"] for doc in client.get("/documents", headers=headers).json()] == ["alice"]
    assert client.get(ALICE_DOCUMENT, headers=headers).status_code == 200
    created = client.post("/documents", headers=headers, json={"title": " Notes ", "body": "Synthetic"})
    assert created.status_code == 201
    assert created.json()["owner"] == "alice"
    assert created.json()["title"] == "Notes"
    path = created.headers["location"]
    assert client.get(path, headers=headers).json() == created.json()
    deleted = client.delete(path, headers=headers)
    assert deleted.status_code == 204
    assert deleted.content == b""
    assert client.get(path, headers=headers).status_code == 404


def test_cross_user_reads_and_deletes_are_denied(client, settings):
    alice = login(client, settings, "alice")
    bob = login(client, settings, "bob")
    for method in ("GET", "DELETE"):
        other = client.request(method, BOB_DOCUMENT, headers=alice)
        missing = client.request(method, MISSING_DOCUMENT, headers=alice)
        assert other.status_code == missing.status_code == 404
        assert other.json() == missing.json()
    assert client.delete(BOB_DOCUMENT).status_code == 401
    assert client.get(BOB_DOCUMENT, headers=bob).status_code == 200


def test_admin_inventory_and_document_permissions(client, settings):
    assert client.get("/admin/users").status_code == 401
    assert client.get("/admin/users", headers=login(client, settings, "alice")).status_code == 403
    admin = login(client, settings, "admin")
    response = client.get("/admin/users", headers=admin)
    assert response.status_code == 200
    assert sorted((user["username"], user["role"]) for user in response.json()) == [
        ("admin", "admin"), ("alice", "user"), ("bob", "user"),
    ]
    assert all(set(user) == {"username", "role"} for user in response.json())
    assert len(client.get("/documents", headers=admin).json()) == 2
    assert client.get(BOB_DOCUMENT, headers=admin).status_code == 200
    assert client.delete(BOB_DOCUMENT, headers=admin).status_code == 404


def test_unauthenticated_document_routes(client):
    for method, path in (("GET", "/documents"), ("GET", ALICE_DOCUMENT), ("DELETE", ALICE_DOCUMENT)):
        assert client.request(method, path).status_code == 401
    assert client.post("/documents", json={"title": "Valid", "body": ""}).status_code == 401


def create_quota_document(client, headers):
    return client.post("/documents", headers=headers, json={"title": "Quota test", "body": ""})


def test_document_quota_rejection_recovery_and_account_isolation(client, settings):
    alice = login(client, settings, "alice")
    bob = login(client, settings, "bob")
    # The seed document counts toward each regular user's quota.
    for _ in range(DOCUMENT_QUOTA - 1):
        created = create_quota_document(client, alice)
        assert created.status_code == 201
    rejected = create_quota_document(client, alice)
    assert rejected.status_code == 409
    assert rejected.json() == {"detail": "Document quota reached"}
    assert create_quota_document(client, bob).status_code == 201
    assert create_quota_document(client, alice).status_code == 409
    assert client.delete(created.headers["location"], headers=alice).status_code == 204
    assert create_quota_document(client, alice).status_code == 201
    assert create_quota_document(client, alice).status_code == 409


def test_concurrent_document_creation_respects_quota(client, settings):
    alice = login(client, settings, "alice")
    store = client.app.state.documents
    for _ in range(DOCUMENT_QUOTA - 2):
        assert store.create("alice", "Quota setup", "") is not None
    workers = 8
    start = Barrier(workers)

    def create_at_boundary(_):
        start.wait(timeout=10)
        return create_quota_document(client, alice).status_code

    with ThreadPoolExecutor(max_workers=workers) as executor:
        statuses = list(executor.map(create_at_boundary, range(workers)))
    assert sorted(statuses) == [201] + [409] * (workers - 1)
    assert len(store.list_visible("alice", False, 0, DOCUMENT_QUOTA + workers)) == DOCUMENT_QUOTA


@pytest.mark.parametrize("payload", [
    {"title": "   ", "body": ""},
    {"title": 123, "body": ""},
    {"title": "a" * 121, "body": ""},
    {"title": "Valid", "body": "a" * 10001},
    {"title": "Valid", "body": "", "owner": "bob"},
    {"title": "Valid", "body": "", "role": "admin"},
])
def test_invalid_document_input(client, settings, payload):
    response = client.post("/documents", headers=login(client, settings, "alice"), json=payload)
    assert response.status_code == 422
    assert response.json() == {"detail": "Invalid request"}


def test_validation_responses_and_request_size(client, settings):
    auth = login(client, settings, "alice")
    assert client.get("/documents/no-uuid", headers=auth).status_code == 422
    assert client.get("/documents?limit=51", headers=auth).status_code == 422
    assert client.post("/documents", headers=auth, content="plain").status_code == 415
    headers = {"Content-Type": "application/json"}
    response = client.post("/auth/login", headers=headers, content=(chunk for chunk in [b" " * BODY_LIMIT, b"x"]))
    assert response.status_code == 413
    response = client.post("/auth/login", headers=headers, content=b'{"password": "do-not-echo",')
    assert response.status_code == 422
    assert response.json() == {"detail": "Invalid request"}


def response_secrets(settings, auth):
    key, passwords = settings
    return (
        base64.b64encode(key).decode(),
        auth["Authorization"].removeprefix("Bearer "),
        *passwords.values(),
    )


def assert_response_omits(response, *values):
    for value in values:
        assert value not in response.text
        assert all(value not in header for header in response.headers.values())


def test_error_responses_do_not_echo_sensitive_inputs(client, settings):
    marker = secrets.token_urlsafe(24)
    auth = login(client, settings, "alice")
    signing_secret, *other_secrets = response_secrets(settings, auth)
    cases = [
        (client.post("/auth/login", json={"username": marker, "password": marker}),
         401, "Authentication failed"),
        (client.get("/users/me", headers={"Authorization": f"Bearer {marker}"}),
         401, "Authentication failed"),
        (client.post("/auth/login", json={"username": "alice", "password": settings[1]["alice"],
                                          "extra": signing_secret}),
         422, "Invalid request"),
        (client.post("/documents", headers=auth, json={"title": marker, "body": marker, "extra": marker}),
         422, "Invalid request"),
        (client.post("/documents", headers=auth, content=marker),
         415, "JSON required"),
        (client.get(f"/documents/{marker}", headers=auth),
         422, "Invalid request"),
    ]
    for response, code, detail in cases:
        assert response.status_code == code
        assert response.json() == {"detail": detail}
        assert_response_omits(response, marker, signing_secret, *other_secrets)


def test_authenticated_errors_do_not_disclose_credentials(client, settings):
    auth = login(client, settings, "alice")
    values = response_secrets(settings, auth)
    for method, path, status, detail in (
        ("GET", "/admin/users", 403, "Administrator access required"),
        ("GET", BOB_DOCUMENT, 404, "Document not found"),
        ("PUT", "/documents", 405, "Method Not Allowed"),
    ):
        response = client.request(method, path, headers=auth)
        assert response.status_code == status
        assert response.json() == {"detail": detail}
        assert_response_omits(response, *values)


def test_unhandled_error_response_is_generic(settings):
    app = create_app()

    def raise_sensitive_error():
        raise RuntimeError(" ".join(values))

    app.dependency_overrides[current_account] = raise_sensitive_error
    with TestClient(app, raise_server_exceptions=False, base_url="http://127.0.0.1") as session:
        auth = login(session, settings, "alice")
        values = response_secrets(settings, auth)
        response = session.get("/users/me", headers=auth)
    assert response.status_code == 500
    assert response.text == "Internal Server Error"
    assert_response_omits(response, *values)


def test_login_rate_limit(client, monkeypatch):
    now = client.app.state.last_login_check
    monkeypatch.setattr("lab.main.monotonic", lambda: now)
    payload = {"username": "alice", "password": secrets.token_urlsafe(24)}
    for _ in range(5):
        assert client.post("/auth/login", json=payload).status_code == 401
    response = client.post("/auth/login", json=payload)
    assert response.status_code == 429
    assert response.headers["retry-after"] == "5"
    now += 5
    assert client.post("/auth/login", json=payload).status_code == 401


def test_password_hash_parameters(client):
    from argon2 import Type, extract_parameters

    hashes = list(client.app.state.security._hashes.values())
    assert len(hashes) == 3
    assert len({value.split("$")[4] for value in hashes}) == 3
    for value in hashes:
        parameters = extract_parameters(value)
        assert parameters.type == Type.ID
        assert (parameters.memory_cost, parameters.time_cost, parameters.parallelism) == (65536, 3, 4)


def test_missing_secret_fails_startup(settings, monkeypatch):
    monkeypatch.delenv("SEC001_JWT_KEY")
    with pytest.raises(RuntimeError, match="SEC001_JWT_KEY"):
        with TestClient(create_app()):
            pytest.fail("Startup unexpectedly succeeded")


def test_health_host_and_route_inventory(client):
    assert client.get("/health").json() == {"status": "ok"}
    assert client.get("/health", headers={"Host": "example.invalid"}).status_code == 400
    for path in ("/docs", "/docs/oauth2-redirect", "/redoc", "/openapi.json"):
        assert client.get(path).status_code == 404
    assert {(route.path, method) for route in client.app.routes for method in route.methods} == {
        ("/health", "GET"), ("/auth/login", "POST"), ("/users/me", "GET"),
        ("/documents", "GET"), ("/documents", "POST"),
        ("/documents/{id}", "GET"), ("/documents/{id}", "DELETE"), ("/admin/users", "GET"),
    }


def test_launcher_options(monkeypatch):
    def assert_loopback(app, **options):
        assert options["host"] == "127.0.0.1"
        assert options["port"] == 8000
        assert options["workers"] == 1
        assert options["proxy_headers"] is False
        assert options["access_log"] is False

    monkeypatch.setattr("uvicorn.run", assert_loopback)
    main()

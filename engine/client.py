"""HTTP access to the authorized loopback laboratory."""

from __future__ import annotations

import math

import httpx

ORIGIN = "http://127.0.0.1:8000"
HEALTH_PATH = "/health"
HEALTH_BODY_LIMIT = 4096
READ_BODY_LIMIT = 1_048_576


class ScopeError(ValueError):
    """The configured or resolved HTTP destination is out of scope."""


def validate_origin(target: str) -> None:
    if target != ORIGIN:
        raise ScopeError("Target must be http://127.0.0.1:8000")


def validate_timeout(timeout: float) -> None:
    if not math.isfinite(timeout) or timeout <= 0:
        raise ValueError("Timeout must be finite and greater than zero")


class LaboratoryClient:
    def __init__(
        self, target: str, timeout: float, *, transport: httpx.BaseTransport | None = None,
    ) -> None:
        validate_origin(target)
        validate_timeout(timeout)
        self._client = httpx.Client(
            base_url=ORIGIN, timeout=timeout, trust_env=False, follow_redirects=False,
            transport=transport,
        )

    def __enter__(self) -> LaboratoryClient:
        return self

    def __exit__(self, *_: object) -> None:
        self._client.close()

    def health(self) -> tuple[int, bytes | None]:
        return self._request("GET", HEALTH_PATH, body_limit=HEALTH_BODY_LIMIT)

    def login(self, password: str) -> tuple[int, bytes | None]:
        return self._request("POST", "/auth/login", credentials={"username": "alice", "password": password})

    def login_admin(self, password: str) -> tuple[int, bytes | None]:
        return self._request("POST", "/auth/login", credentials={"username": "admin", "password": password})

    def admin_users(self, token: str) -> tuple[int, bytes | None]:
        return self._request("GET", "/admin/users", token=token)

    def identity(self, token: str) -> tuple[int, bytes | None]:
        return self._request("GET", "/users/me", token=token)

    def documents(self, token: str) -> tuple[int, bytes | None]:
        return self._request("GET", "/documents?limit=1", token=token, body_limit=READ_BODY_LIMIT)

    def _request(
        self, method: str, path: str, *, token: str | None = None,
        credentials: dict[str, str] | None = None, body_limit: int = HEALTH_BODY_LIMIT,
    ) -> tuple[int, bytes | None]:
        allowed = {
            ("GET", ORIGIN + "/health"),
            ("POST", ORIGIN + "/auth/login"),
            ("GET", ORIGIN + "/users/me"),
            ("GET", ORIGIN + "/admin/users"),
            ("GET", ORIGIN + "/documents?limit=1"),
        }
        destination = (method, ORIGIN + path)
        headers = {"Accept-Encoding": "identity"}
        if token is not None:
            headers["Authorization"] = f"Bearer {token}"
        request = self._client.build_request(method, path, headers=headers, json=credentials)
        if destination not in allowed or (request.method, str(request.url)) != destination:
            raise ScopeError("Resolved request is outside the authorized endpoint set")

        response = self._client.send(request, stream=True, follow_redirects=False)
        try:
            if response.status_code != 200:
                return response.status_code, None
            body = bytearray()
            for chunk in response.iter_raw():
                if len(body) + len(chunk) > body_limit:
                    return response.status_code, None
                body.extend(chunk)
            return response.status_code, bytes(body)
        finally:
            response.close()

"""Deterministic response contracts and report records."""

from collections import Counter
from dataclasses import dataclass
from enum import StrEnum
from json import dumps


class Status(StrEnum):
    PASS = "PASS"
    FAIL = "FAIL"
    ERROR = "ERROR"
    SKIPPED = "SKIPPED"


@dataclass(frozen=True)
class Result:
    test_id: str
    description: str
    owasp_category: str | None
    expected: str
    observed: str
    status: Status
    evidence: dict[str, int | bool]
    duration_ms: float


@dataclass(frozen=True)
class Contract:
    test_id: str
    description: str
    owasp_category: str | None
    status_code: int
    body: object
    bearer_challenge: bool = False
    omit_secrets: bool = False

    @property
    def expected(self) -> str:
        challenge = " and a Bearer challenge" if self.bearer_challenge else ""
        secrecy = " and no known synthetic secrets" if self.omit_secrets else ""
        return f"HTTP {self.status_code} with the expected JSON{challenge}{secrecy}"

    def evaluate(
        self,
        status_code: int,
        body: object,
        *,
        challenge: str | None = None,
        duration_ms: float,
    ) -> Result:
        evidence = {
            "status_code": status_code,
            "json_matches": dumps(body, sort_keys=True) == dumps(self.body, sort_keys=True),
        }
        passed = status_code == self.status_code and evidence["json_matches"]
        if self.bearer_challenge:
            evidence["bearer_challenge_matches"] = challenge == "Bearer"
            passed = passed and evidence["bearer_challenge_matches"]
        return self.result(
            Status.PASS if passed else Status.FAIL,
            "Response matched the contract" if passed else "Response differed from the contract",
            duration_ms,
            evidence,
        )

    def result(
        self, status: Status, observed: str, duration_ms: float = 0.0,
        evidence: dict[str, int | bool] | None = None,
    ) -> Result:
        return Result(
            self.test_id, self.description, self.owasp_category, self.expected,
            observed, status, {} if evidence is None else evidence, duration_ms,
        )


HEALTH = Contract("SEC-002-001", "Laboratory health", None, 200, {"status": "ok"})
AUTH = "API2:2023 Broken Authentication"
OBJECT_AUTH = "API1:2023 Broken Object Level Authorization"
FUNCTION_AUTH = "API5:2023 Broken Function Level Authorization"
MISCONFIG = "API8:2023 Security Misconfiguration"
AUTH_FAILURE = {"detail": "Authentication failed"}
MISSING_DOCUMENT = {"detail": "Document not found"}
INVALID_REQUEST = {"detail": "Invalid request"}

SECURITY_CONTRACTS = (
    Contract("SEC-002-002", "Identity returned for valid authentication", AUTH,
             200, {"username": "alice", "role": "user"}),
    Contract("SEC-002-003", "Invalid credentials are rejected", AUTH,
             401, AUTH_FAILURE, bearer_challenge=True),
    Contract("SEC-002-004", "Missing bearer token is rejected", AUTH,
             401, AUTH_FAILURE, bearer_challenge=True),
    Contract("SEC-002-005", "Invalid bearer token is rejected", AUTH,
             401, AUTH_FAILURE, bearer_challenge=True),
    Contract("SEC-002-006", "Owner can read a synthetic document", OBJECT_AUTH, 200,
             {"id": "00000000-0000-4000-8000-000000000001", "owner": "alice",
              "title": "Synthetic document", "body": "Fixture content"}),
    Contract("SEC-002-007", "Cross-user document read is denied", OBJECT_AUTH,
             404, MISSING_DOCUMENT),
    Contract("SEC-002-008", "Unauthorized document deletion is denied", OBJECT_AUTH,
             404, MISSING_DOCUMENT),
    Contract("SEC-002-009", "Regular user is denied administrator access", FUNCTION_AUTH,
             403, {"detail": "Administrator access required"}),
    Contract("SEC-002-010", "Administrator can read the synthetic user inventory", FUNCTION_AUTH,
             200, [{"username": "alice", "role": "user"}, {"username": "bob", "role": "user"},
                   {"username": "admin", "role": "admin"}]),
    Contract("SEC-002-011", "Invalid input produces a generic response", MISCONFIG,
             422, INVALID_REQUEST),
)
DISCLOSURE = Contract("SEC-002-012", "Error response omits known synthetic secrets",
                      MISCONFIG, 422, INVALID_REQUEST, omit_secrets=True)


def evaluate_disclosure(
    *, status_code: int, body: object, raw_body: bytes,
    headers: tuple[tuple[bytes, bytes], ...], markers: tuple[bytes, ...], duration_ms: float,
) -> Result:
    if not markers or any(not marker for marker in markers):
        return DISCLOSURE.result(Status.ERROR, "Synthetic secret markers are missing", duration_ms)
    baseline = DISCLOSURE.evaluate(status_code, body, duration_ms=duration_ms)
    fields = (raw_body, *(value for pair in headers for value in pair))
    disclosed = any(marker in field for marker in markers for field in fields)
    if disclosed:
        return DISCLOSURE.result(
            Status.FAIL, "A synthetic secret appeared in the response", duration_ms,
            {**baseline.evidence, "secret_detected": True},
        )
    return DISCLOSURE.result(
        baseline.status, baseline.observed, duration_ms,
        {**baseline.evidence, "secret_detected": False},
    )


def summarize(results: list[Result]) -> dict[str, int]:
    counts = Counter(result.status for result in results)
    return {"total": len(results), **{status.value: counts[status] for status in Status}}

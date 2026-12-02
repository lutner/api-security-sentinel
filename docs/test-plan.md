# SEC-001 and SEC-001B test plan

Run `.venv/bin/python -m pytest -q` from the repository root after installing the approved dependencies. The suite uses FastAPI's in-process test client and provisions fresh random fixture credentials. Tests operate on synthetic state and do not send requests to external targets.

| Test area | Assertions |
|---|---|
| Login and hashing | All identities can authenticate, failed authentication is generic, the limiter exhausts and refills, and stored hashes use Argon2id with the configured parameters and distinct salts. |
| JWT validation | Missing bearer credentials and malformed, invalidly signed, expired, wrong-issuer, wrong-audience, unknown-subject, and invalid-lifetime tokens receive 401. Omitted subject, issuer, audience, issuance time, and expiration are rejected. Both timestamps reject numeric strings, floats, booleans, nulls, objects, and lists. |
| JWT algorithm and size | A valid HS256 token succeeds and a valid HS384 token with identical claims and key bytes receives 401. A valid oversized HS256 token receives 401 while the shorter control token succeeds. |
| Document access | Owners can list, read, create, and delete. Cross-user reads and deletions give the same response as a missing document and denied deletions leave it available to the owner. |
| Document quota | Creation succeeds up to the quota, including the seed document. The next creation receives 409, another account can still create, and deletion frees one slot. Eight synchronized API callers contend for one remaining slot and the store ends at the quota. |
| Administrator access | Anonymous and regular users are denied. Administrators can view the user inventory and read across owners. Deletion remains owner-only. An unexpected role claim cannot promote a regular user or demote an administrator. |
| Request validation | Invalid JSON, IDs, pagination, excessive fields or lengths, unsupported media type, and oversized bodies are rejected. |
| Error responses | Authentication, validation, media type, access denial, hidden document, and unsupported method errors omit fixture passwords, an issued bearer token, and the encoded signing key from bodies and response headers. A validation request supplies the fixture password and encoded key as input. A test-only exception containing the fixture credentials produces a generic 500 and omits the credentials from the response. |
| Runtime | Missing secret fails startup. Tests assert allowed hosts, the exact route inventory, disabled Swagger UI and OAuth redirect, ReDoc and OpenAPI endpoints, and the supported launcher's bind and proxy configuration. |

The launcher unit test intercepts the Uvicorn call to inspect its options. The in-process suite does not inspect a live socket, audit server logs, or benchmark load. The concurrency test exercises the quota invariant with a bounded burst.

## SEC-002

Run `.venv/bin/python -m pytest -q tests/test_engine.py` for scope enforcement, HTTP behavior, reporting, and offline response contract checks.

| Test area | Assertions |
|---|---|
| Scope | Reject other origins, ports, schemes, host spellings, and URL components. A substituted absolute request URL is rejected before transport. |
| HTTP | Disable environment proxies and redirect following. Check timeout configuration, response body limits, and error handling. |
| Offline contracts | Compare status, JSON shape and values, and the Bearer challenge where applicable. Each contract has matching and mismatched synthetic responses. |
| Disclosure | Detect known synthetic secret markers in response bodies and headers. Verify evidence, reports, and CLI logs omit secret material. |
| CLI and reporting | Verify status counts, stable unique IDs, correct exit codes, and `SKIPPED` results for offline cases during live runs. |

The full suite also executes the original SEC-001 tests. The CLI smoke test uses a running laboratory and real loopback HTTP. See the [implementation notes](sec-002-implementation.md) for reproduction commands and coverage limitations.

`tests/test_engine_read_only.py` covers the optional live read-only flow with
a deterministic HTTP transport. It checks request sequence and count, credential
and token handling, early exit on throttling or transport errors, wrong-identity
and wrong-owner responses, and rejection of other methods and routes. The
read-only smoke test runs the same CLI against the isolated loopback lab. The
denial, validation, and disclosure contracts remain covered by offline fixtures.

The administrator extension tests successful access, a missing password,
rate limiting, transport failure, refused access, and an unexpected inventory
field. They check that the administrator endpoint receives the administrator
token, that prerequisite failures prevent the inventory request, and that
logs and reports omit secret material. The live example uses only authorized
reads. The negative authentication and authorization cases use offline fixtures.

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

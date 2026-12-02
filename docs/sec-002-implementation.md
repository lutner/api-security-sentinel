# SEC-002 implementation

## Architecture and design decisions

The independent Python engine uses HTTPX for a single live health request. It does not import the FastAPI application or its authentication, authorization, or storage modules. Offline tests supply synthetic response fixtures to the same result model and assertion logic used by the CLI.

The CLI writes a versioned JSON report. Each result includes a unique test ID, description, relevant OWASP API Security category where applicable, expected and observed behavior, status, sanitized evidence, and elapsed milliseconds. The summary counts `PASS`, `FAIL`, `ERROR`, and `SKIPPED` results. A timeout or connection failure produces `ERROR` and exit code 1.

## Implemented functionality

- Live health verifies HTTP 200 and the expected health JSON.
- Offline contracts cover valid and invalid authentication, missing and invalid bearer tokens, authorized document reads, denied cross-user reads and deletions, administrator restrictions, invalid input, and disclosure of known synthetic secrets.
- The example report was generated against the running laboratory. It records one health PASS and eleven offline cases marked SKIPPED.

## Files

| Path | Change |
|---|---|
| `engine/client.py` | Added the scoped HTTPX client and timeout validation. |
| `engine/checks.py` | Added deterministic response checks, result records, and summary counts. |
| `engine/__main__.py` | Added the command-line entry point and JSON reporting. |
| `tests/test_engine.py` | Added client, CLI, scope, redaction, and offline contract tests. |
| `reports/sec-002-example.json` | Added the real loopback smoke-test report. |
| `README.md`, `docs/architecture.md`, `docs/test-plan.md` | Documented SEC-002 operation, design, and verification. |
| `docs/sec-002-implementation.md` | Recorded implementation details and verification results. |

## Security controls

- The CLI requires the literal origin `http://127.0.0.1:8000`. The client checks the complete resolved health URL before sending. Fixture inputs have no access to the request path or target settings.
- HTTPX disables redirects and environment-derived proxies. The client requests an uncompressed response and limits the health body it processes to 4 KiB.
- The live request carries no credentials. Reports use fixed messages, numeric HTTP status codes, and boolean assertions. The CLI suppresses HTTPX diagnostics during the live request because server-controlled reason phrases could contain sensitive data.
- The health request does not consume any login attempts. The laboratory, its login limiter, and all existing security controls were left intact.

## Run locally

From the repository root, use the existing virtual environment. Generate synthetic credentials and start the laboratory in Bash or Zsh.

```sh
export SEC001_JWT_KEY="$(.venv/bin/python -c 'import base64, secrets; print(base64.b64encode(secrets.token_bytes(32)).decode())')"
for account in ALICE BOB ADMIN; do
  export "SEC001_${account}_PASSWORD=$(.venv/bin/python -c 'import secrets; print(secrets.token_urlsafe(24))')"
done
.venv/bin/python -m lab.main
```

In a second shell at the repository root, run the engine and test suite.

```sh
.venv/bin/python -m engine --target http://127.0.0.1:8000 --timeout 5 --output reports/sec-002.json
.venv/bin/python -m pytest -q
```

## Verification

- Full suite passed all 97 tests in 11.62 seconds, including the 54 existing lab regression tests and 43 new engine tests. The suite emitted one Starlette TestClient deprecation warning.
- Engine suite in isolation passed all 43 tests.
- The loopback smoke test returned exit code 0 even with proxy environment variables set. The example report contains sanitized status and assertion evidence.

## Known limitations and unresolved risks

- Live coverage is limited to health and reachability. Authentication, authorization, validation, and disclosure cases use synthetic fixtures. Live regressions on those endpoints can coexist with a passing health report. The existing in-process suite exercises the application controls directly.
- A different process listening on the authorized port could return the same health response. The health check assumes the laboratory owns that port.
- The offline disclosure evaluator searches for supplied byte markers. Encoded, transformed, or unknown secrets fall outside its detection coverage.
- HTTPX applies the timeout to individual transport operations. It is not a total assessment deadline.

## SEC-002B follow-up

Inspection confirmed that the original CLI sent only `GET /health`. The
optional `--read-only` mode adds three live positive controls. It gets Alice's
synthetic password from `SEC001_ALICE_PASSWORD`, checks for a successful login
and the documented bearer-token response, verifies Alice's identity, then
validates that the first listed document belongs to Alice. The token stays in
process and is reused for both GET requests. Missing prerequisites are reported
as `ERROR` or `SKIPPED` with a reason, and either status on a required check
produces a nonzero exit. The original health mode and offline tests remain
available.

`engine/read_only.py` implements the sequence. `engine/client.py` validates
the resolved method and URL against an exact allowlist, and `engine/__main__.py`
labels the report `live_read_only`. `tests/test_engine_read_only.py` verifies
scope, report evidence, credential protection, request count, and failure
handling. The README, architecture, and test plan cover both modes.

Start the lab using the earlier commands and make the same synthetic
`SEC001_ALICE_PASSWORD` available to the engine process.

```sh
.venv/bin/python -m engine --target http://127.0.0.1:8000 --timeout 5 --read-only --output reports/sec-002b.json
.venv/bin/python -m pytest -q
```

### Scope and remaining limitations

- The run sends at most four requests, including one login attempt. A rate
  limit response ends the sequence without retrying. HTTPX timeouts apply per
  operation, and each processed response body is capped. There is no single
  wall-clock deadline across the sequence.
- The assessment uses the lab's existing synthetic Alice data. It performs no
  document writes, so there are no created documents to clean up. A lab with an
  empty Alice document inventory fails the owned-document check.
- Ten cases remain offline and are reported as `SKIPPED` in read-only mode.
  Live invalid authentication, missing and invalid tokens, cross-user access
  and deletion denial, administrator access checks, input validation, and
  disclosure checks remain outside this implementation. A passing read-only
  report leaves those controls unverified over live HTTP.

### Follow-up verification

- The complete suite passed all 106 tests in 11.67 seconds, including the
  previous 97 and nine new tests. The Starlette TestClient deprecation warning
  remains.
- The CLI ran against a fresh FastAPI lab on `127.0.0.1:8000` and exited 0.
  Health, login, identity, and the owned document listing passed. The report
  contains four `PASS`, ten `SKIPPED`, zero `FAIL`, and zero `ERROR` results.
  The lab shut down after the run. [Live read-only example](../reports/sec-002b-read-only-example.json)

## SEC-002C authorized administrator check

The read-only mode now supports `--include-admin`. The client allows
`GET /admin/users` at the exact loopback origin. The runner obtains the
synthetic administrator password through `SEC001_ADMIN_PASSWORD`, checks that
login succeeds, and uses the returned token to verify the documented user
inventory. The report stores the status and assertion outcome without the
inventory or token. Missing credentials, a failed health check, or a throttled
or failed login prevent the inventory request. A required failure or skipped
check produces a nonzero exit.

`engine/client.py`, `engine/read_only.py`, and `engine/__main__.py` implement
the administrator read. Six new tests in `tests/test_engine_read_only.py`
exercise the flow, failure handling, and credential protection. Existing
health and read-only modes remain available.

Start the lab using the earlier commands and supply the matching synthetic
Alice and administrator passwords in the assessment shell.

```sh
.venv/bin/python -m engine --target http://127.0.0.1:8000 --read-only --include-admin --output reports/sec-002c.json
.venv/bin/python -m pytest -q
```

The run sends at most six requests and makes at most two login attempts.
No document state changes are performed. The missing-token, invalid-token,
incorrect-login, regular-user administrator denial, and cross-user document
denial cases were not exercised over live HTTP. They remain covered by
offline fixtures and appear as `SKIPPED` in the live report. This is a partial
assessment of authorized paths.

### SEC-002C verification

- The full suite passed all 112 tests in 11.79 seconds, with one Starlette
  TestClient deprecation warning.
- The CLI exited 0 against a fresh isolated lab. Six checks passed, including
  administrator login and the administrator inventory read. Nine checks were
  skipped, with zero failures or errors. [Live read-only example](../reports/sec-002c-read-only-example.json)

## SEC-002D live authentication enforcement

Implementation is blocked by the security boundary on creating automated live
probes that could reproduce authentication bypass behavior. Both requested
cases would send an unauthorized request to a protected endpoint and test
whether the running service grants access. The boundary applies to the isolated
loopback laboratory as well.

The missing-token and invalid-token response assertions remain in the offline
suite. Their live report entries remain `SKIPPED`. No new live request, test,
or assessment report was added for SEC-002D. The last verified full-suite
result remains the SEC-002C run of 112 passing tests.

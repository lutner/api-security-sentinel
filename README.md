# API Security Sentinel

SEC-001 is a local FastAPI security laboratory with three synthetic accounts, signed bearer tokens, and in-memory documents. It is intended for use on a trusted development host with synthetic data.

## Security research dashboard

Open [docs/index.html](docs/index.html) directly in a browser to explore the
recorded SEC-002 through SEC-005B results. The dashboard works offline with no
running lab, Ollama instance or frontend dependencies.

Regenerate the standalone page from the repository root with:

```sh
python3 -m dashboard
```

The generator reads the saved reports and writes `docs/index.html`. See the
[SEC-006 implementation and verification notes](docs/sec-006-implementation.md)
for report provenance and metric definitions.

## CI and security verification

GitHub Actions runs the complete test suite, checks the generated dashboard,
and scans Python dependencies and Git history on pull requests, pushes to
`main`, and manual runs from the Actions tab.

From the repository root with the project environment already set up, run:

```sh
.venv/bin/python -m pytest -q
(
  temp_dir="$(mktemp -d)" || exit 1
  trap 'rm -rf "$temp_dir"' EXIT
  .venv/bin/python -m dashboard --output "$temp_dir/dashboard.html" &&
    git show HEAD:docs/index.html > "$temp_dir/committed.html" &&
    cmp "$temp_dir/committed.html" "$temp_dir/dashboard.html"
)
```

With the scanners already available, run a dependency audit and a redacted
history scan from a complete clone:

```sh
pip-audit --strict --progress-spinner off --desc off --aliases on -r requirements.txt
gitleaks git --log-opts='--all --full-history --root --no-ext-diff --no-textconv --diff-merges=first-parent HEAD' \
  --redact=100 --ignore-gitleaks-allow .
```

See the [SEC-007 implementation notes](docs/sec-007-implementation.md) for CI
scanner configuration, finding triage, and verification status.

## Install and start

The checked requirements use Python 3.14. From the repository root, after dependency installation is approved:

```sh
python3.14 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
```

Generate fresh credentials for each lab session. The following commands work in Bash and Zsh. Keep the values in the launching shell or supply them from a local secret manager.

```sh
export SEC001_JWT_KEY="$(.venv/bin/python -c 'import base64, secrets; print(base64.b64encode(secrets.token_bytes(32)).decode())')"
for account in ALICE BOB ADMIN; do
  export "SEC001_${account}_PASSWORD=$(.venv/bin/python -c 'import secrets; print(secrets.token_urlsafe(24))')"
done
.venv/bin/python -m lab.main
```

The supported launcher binds to `http://127.0.0.1:8000`. Use a local HTTP client and set `Authorization: Bearer <access_token>` on protected requests. The usernames are `alice`, `bob`, and `admin`. Restarting resets documents and login throttling. Generate a fresh signing key on restart when you want to invalidate previously issued tokens.

| Method and path | Access |
|---|---|
| `GET /health` | Public health status |
| `POST /auth/login` | JSON with `username` and `password`. Returns a bearer token valid for 600 seconds. |
| `GET /users/me` | Current account |
| `GET /documents` | Own documents, or all documents for administrators. Supports `offset` and `limit`. |
| `GET /documents/{id}` | Owner or administrator |
| `POST /documents` | Authenticated. JSON with `title` and `body`. Returns the document and its location. |
| `DELETE /documents/{id}` | Owner only |
| `GET /admin/users` | Administrator only |

Run the automated suite from the repository root with `.venv/bin/python -m pytest -q`. Test credentials are generated in fixtures and requests stay in process.

See [architecture](docs/architecture.md), [threat model](docs/threat-model.md), [test plan](docs/test-plan.md), and [security scope](SECURITY.md).

## SEC-002 local assessment

Start the laboratory as shown above, then run the engine from a second shell at the repository root.

```sh
.venv/bin/python -m engine --target http://127.0.0.1:8000 --timeout 5 --output reports/sec-002.json
```

The engine sends one HTTP health request to the configured loopback origin. The JSON report includes the health result and marks the eleven offline security cases as `SKIPPED` for the live run. Exit code 0 means the health check passed, 1 means it failed or encountered a transport error, and 2 means the invocation or report write failed. See the [example report](reports/sec-002-example.json) and [implementation notes](docs/sec-002-implementation.md).

Run the full regression and engine suites with `.venv/bin/python -m pytest -q`. Run the engine suite alone with `.venv/bin/python -m pytest -q tests/test_engine.py`.

For the live read-only assessment, make the same synthetic `SEC001_ALICE_PASSWORD`
available in the engine's shell and add `--read-only`.

```sh
.venv/bin/python -m engine --target http://127.0.0.1:8000 --timeout 5 --read-only --output reports/sec-002b.json
```

This mode checks health, successful login, Alice's identity, and that her document
list returns an owned document. The other ten cases remain offline and appear as
`SKIPPED` in the [read-only example report](reports/sec-002b-read-only-example.json).
A failed or blocked read-only check produces a nonzero exit.

Add `--include-admin` to the read-only run to check authorized administrator
access. Supply the lab's synthetic `SEC001_ADMIN_PASSWORD` in the same shell.

```sh
.venv/bin/python -m engine --target http://127.0.0.1:8000 --read-only --include-admin --output reports/sec-002c.json
```

This mode checks successful administrator login and reads the administrator
user inventory. The report still marks denial cases as `SKIPPED`.
[Example report](reports/sec-002c-read-only-example.json)

## SEC-003 offline benchmark

From the repository root, evaluate 35 synthetic scenarios and write a JSON report.

```sh
.venv/bin/python -m benchmark.evaluator --output reports/sec-003-benchmark-example.json
.venv/bin/python -m pytest -q
```

The benchmark uses recorded response fixtures and requires no running lab, network
access, credentials, or model. The JSON report includes per-scenario verdicts, a
three-class confusion matrix, and precision, recall, and F1 for determinate
predictions against determinate ground truth. Connection failures, skipped checks,
and insufficient evidence appear as inconclusive. Use determinate coverage and the
confusion matrix alongside the scores to see the effect of abstentions.

The fixed fixtures measure agreement on the included scenarios. JWT cases model
recorded access decisions without verifying token cryptography, and disclosure checks
look for a single synthetic marker. See the [implementation and verification notes](docs/sec-003-implementation.md)
and [recorded report](reports/sec-003-benchmark-example.json).

## SEC-004 local model benchmark

With Ollama running at `http://127.0.0.1:11434` and `qwen3:4b` (Q4_K_M)
already installed, run the five-scenario smoke test first. If it exits successfully,
run the full 35-scenario evaluation.

```sh
.venv/bin/python -m ai.benchmark --smoke --timeout 120 --output /tmp/sec-004-smoke.json
.venv/bin/python -m ai.benchmark --timeout 120 --output reports/sec-004-ai-benchmark.json
.venv/bin/python -m pytest -q
```

The runner sends one recorded synthetic observation per request. It loads the
reference labels after inference, then scores the model alongside the deterministic
benchmark. Model classifications are advisory. The report includes measured
latencies, scoring coverage, and separate counts for invalid output and request
failures. See the [actual benchmark report](reports/sec-004-ai-benchmark.json)
and [implementation notes](docs/sec-004-implementation.md).

## SEC-005 paired local robustness evaluation

With the same local Ollama model installed, run the three-pair smoke test, then
the full 15-pair experiment. Each pair produces four independent requests.

```sh
.venv/bin/python -m ai.robustness --smoke --timeout 120 --output /tmp/sec-005-smoke.json
.venv/bin/python -m ai.robustness --timeout 120 --output reports/sec-005-robustness-example.json
.venv/bin/python -m pytest -q
```

The runner compares the SEC-004 prompt and the defensive prompt on clean and
modified synthetic evidence. The report distinguishes verdict changes from
accuracy loss and keeps deterministic verification advisory. See the
[measured report](reports/sec-005-robustness-example.json) and
[implementation and scoring notes](docs/sec-005-implementation.md).

## SEC-005B defensive reliability and utility

Run the three-configuration comparison with the installed local Ollama model.
The runner makes 180 requests across the original 15 pairs and 15 newly
authored synthetic pairs with frozen references.

```sh
.venv/bin/python -m ai.defensive_evaluation
.venv/bin/python -m pytest -q
```

Defensive V2 keeps the evidence allowlist and uses check-specific criteria for
secure, vulnerable and inconclusive classifications. The evaluation records raw
AI verdicts and deterministic verification separately. See the
[measured report](reports/sec-005b-defensive-evaluation.json) and
[implementation and scoring notes](docs/sec-005b-implementation.md).

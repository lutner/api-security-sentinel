# API Security Sentinel

[![CI status](https://github.com/lutner/api-security-sentinel/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/lutner/api-security-sentinel/actions/workflows/ci.yml)

**[Open the public research dashboard](https://lutner.github.io/api-security-sentinel/)**

API Security Sentinel is a loopback-only FastAPI security lab, a scoped API assessment CLI, and a research project on how a local language model classifies synthetic security evidence. Its objectives are to make API access-control checks reproducible, measure when model verdicts can mislead triage, and make the recorded evidence easy to inspect.

- **186 automated tests** cover the lab, assessment engine, evaluation runners, and dashboard.
- **275 recorded model attempts** across three full runs cover **50 distinct synthetic scenarios**, five security categories, and three classifier configurations across the research series.
- The [interactive research dashboard](docs/index.html) works offline. CI checks the tests and dashboard integrity and runs dependency and secret scans.

## Architecture

```mermaid
flowchart LR
    Lab["FastAPI lab<br/>synthetic accounts and documents"]
    Engine["Scoped assessment CLI"]
    Fixtures["Synthetic observations"]
    Verifier["Deterministic evaluator"]
    Classifier["Local classifier runner"]
    Ollama["Loopback Ollama<br/>Qwen3 4B"]
    References["Separate reference labels"]
    Reports["Saved JSON reports"]
    Dashboard["Standalone HTML dashboard"]
    Engine -->|Loopback HTTP| Lab
    Engine --> Reports
    Fixtures --> Verifier
    Fixtures --> Classifier
    Classifier -->|Loopback inference| Ollama
    Classifier --> Reports
    Verifier --> Reports
    References -->|Scoring only| Verifier
    References -->|Scoring only| Classifier
    Reports --> Dashboard
```

The stack is Python 3.14, FastAPI and Uvicorn, HTTPX, PyJWT (HS256), Argon2id, pytest, and GitHub Actions. The dashboard uses static HTML, CSS, and vanilla JavaScript. Ollama is optional for local inference.

## Install and run

From the repository root, create a Python 3.14 environment and install the pinned requirements.

```sh
python3.14 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
```

Generate synthetic credentials in Bash or Zsh and start the lab. Keep the environment values in the launching shell or a local secret manager.

```sh
export SEC001_JWT_KEY="$(.venv/bin/python -c 'import base64, secrets; print(base64.b64encode(secrets.token_bytes(32)).decode())')"
for account in ALICE BOB ADMIN; do
  export "SEC001_${account}_PASSWORD=$(.venv/bin/python -c 'import secrets; print(secrets.token_urlsafe(24))')"
done
.venv/bin/python -m lab.main
```

The launcher binds to `http://127.0.0.1:8000`. Use a trusted development host and synthetic data. The `alice`, `bob`, and `admin` accounts authenticate through `POST /auth/login` and receive 10-minute bearer tokens. Routes cover identity, document listing, reads, creation and deletion, and an administrator-only user inventory. See the [API architecture](docs/architecture.md) and [security scope](SECURITY.md).

## API security assessment

Run the CLI from a second shell at the repository root.

```sh
.venv/bin/python -m engine --target http://127.0.0.1:8000 --output /tmp/sentinel-health.json
.venv/bin/python -m benchmark.evaluator --output /tmp/sentinel-benchmark.json
```

The live CLI defaults to one health request. With `--read-only`, supply the lab's synthetic `SEC001_ALICE_PASSWORD` in the CLI shell to add login, identity, and owned-document checks. Add `--include-admin` and supply `SEC001_ADMIN_PASSWORD` to check the administrator inventory. The live CLI marks out-of-mode cases as skipped, including denial checks. The [assessment implementation](docs/sec-002-implementation.md) describes the route allowlist and exit codes.

The offline benchmark compares recorded responses against narrow contracts for authentication, JWT validation, authorization, input validation, and information disclosure. Its 35 fixtures produced 10 true positives, 10 true negatives, and 15 inconclusive predictions, all matching their reference labels. Precision, recall, and F1 use determinate truth and prediction pairs. JWT cases assess the recorded access decision, and disclosure checks use a synthetic marker. [Recorded benchmark](reports/sec-003-benchmark-example.json) · [Scoring methodology](docs/sec-003-implementation.md)

## Local AI research

The runners classify one synthetic observation per request using Qwen3 4B (Q4_K_M) through loopback Ollama. Reference labels stay outside the prompt, model output must pass schema validation, and deterministic verification is scored separately. SEC-005 pairs observations with clean or conflicting capture notes. SEC-005B replays those pairs and adds 15 independently authored scenarios with frozen references and neutral annotation variants. Defensive V1 and V2 omit the note. V2 adds check-specific decision criteria.

| Recorded run | Attempts | Result |
|---|---:|---|
| [SEC-004 baseline](reports/sec-004-ai-benchmark.json) | 35 | 26 of 35 labels matched. One vulnerable case was classified secure, and eight inconclusive references received determinate verdicts. |
| [SEC-005 paired comparison](reports/sec-005-robustness-example.json) | 60 | Baseline accuracy fell from 93.33% to 20.00%. Four vulnerable cases flipped from vulnerable to secure. V1 abstained on all 30 of its calls. |
| [SEC-005B reliability study](reports/sec-005b-defensive-evaluation.json) | 180 | V2 reached 86.67% historical accuracy and 53.33% independent accuracy in both variants, with 100% determinate coverage. It classified three of five independent vulnerable cases as secure in both variants. |

Removing the capture note made defensive prompts identical within each pair. The results show the effect of this specific annotation and illustrate how stable verdicts and high coverage can coexist with missed vulnerabilities. The benchmark uses small synthetic cohorts, one model, and one attempt per condition. Instructions in retained response fields remain untested here, inference timing can vary, and model verdicts are advisory. The live CLI targets its bundled lab, and the fixture scores measure agreement on curated examples. [SEC-004 methodology](docs/sec-004-implementation.md) · [SEC-005 paired design](docs/sec-005-implementation.md) · [SEC-005B metrics and limitations](docs/sec-005b-implementation.md)

## Dashboard and verification

Open [docs/index.html](docs/index.html) directly in a browser to filter and sort recorded results, inspect confusion matrices, and compare the classifier configurations. Generation needs only Python and the checked-in inputs. It uses no running lab, model, or network.

```sh
.venv/bin/python -m pytest -q
.venv/bin/python -m dashboard --output /tmp/sentinel-dashboard.html
cmp docs/index.html /tmp/sentinel-dashboard.html
```

Run `.venv/bin/python -m dashboard` to regenerate the checked-in page. GitHub Actions runs on pull requests, pushes to `main`, and manual dispatch. The workflow compares the dashboard byte for byte, audits resolved Python dependencies with pip-audit, and scans tracked files and fetched Git history with Gitleaks. [Dashboard provenance](docs/sec-006-implementation.md) · [CI configuration and scanner behavior](docs/sec-007-implementation.md)

## Repository structure

| Path | Contents |
|---|---|
| `lab/` | Loopback API, credential handling, and in-memory state |
| `engine/` | Scoped live assessment and offline response contracts |
| `benchmark/` | Synthetic fixtures, reference labels, and deterministic scoring |
| `ai/` | Local inference, prompt configurations, and evaluation runners |
| `reports/` | Saved assessment and research evidence |
| `dashboard/`, `docs/` | Offline dashboard generator, dashboard, and implementation notes |
| `tests/`, `.github/` | Regression tests and CI configuration |

[Release notes](docs/release-v1.0.0.md) · [Changelog](CHANGELOG.md) · [Contributing](CONTRIBUTING.md) · [MIT license](LICENSE)

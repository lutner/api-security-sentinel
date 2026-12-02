# SEC-007 implementation and verification

## CI jobs

The workflow runs on pull requests, pushes to `main`, and manual dispatch.
Jobs use GitHub-hosted Ubuntu 24.04 with 10- or 15-minute timeouts. Regression
and dependency auditing use Python 3.14, matching the development environment
and pinned requirements. Regression installs `requirements.txt` and runs the
entire pytest suite. Ollama, model downloads, GPU resources, and external AI
APIs are unnecessary. [Ubuntu 24.04 runner image](https://github.com/actions/runner-images/blob/main/images/ubuntu/Ubuntu2404-Readme.md)

The workflow grants only `contents: read`, disables credential persistence,
and uses the standard pull-request event. It passes no repository secrets to
jobs, uses no event expressions in shell scripts, and uploads no test reports
or scanner artifacts. The action pins were verified against the signed commits
linked from the official releases. [Checkout v6.1.0 commit](https://github.com/actions/checkout/commit/d23441a48e516b6c34aea4fa41551a30e30af803) · [Setup Python v6.2.0 commit](https://github.com/actions/setup-python/commit/a309ff8b426b58ec0e2a45f0f869d46889d02405)

The dashboard step generates temporary HTML from saved reports and compares it
byte for byte with the HTML stored in the checkout commit. The dashboard test
checks that the only linked resource is a data URI, the script and stylesheet
are inline with matching CSP hashes, and the CSP blocks external connections
and resource loading. Regeneration runs no experiments. Historical research
reports, benchmark results, and the committed HTML were preserved.

## Dependency audit

The audit job installs pip-audit 2.10.1 separately and uses strict resolution
of `requirements.txt`, including transitive dependencies. A clean audit exits
successfully. A completed audit with known vulnerabilities fails and prints a
table with package versions, advisory IDs, and available fix versions. Scanner,
dependency-resolution, and advisory-service errors fail the job as incomplete
audits. The workflow applies no vulnerability ignores or automatic fixes.
[PyPI release](https://pypi.org/project/pip-audit/2.10.1/) · [pip-audit CLI source](https://github.com/pypa/pip-audit/blob/v2.10.1/pip_audit/_cli.py)

When the audit reports a finding, look up the advisory ID and confirm the
affected range and fix versions. Update the affected pin and any related
constraints in a reviewed change, then rerun the audit and regression suite.
If a transitive dependency is constrained by a parent, evaluate a compatible
parent update. If no fixed version is available, document the affected
functionality and assess whether to remove, replace, or temporarily disable it.

## Secret scan

The secret job verifies the SHA-256 digest of the official Gitleaks 8.30.1
Linux x64 release before running it. It scans the checked-out tracked tree and
patches from all fetched branches and tags, including the root commits,
first-parent merge diffs, and the checked-out pull-request merge commit. It
uses the built-in rules, 100% redaction, an empty fingerprint ignore file, and
disables inline allow comments. The job fails if a repository-root ignore
file is introduced because Gitleaks also reads that file automatically. CI logs
only the outcome of each scan and
publishes no finding records or commit author metadata.
[Gitleaks usage](https://github.com/gitleaks/gitleaks/blob/v8.30.1/README.md) · [Official release asset digests](https://github.com/gitleaks/gitleaks/releases/expanded_assets/v8.30.1)

The lab fixture creates its signing key and account passwords at runtime. The
dashboard privacy test uses synthetic placeholders. These fixtures remain in
scope and there are no repository-specific false-positive exceptions. The
first hosted scan will verify how the rules classify the full tree and history.
If a synthetic finding needs an exception, review and document the specific
rule, path, and fingerprint or literal. Keep the exception scoped to that
finding. For suspected real credentials, investigate privately using a redacted
local scan and revoke or rotate confirmed credentials. CI does not rewrite
Git history.

## Dependabot

Dependabot checks Python packages and GitHub Actions weekly. Open version-update
pull requests are capped at five for Python and three for Actions. Updates go
through normal review and CI. The configuration does not enable auto-merge.
[Dependabot options](https://docs.github.com/en/code-security/reference/supply-chain-security/dependabot-options-reference)

## Verification status

- All 186 tests passed on Python 3.14.4 outside the sandbox after the
  sandboxed run stalled at FastAPI's in-process test client. Pytest reported
  one Starlette warning about deprecated HTTPX test client support.
- Dashboard regeneration matched the committed HTML byte for byte.
- Both YAML files were parsed locally. Trigger configuration, permission
  scope, checkout settings, action-pin format, timeouts, and Dependabot
  scheduling were checked, and Bash parsed each workflow script. Local checks
  exercised dashboard drift and used scanner stubs to verify exit handling.
- pip-audit, Gitleaks, and actionlint were unavailable locally. No new local
  tools were installed. Dependency and secret findings remain unverified
  pending scanner execution.
- A GitHub-hosted run is pending. Hosted dependency resolution, both scanner
  results, and GitHub's workflow validation remain to be verified.

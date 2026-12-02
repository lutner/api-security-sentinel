# SEC-008 final security and release review

## Release readiness

The v1.0.0 documentation and artifacts are prepared. Hold publication until the maintainer decides whether the personal email and workstation identifier in reachable history may be public, and confirms that the hosted CI jobs pass on the release candidate. The local release tree and reachable history passed Gitleaks, and an OSV lookup returned no advisory records for the pinned Python dependencies. Confirm that the private reporting channel in the security policy is reachable before directing reporters to it. This review covers the local clone and checked-out files. Hosted repository settings and retained server-side refs were outside its verification scope.

## Verified baseline

| Item | Repository evidence |
|---|---|
| 186 passing automated tests | Fresh complete pytest run on Python 3.14.4. One Starlette TestClient deprecation warning. |
| 275 full-run model attempts | SEC-004 recorded 35, SEC-005 recorded 60 across four groups, and SEC-005B recorded 180 across two cohorts, three configurations and two variants. Smoke attempts are excluded. |
| 50 distinct synthetic scenarios | 35 SEC-003 IDs and 15 disjoint SEC-005B independent IDs. Historical pairs map to SEC-003 source IDs. |
| Five security categories | Authentication, JWT validation, authorization, input validation, and information disclosure. |
| Three AI configurations | Baseline, Defensive V1, and Defensive V2. |
| Interactive offline dashboard | Two fresh builds matched each other and the HTML at the baseline commit byte for byte. Tests cover filtering-related markup, escaping, offline inputs and CSP integrity. |
| Automated CI and security scanning | Three Actions jobs cover regression and dashboard integrity, dependency audit, and secret scanning. Dependabot checks for updates. The workflow defines verification jobs, with no deployment or release publishing job. |

[Dataset](../benchmark/dataset.json) · [Independent pairs](../benchmark/sec_005b_independent.json) · [Recorded experiments](../reports/) · [Workflow](../.github/workflows/ci.yml)

## Security findings

| Area | Finding |
|---|---|
| Credentials and JWT signing | The lab requires a base64-encoded signing key of at least 32 bytes and three distinct runtime passwords. The example commands and integration fixtures generate credentials. Literal password and token candidates came from synthetic test inputs and setup examples. The local pattern scan found no provider-key, private-key-header, or compact-JWT matches. |
| Personal information | Email-shaped strings in source belong to synthetic fixtures. The tracked release tree showed no absolute home paths or workstation identifiers. Reachable commit metadata includes a personal-provider email and author/committer identity fields. The MIT notice contains a public project handle as attribution. |
| Environment files, logs and artifacts | No tracked environment file or raw log was found. The removed `reports/sec-001-tests.xml` remains in history and has a `hostname` attribute and test metadata. Its XML contains test and suite elements with metadata attributes. Current reports are synthetic, sanitized records. Added ignore rules for local assessment outputs, a standard JUnit file and the default local Gitleaks report name. |
| Dependency footprint | All 27 pins matched the existing environment. Direct dependencies support the lab, scoped client or tests, and remaining pins resolve through that graph. No clearly unused requirement was identified. `pip check` passed. This checks installed dependency consistency. An [OSV batch lookup](https://google.github.io/osv.dev/post-v1-querybatch/) for all 27 pinned versions returned zero advisory records. The workflow’s independent pip-audit result and hosted dependency resolution remain unverified. |
| Network scope | The supported launcher uses IPv4 loopback, disables proxy-header trust and access logging, and limits concurrency. The assessment client checks the literal origin and resolved route and method, disables environment proxies and redirects, and caps response reads. The Ollama client uses fixed loopback calls and also disables proxies and redirects. A local process that can impersonate a service on these ports remains inside the trusted-host boundary. |
| Dashboard HTML | The renderer projects allowlisted labels and bounded values and escapes displayed text and attributes. Navigation and asset markup are fixed by the generator. JavaScript uses existing DOM nodes and text APIs for sorting and filtering. CSP pins the inline script and style by hash and denies network connections. The suite exercised hostile input and policy integrity. |

The audit baseline was commit `fa07b54`. The initial local scan used Git and Python to check the 66 baseline tracked files and 81 distinct blobs across 19 commits reachable from local refs and HEAD. It checked credential formats, secret-like assignments, email patterns and machine metadata. Findings were triaged by source context, and XML and Git metadata were inspected without reproducing identifying values. Gitleaks 8.30.1 provided a second check. The checksum-verified scanner exited 0 for both the release working tree, including new documentation, and reachable Git patches. It used the CI rule set, full redaction, and no repository exceptions. Both approaches have gaps for unknown formats, and the local clone cannot establish what exists in other refs or clones.

## Workflow verification

The workflow uses standard pull-request events, read-only repository permissions, commit-pinned actions, timeouts, disabled checkout credential persistence, and checksum verification for the scanner archive. It passes no repository secrets to jobs and uploads no raw findings or logs. Both YAML configs parsed locally and all seven shell blocks passed Bash syntax checks. The workflow still installs from package indexes with version pins and without per-package hashes. Reviewed scanner logic and a passing local regression run cannot establish a passing hosted scan. [CI design and scanner triage](sec-007-implementation.md)

## Documentation and artifacts

Reviewed implementation notes, architecture, test plan, threat model and security guidance against the repository. Moved the route reference into the architecture guide, clarified the scope of live authentication checks, and changed the offline benchmark example to use a scratch output path. Verified 48 internal Markdown links and 10 dashboard anchors. The external references in the implementation docs resolved.

All seven historical reports, benchmark fixtures, ground truth, dashboard verification metadata and the committed HTML match the baseline commit. A fresh deterministic benchmark report also matched the recorded SEC-003 report byte for byte. No model was downloaded or invoked during verification. The existing [MIT license](../LICENSE) remains in place.

## Residual risks and limitations

- Public history can expose historical commit identities and the removed XML's workstation identifier. A clean working tree leaves those objects reachable. The maintainer owns the publication decision.
- The lab assumes a trusted local host and uses plain HTTP, in-memory state, a shared login limiter, and replayable tokens until expiry or key rotation. It has no durable audit trail, and unexpected server errors can still be logged locally.
- The live assessment covers health and selected authorized reads. Offline detection uses exact synthetic response contracts and a single disclosure marker. Its fixture scores do not estimate vulnerability detection performance on arbitrary APIs.
- The AI results are from one model and small synthetic groups. The independent cohort used neutral annotations. The tests provide no measurement of injection resistance in retained evidence fields or across other models. V2 missed three of five vulnerable references in each independent variant.
- The existing Starlette TestClient warning remains. Review the supported test transport when upgrading the relevant dependencies.

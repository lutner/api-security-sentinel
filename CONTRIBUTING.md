# Contributing

Use Python 3.14 and the pinned dependencies. Follow the [setup instructions](README.md#install-and-run) and keep changes scoped to the loopback lab, synthetic assessments, or offline research tooling.

- Use generated credentials and synthetic observations. Keep local outputs under `reports/local/` or outside the repository. See the [security policy](SECURITY.md) for private reporting.
- Run `.venv/bin/python -m pytest -q`. The suite uses in-process lab tests and mocked model calls.
- For changes to dashboard code or its inputs, run `.venv/bin/python -m dashboard` and review the generated diff.
- Use explicit scratch output paths for evaluation runs. Preserve checked-in historical reports and reference labels when changing methodology.
- In a pull request, summarize the behavior change and verification and describe any relevant limitations. CI requires tests, dashboard integrity, dependency audit, and secret scan to succeed.

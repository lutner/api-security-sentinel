# API Security Sentinel v1.0.0

See the [release review](sec-008-final-review.md) for verification evidence, security limitations, and publication gates.

API Security Sentinel combines a loopback-only FastAPI lab, an assessment CLI for that lab, and an offline benchmark for API security evidence. The [offline research dashboard](index.html) presents the recorded assessments and classifier results without a running lab or model.

- The lab provides synthetic accounts, scoped document access, and short-lived bearer tokens. The live CLI checks health and can verify authorized user and administrator reads.
- The research artifacts record 275 full-run model attempts across 50 distinct scenarios covering five security categories. On the independent cohort, Defensive V2 matched 53.33% of references and classified three of five vulnerable cases as secure in each variant.
- The repository contains 186 automated tests and CI jobs for regression testing, dashboard reproducibility, Python dependency auditing, and secret scanning.
- The project uses the existing [MIT license](../LICENSE). [Installation and usage](../README.md) · [Security scope](../SECURITY.md)

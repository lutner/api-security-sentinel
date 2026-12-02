# SEC-003 Security Detection and Evaluation Benchmark

## Dataset and ground truth

[Dataset inputs](../benchmark/dataset.json) contain 35 scenarios, with seven
per category across authentication, JWT validation, authorization, input validation,
and information disclosure. Each category includes two secure, two vulnerable, and
three inconclusive cases. The inputs describe fictional requests and synthetic
observations. They contain no executable requests or usable tokens.

[Ground truth](../benchmark/ground_truth.json) independently documents the expected
classification and its security rationale for every scenario ID. The classifier
receives a scenario with context and observed evidence. The benchmark runner joins
its verdict to the expected classification by ID for scoring.

Both JSON inputs carry a schema version. Validation checks required and unexpected
fields, unique IDs, minimum scenario count, check/category consistency, all five
categories, and response or unavailable-evidence structure. Ground truth must cover
exactly the dataset IDs and contain a supported classification and nonempty rationale
for every case. The JSON reader rejects duplicate object keys and nonstandard
numeric constants.

## Evaluation and reporting

The evaluator reuses SEC-002 exact response contracts for denials and the disclosure
assertion for scanning the serialized JSON body and captured headers. Explicit
synthetic evidence of unauthorized admission, invalid-input storage, or marker
disclosure produces a vulnerable verdict. Missing observations and responses that
establish neither the expected protection nor a modeled vulnerability produce
an inconclusive verdict. Reason codes distinguish connection errors, skipped checks,
missing evidence, and unmatched responses.

A vulnerability is the positive class. TP, TN, FP, and FN count pairs where both
truth and prediction are determinate. Precision is TP/(TP+FP), recall is TP/(TP+FN),
and F1 is 2TP/(2TP+FP+FN). Undefined ratios appear as JSON `null`. The report also
counts all inconclusive predictions and gives determinate coverage, the fraction
of determinate ground-truth cases that received a determinate prediction. The
full confusion matrix uses expected classes as rows and predicted classes as
columns, so it records abstentions and determinate predictions for inconclusive
ground truth.

The report contains scenario IDs, categories, check names, expected classifications,
predictions, and fixed reason codes. It omits response content, headers, fixture
context, rationales, timings, and machine metadata. A completed report returns
exit code 0 even when predictions differ from ground truth. Invalid inputs and
report write failures return exit code 2.

## Execution evidence

From the repository root:

```sh
.venv/bin/python -m pytest -q
.venv/bin/python -m benchmark.evaluator --output reports/sec-003-benchmark-example.json
```

The complete suite passed with 140 tests, including 28 benchmark tests. It emitted
one Starlette TestClient deprecation warning about HTTPX. The first sandboxed
run stalled during TestClient setup. The approved run outside the sandbox
completed using the existing in-process test fixtures.

The [saved execution report](../reports/sec-003-benchmark-example.json) records 10 TP,
10 TN, 0 FP, 0 FN, and 15 inconclusive predictions. Precision, recall, F1, and
determinate coverage are each 1.0. A second execution produced a byte-identical
report. Tests inject incorrect verdicts into the benchmark run and observe one
false positive, one false negative, and one additional inconclusive result.

## Limitations

The scores reflect agreement with a small, curated dataset and narrow response
contracts. A deployment with different response shapes may produce inconclusive
results. Some scenarios share response shapes, and the fixtures and ground truth are
public, so these results cannot establish generalization to unseen cases. JWT cases
describe token defects in fixture context and evaluate the recorded response. The
benchmark performs no cryptographic validation. The disclosure check covers one
known marker in JSON and captured headers. The benchmark exercises neither live
service behavior nor AI-assisted analysis.

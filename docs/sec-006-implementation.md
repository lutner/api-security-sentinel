# SEC-006 Interactive security research dashboard

Open [index.html](index.html) directly in a browser. The generated document contains its stylesheet, JavaScript and display data. It also serves as a GitHub Pages entry point if the repository is configured to publish from `docs/`.

## Generate the dashboard

From the repository root, run:

```sh
python3 -m dashboard
```

The standard-library generator reads seven fixed report paths and the scenario identifiers needed to reconcile the historical and independent fixtures. It writes `docs/index.html`. Use `--output /tmp/sentinel-dashboard.html` to generate a separate copy or `--root /path/to/checkout` to read another report checkout. The renderer does not import the lab, engine or model code.

The dashboard counts each saved complete experiment once. SEC-004 and SEC-005 declare full mode. The generator checks SEC-005B against the recorded reference IDs and attempted counts across both cohorts, all prompt configurations and both variants. The distinct scenario total uses the SEC-003 benchmark IDs and the independent SEC-005B IDs. The historical variant IDs map back to SEC-003 sources and contribute no additional underlying scenarios.

## Metrics and publication boundary

The executive overview shows the latest recorded full-suite pass count. The baseline and full-suite counts in [verification.json](../dashboard/verification.json) are aggregate values transcribed from the pytest JUnit summaries. The generated page labels the metric provenance and displays the saved model configuration, dataset fingerprints and experimental definitions.

The SEC-003 and SEC-004 accuracy calculations use the confusion-matrix diagonal. SEC-004 model accuracy uses all attempts, including failed attempts. SEC-005 keeps its determinate-only precision, recall and F1 alongside coverage and paired statistics. SEC-005B vulnerability recall uses all vulnerable references, so abstentions and failed attempts reduce it. Its independent cohort probes new response contracts under neutral annotations. The cohort provides no evidence about unseen injection attacks.

The renderer projects known IDs, categorical labels, fingerprints and numerical measurements into escaped HTML. It omits target URLs, evidence, raw model output, arbitrary descriptions, credentials and machine metadata. Assessment check titles come from a fixed catalog. Missing sources and invalid report structures appear in the provenance table. Missing or invalid metric values render as N/A. Inline CSS and JavaScript are authorized by content hashes, and the Content Security Policy prohibits connections. Sorting and filtering operate on existing DOM nodes and text.

## Verification results

- The baseline suite passed all **175** existing tests. The final suite passed **186** tests, including **11** dashboard tests. Both full runs emitted the existing Starlette TestClient deprecation warning. Sandboxed pytest stalled at Starlette’s in-process async portal, so the complete suites ran outside the sandbox.
- Dashboard tests verified recorded metrics, report parsing, missing and malformed inputs, undefined metrics, escaping, malicious HTML, privacy filtering, offline document generation and matching Content Security Policy hashes.
- Firefox 155 rendered the generated `file:` document. Desktop and narrow screenshots were inspected. Local WebDriver confirmed inlined styles loaded, latency sorted numerically, the combined filter reduced the local AI table from 35 rows to 2, chart and research disclosures opened, the narrow layout had no document-level horizontal overflow, and the browser reported no network resources loaded by the dashboard. The first sandboxed Firefox launch failed, so browser verification used the installed Firefox binary outside the sandbox.
- The generated file was compared with a fresh build. Historical reports, benchmarks, and the original test files were preserved. No new LLM experiment was run.

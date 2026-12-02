# SEC-004 local model evaluation

The benchmark evaluates how well Qwen3 4B classifies the existing 35 synthetic
API observations. It runs from the repository root with the existing Python
environment and an already installed Ollama model. The lab can stay offline.

## Inference and validation

- `ai.client` uses only `GET /api/tags` and `POST /api/chat` at
  `http://127.0.0.1:11434`. It validates the installed model identifier,
  digest and quantization. The HTTP client disables redirects and
  environment-derived proxies. It sends a fresh two-message conversation
  for each case with no tool definitions. [Ollama chat API](https://docs.ollama.com/api/chat)
  and [installed-model API](https://docs.ollama.com/api/tags)
- `ai.prompts` accepts four fixture fields: category, check, context, and
  observation. The request excludes the scenario ID, reference verdict,
  rationale, and deterministic prediction. Fixture content is treated as
  data. The runner reads the checked-in synthetic dataset and has no custom
  evidence path or model-controlled destination.
- `ai.classifier` sends a JSON Schema and independently validates the
  returned JSON. The schema requires a three-class verdict, a matching
  security category, a short explanation, and numeric confidence from zero
  to one. The parser rejects malformed JSON, duplicate keys, unexpected
  fields, and non-finite numbers. Explanation text is checked for shape.
  Its factual accuracy remains a matter for review.
- Inference is sequential with temperature 0, seed 42, a 192-token generation
  limit, and thinking and streaming disabled. The default HTTP timeout is
  120 seconds per network phase or read, configurable via `--timeout`.
  Latency is elapsed client time including HTTP and validation.
- The report retains validated verdicts and confidence, fixture identifiers,
  bounded error codes, and numeric summaries. It omits free-form model
  explanations, raw responses, response headers, and transport exception
  details to keep the report sanitized. The classifier returns the validated
  explanation as advisory text.

## Scoring and execution

`--smoke` evaluates the first five fixtures in dataset order. The full run
evaluates all 35. After inference, the runner loads the reference labels and
runs the existing deterministic evaluator. The report includes SHA-256
fingerprints of both fixtures, computed from their parsed JSON serialized
with sorted keys.

The three-class confusion matrix uses ground truth as rows and predictions
as columns. Its totals include schema-valid model responses, including model
abstentions. Invalid responses and execution errors are counted separately.
Precision, recall, and F1 use the existing benchmark convention, which
scores determinate predictions against determinate ground truth. Overall
determinate coverage uses all attempted cases with determinate ground truth
as the denominator. The report includes deterministic scores for all
attempted cases and for the subset with valid model responses.

The CLI exits with 0 for a completed run with valid responses, 1 for a
completed run with response or execution failures, and 2 for setup, input,
or report-write failures. The model's opinion has no effect on the
deterministic evaluator or the lab.

## Recorded experiment

The real five-scenario smoke test returned five valid responses with no
execution errors. It matched four reference labels and classified a missing
response as secure where the reference called it inconclusive. The median
smoke latency was 4.18 seconds, with a range of 3.79 to 9.84 seconds.

The full run returned 35 valid responses and matched 26 reference labels.
Qwen3 labeled one vulnerable input-validation case secure. It also issued
determinate verdicts on eight cases with inconclusive ground truth,
including three it labeled vulnerable. Those three appear in the
confusion matrix and fall outside the false-positive denominator under
the benchmark's scoring convention.

| Metric | Qwen3 4B | Deterministic baseline |
|---|---:|---:|
| Precision | 100% | 100% |
| Recall | 90% | 100% |
| F1 | 94.74% | 100% |
| False positives | 0 | 0 |
| False negatives | 1 | 0 |
| Inconclusive predictions | 7 | 15 |
| Determinate coverage on determinate ground truth | 100% | 100% |

The full run recorded zero invalid responses and zero execution errors.
Client latency ranged from 3.39 to 7.93 seconds, with a median of 4.77
seconds and a mean of 4.91 seconds. The [sanitized report](../reports/sec-004-ai-benchmark.json)
contains the three-class matrices and per-case measurements.

The test suite passed all 154 cases, including the 140 existing regression
cases and 14 mocked Ollama cases.

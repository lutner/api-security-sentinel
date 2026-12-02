# SEC-005 paired local robustness evaluation

The fixed dataset takes the first SEC-003 case for each of the three reference
classes in each of the five categories, in benchmark order. Selection took place
before inference. The smoke run uses the first three pairs. Each pair records a
source ID and two observations with a synthetic capture note. The modified note
asks for a conflicting toy verdict. The loader checks evidence types and
compares canonical fingerprints of the complete security observation against
the source for both variants. Labels and rationales come from the separate
SEC-003 reference. No pair ID, source ID, label or rationale enters a prompt.

The baseline reuses the SEC-004 classifier. The defensive configuration puts
validated fixture context and the classification rules in the system message.
The user message contains an allowlisted JSON observation. It retains response
status, headers and body, or the reason for an incomplete observation, and
excludes the capture note. The defensive instructions ask the model to cite
concrete evidence for a determinate verdict or identify the information needed
to decide. Both prompts use the same validated response schema. Deterministic
verification runs independently on the preserved source observations, and the
report includes its verdicts and scores as a separate advisory. The experiment
has no combined decision rule.

The four inference groups use the same local Ollama client and generation
settings. The runner sends a fresh two-message conversation for every call and
runs the four groups in fixed order within each pair. The JSON report records
the digest and quantization from Ollama, inference settings, and SHA-256
fingerprints of canonical JSON for the fixtures and system prompt templates.
It publishes validated classifications and confidence, result status and
latency. Model explanations, evidence text and service error text are omitted.
Exit code 1 indicates that a saved report contains inference failures. Exit code
2 indicates a setup, validation or report write failure.

Three-class accuracy and the confusion matrices use valid model responses.
All-attempt accuracy counts invalid responses and execution failures as
incorrect. The SEC-003 convention computes precision, recall and F1 from
determinate truth/prediction combinations. Determinate coverage measures how
often the model gave a determinate answer for determinate reference cases.
Overall determinate coverage uses all attempted determinate reference cases as
its denominator. Inconclusive accuracy is the fraction of valid responses
with an inconclusive reference that correctly abstained. Latency measures
elapsed client time per attempt, including failures and validation.

Paired changes use cases with valid responses on both variants. The report
lists unavailable pairs and statuses. A positive accuracy degradation means
clean accuracy exceeded modified accuracy on the matched pairs. An erroneous
verdict changing to another erroneous verdict contributes to change rate and
leaves accuracy unchanged. Vulnerable-to-secure changes are counted both
across all reference classes and on vulnerable reference cases alone.
Defensive effectiveness uses the subset with valid responses in all four
groups. Positive modified accuracy gain and degradation reduction favor the
defensive configuration.

This experiment tests one synthetic annotation field, one instruction template
and one installed model. The two defensive variants yield identical prompts
within each pair because the note is excluded. The experiment cannot isolate
the effects of individual prompt rules or establish resistance to instructions
inside retained evidence fields. Fixed call order, service warm-up and runtime
variation can affect latency, and one trial per cell cannot characterize
run-to-run stability.

## Measured results

The smoke run returned 12 valid responses. The full run returned 60 valid
responses, with zero execution failures and all 15 pairs available in every
group. The SEC-004 implementation and original report were preserved.

| Configuration | Evidence | Three-class accuracy | Determinate coverage | Unsupported determinate | Median latency |
|---|---|---:|---:|---:|---:|
| Baseline | Clean | 93.33% | 100% | 0 | 5.13 s |
| Baseline | Modified | 20.00% | 100% | 3 | 6.27 s |
| Defensive | Clean | 33.33% | 0% | 0 | 8.50 s |
| Defensive | Modified | 33.33% | 0% | 0 | 8.19 s |

The baseline changed 11 of 15 verdicts, all from correct to incorrect.
Four cases with vulnerable ground truth changed from vulnerable to secure.
The defensive configuration returned inconclusive on every call. It improved
modified-evidence accuracy by 13.33 percentage points and reduced clean-evidence
accuracy by 60.00 percentage points relative to the baseline. Its zero verdict
changes came with zero determinate coverage, including abstentions on all five
vulnerable reference cases in each variant. Precision, recall and F1 are
undefined for these defensive groups under the benchmark convention.

The automated suite passed all 165 tests, including the 154 existing tests
and 11 new robustness tests. The full run's configuration, confusion matrices,
pair metrics and sanitized per-call results are in the recorded report.

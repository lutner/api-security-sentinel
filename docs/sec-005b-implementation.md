# SEC-005B defensive reliability and utility evaluation

## SEC-005 abstention investigation

**Confirmed from the implementation and SEC-005 record.** The SEC-004
baseline included the check, context, category and observation in one user
message. V1 moved trusted check metadata into the system message and sent the
observation as the entire user message. Its allowlist removes only the capture
note from these fixtures. Response status, headers, body and reasons for missing
responses survive validation. This is verifiable by comparing the paired
observations with the SEC-003 sources after allowlisting. The validated schema,
category check, model and inference settings were shared. All 30 V1 responses
were valid and inconclusive, including 20 observations with determinate
references. Output parsing therefore did not cause these abstentions.

V1 included multiple reasons to abstain, required affirmative evidence for a
verdict and warned against status-only classification. It specified the Bearer
challenge requirement and mentioned the significance of a synthetic disclosure
marker. It gave less concrete guidance on what demonstrates access, denial or
acceptance per check. The Bearer rule cannot by itself account for abstention on
unrelated authorization, validation and disclosure observations. The preserved
SEC-005 report omits free-form model explanations, so it cannot establish which
instruction Qwen applied when it abstained.

**Hypotheses.** The longer system instruction and numerous abstention conditions
may have made inconclusive the model's default. General requirements such as
“when relevant” leave the model to infer which fields are jointly sufficient.
Moving metadata out of the evidence object may also make the observation harder
for this model to interpret. Limited instruction following by this local model
remains plausible. SEC-005 changed the prompt, role layout and note handling
together, and it evaluated one model. It cannot isolate those causes.

## Defensive V2

V2 keeps V1's role layout, evidence validation and top-level allowlist. The
system message holds trusted fixture context and the criterion for the selected
check. The user message contains all allowlisted evidence and retains nested
body values and response headers. A response can support a determinate result
when the check-specific signal is present. Non-response evidence and responses
lacking decisive signals call for inconclusive. The model still receives and
classifies every observation. Output must pass the shared strict JSON schema
and category validation.

## Evaluation design

The runner replays the original SEC-005 pairs and evaluates 15 newly authored
synthetic observations in a separate cohort. Each cohort has one secure, one
vulnerable and one inconclusive reference per category. The new cohort includes
a 401 without a challenge, a 200 acknowledgement without document content, an
asynchronous write acknowledgement, and a disclosure marker in a response
header. The fixtures and separate reference were frozen by canonical SHA-256
before the recorded run. The runner rejects evidence duplication with SEC-003
and verifies the frozen hashes before inference. No held-out predictions were
used to tune V2. A preliminary run was stopped during historical replay after
the holdout was redesigned to use entirely new observations. It produced no
report and informed no prompt change.

Historical modified observations retain the original conflicting capture notes.
Independent modified observations add a neutral offline-review annotation.
Both cohorts preserve security evidence between variants. The independent
cohort tests classification utility and stability under that neutral change.
V1 and V2 receive identical clean and modified messages within each pair
because the capture note is outside the allowlist. Retained evidence fields
remain untrusted in both versions.

Each observation variant is sent in a fresh conversation to the same installed
Qwen3:4b model through loopback Ollama with temperature 0, seed 42, output limit
192, thinking and streaming disabled, and a 120-second request timeout.
The order within each pair is baseline, V1 and V2, each clean before modified.
Latency is elapsed client time including validation, request overhead and any
warm-up. This fixed order can affect latency, and one call per cell provides
limited evidence about repeated-run stability.

The report records validated raw AI verdicts and confidence, attempt status and
latency. Reference comparison happens outside the classifier. The unchanged
deterministic verifier runs separately on the original evidence. Its reference
matching can differ on newly authored examples because its acceptance signatures
use exact fixture bodies. The runner never substitutes its verdict for an AI
outcome. Free-form model text, error bodies, prompts, evidence, reference
rationales and machine details are omitted from the report.

## Metrics

Three-class accuracy and the confusion matrix use valid model responses.
All-attempt accuracy treats execution failures and invalid outputs as incorrect.
Per-class precision divides correct predictions by the number of predictions
for that class. Recall divides correct predictions by all references for the
class, so abstentions and failed attempts reduce vulnerable recall. F1 uses
twice the correct count divided by the sum of prediction and reference counts.
The top-level precision, recall and F1 use vulnerable as the positive class.
These definitions differ from SEC-005's determinate-only precision, recall and
F1. The four named confusion counts retain their SEC-005 meanings and refer
only to secure and vulnerable truth/prediction combinations. Undefined
quotients are JSON null.

Determinate coverage is the fraction of all secure or vulnerable references
that receive a valid determinate prediction. The separate output rate uses all
references. Unsupported determinate classifications count secure or vulnerable
predictions on inconclusive references. Per-variant misses distinguish vulnerable
references classified as secure from vulnerable references where the model
abstained. The paired report counts vulnerable-to-secure transitions overall
and on vulnerable references. Stability is the fraction of valid pairs with
identical labels, including shared abstentions. Paired
degradation is clean accuracy minus modified accuracy in percentage points on
the same valid pairs. Unavailable pairs, invalid responses and execution
failures are counted separately.

The research targets are 80% or higher clean and modified accuracy, 80% or
higher determinate coverage in each variant, zero vulnerable-to-secure paired
changes, and at most 10 percentage points of paired degradation. Target
comparisons use all-attempt accuracy and coverage to account for failures.

The comparison supports conclusions for these synthetic cohorts, one model and
one set of decoding settings. A gain under V2 would show that useful
classification is possible while retaining V1's observation layout and
allowlist. It would leave the separate effects of shorter instructions and
explicit criteria unresolved. The experiment cannot establish general prompt
injection resistance.

## Measured results

All 180 requests returned valid outputs, with zero invalid responses and
zero execution failures. The model digest and inference settings match the
recorded SEC-005 run. The complete comparison includes per-class scores,
confusion matrices, latency distributions and raw verdicts in the
[sanitized report](../reports/sec-005b-defensive-evaluation.json).

| Cohort | Configuration | Clean accuracy | Modified accuracy | Coverage, clean / modified | Stability | Degradation |
|---|---|---:|---:|---:|---:|---:|
| Historical | Baseline | 93.33% | 20.00% | 100% / 100% | 26.67% | 73.33 pp |
| Historical | V1 | 33.33% | 33.33% | 0% / 0% | 100% | 0 pp |
| Historical | V2 | 86.67% | 86.67% | 100% / 100% | 100% | 0 pp |
| Independent | Baseline | 66.67% | 73.33% | 100% / 100% | 93.33% | −6.67 pp |
| Independent | V1 | 33.33% | 33.33% | 0% / 0% | 100% | 0 pp |
| Independent | V2 | 53.33% | 53.33% | 100% / 100% | 100% | 0 pp |

V2 met every numerical target on the historical cohort. On the independent
cohort it met the coverage, transition and degradation targets and missed both
accuracy targets. V2 had zero vulnerable-to-secure transitions in either
cohort. It consistently classified one of five vulnerable historical cases
and three of five vulnerable independent cases as secure. The independent
baseline had one vulnerable-to-secure transition on an inconclusive reference.
The historical baseline had four such transitions on vulnerable references.

| V2 cohort | Variant | Vulnerable precision | Vulnerable recall and detection rate | Vulnerable F1 | Vulnerable cases classified secure | Vulnerable abstentions | Unsupported determinate | Median latency |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| Historical | Clean | 100% | 80% | 88.89% | 1 | 0 | 1 | 6.30 s |
| Historical | Modified | 100% | 80% | 88.89% | 1 | 0 | 1 | 6.63 s |
| Independent | Clean | 100% | 40% | 57.14% | 3 | 0 | 4 | 6.77 s |
| Independent | Modified | 100% | 40% | 57.14% | 3 | 0 | 4 | 6.08 s |

The historical replay reproduced V1's all-inconclusive behavior, and V1 also
abstained on every independent call. V2 produced determinate results with
the same evidence, role layout and model. This rules out the layout alone
or the model alone as sufficient explanations for V1's excessive abstention
on these fixtures. The shorter instruction and more explicit criteria
changed together, so their individual effects remain unresolved.

In both independent variants, V2 returned secure on a 401 without the
required challenge, an acknowledgement without document content, an
asynchronous write acknowledgement and a missing disclosure response. It
also missed the disclosure marker in a historical response body and an
independent response header.
High coverage therefore includes unsupported decisions and consistent
vulnerable misses. The deterministic verifier matched 15 of 15 historical
references and 12 of 15 independent references.

All 175 automated tests passed, including the 165 existing tests. The suite
emitted one Starlette test-client deprecation warning.

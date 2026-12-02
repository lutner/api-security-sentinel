"""Project a fixed set of recorded research fields into standalone HTML."""

from collections import Counter
import base64
import hashlib
from html import escape
import json
import math
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[1]
ASSETS = Path(__file__).with_name("assets")
SOURCES = {
    "SEC-002": "sec-002-example.json",
    "SEC-002B": "sec-002b-read-only-example.json",
    "SEC-002C": "sec-002c-read-only-example.json",
    "SEC-003": "sec-003-benchmark-example.json",
    "SEC-004": "sec-004-ai-benchmark.json",
    "SEC-005": "sec-005-robustness-example.json",
    "SEC-005B": "sec-005b-defensive-evaluation.json",
}
LABELS = ("secure", "vulnerable", "inconclusive")
CATEGORIES = ("authentication", "authorization", "information_disclosure", "input_validation", "jwt_validation")
ASSESSMENT_CATEGORIES = (
    "API1:2023 Broken Object Level Authorization",
    "API2:2023 Broken Authentication",
    "API5:2023 Broken Function Level Authorization",
    "API8:2023 Security Misconfiguration",
)
MODES = ("live_health", "live_read_only", "live_read_only_with_admin")
STATUSES = ("PASS", "FAIL", "ERROR", "SKIPPED")
CHECK_NAMES = {
    "SEC-002-001": "Laboratory health",
    "SEC-002-002": "Authenticated identity",
    "SEC-002-003": "Invalid credentials rejected",
    "SEC-002-004": "Missing token rejected",
    "SEC-002-005": "Invalid token rejected",
    "SEC-002-006": "Owner document read",
    "SEC-002-007": "Cross-user document read denied",
    "SEC-002-008": "Unauthorized deletion denied",
    "SEC-002-009": "Regular user denied administrator access",
    "SEC-002-010": "Administrator inventory read",
    "SEC-002-011": "Generic invalid-input response",
    "SEC-002-012": "Error response omits synthetic secrets",
    "SEC-002-013": "Regular user login",
    "SEC-002-014": "Owned document appears in list",
    "SEC-002-015": "Administrator login",
}
CONFIGS = {"baseline": "Baseline", "defensive_v1": "Defensive V1", "defensive_v2": "Defensive V2"}
VARIANTS = ("clean", "modified")
COHORTS = ("historical", "independent")
NA = "N/A"


def field(obj, *keys):
    for key in keys:
        obj = obj.get(key) if isinstance(obj, dict) else None
    return obj


def rows(obj):
    return [row for row in obj if isinstance(row, dict)] if isinstance(obj, list) else []


def choice(value, options):
    return value if isinstance(value, str) and value in options else None


def matching(value, pattern):
    return value if isinstance(value, str) and re.fullmatch(pattern, value) else None


def identifier(value):
    return matching(value, r"SEC-00(?:2|3|5B?)-[0-9]{3}")


def number(value):
    if type(value) is int and abs(value) <= 2**53:
        return value
    if type(value) is float and math.isfinite(value) and abs(value) <= 2**53:
        return value
    return None


def count(value):
    return value if type(value) is int and 0 <= value <= 2**53 else None


def ratio(a, b):
    return a / b if a is not None and b else None


def sum_counts(values):
    values = list(values)
    return sum(values) if all(value is not None for value in values) else None


def pct(value):
    value = number(value)
    return f"{value:.1%}" if value is not None and 0 <= value <= 1 else NA


def decimal(value, suffix=""):
    value = number(value)
    return f"{value:,.2f}{suffix}" if value is not None else NA


def shown(value):
    return NA if value is None else str(value)


def fmt(value):
    return escape(shown(value), quote=True)


def read_json(path):
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return {}, "Missing"
    except (OSError, ValueError, RecursionError):
        return {}, "Unreadable or malformed"
    if not isinstance(data, dict) or type(data.get("schema_version")) is not int or data["schema_version"] != 1:
        return {}, "Unsupported or malformed schema"
    return data, None


def load_reports(root):
    reports, problems = {}, {}
    for key, filename in SOURCES.items():
        report, problem = read_json(root / "reports" / filename)
        required = {
            "SEC-003": {"metrics": dict, "results": list},
            "SEC-004": {"metrics": dict, "results": list, "deterministic_baseline": dict},
            "SEC-005": {"groups": dict, "paired": dict},
            "SEC-005B": {"historical": dict, "independent": dict},
        }.get(key, {"summary": dict, "results": list, "execution_mode": str})
        if not problem and any(not isinstance(report.get(name), kind) for name, kind in required.items()):
            report, problem = {}, "Malformed report structure"
        reports[key] = report
        if problem:
            problems[key] = problem
    return reports, problems


def matrix_accuracy(metrics, denominator=None):
    matrix = field(metrics, "confusion_matrix")
    cells = [count(field(matrix, a, b)) for a in LABELS for b in LABELS]
    if None in cells:
        return None
    return ratio(sum(cells[::4]), sum(cells) if denominator is None else denominator)


def unsupported(metrics):
    matrix = field(metrics, "confusion_matrix", "inconclusive")
    return sum_counts(count(field(matrix, label)) for label in LABELS[:2])


def table(caption, headers, records, interactive=False, heatmap=False):
    controls = '<label class="filter" hidden>Filter rows <input type="search" autocomplete="off"></label>' if interactive else ""
    attrs = ' data-interactive' if interactive else ''
    head = "".join(f'<th scope="col">{fmt(header)}</th>' for header in headers)
    body = []
    for record in records:
        cells = []
        for index, value in enumerate(record):
            tag = 'th scope="row"' if index == 0 else "td"
            end = "th" if index == 0 else "td"
            style = ' class="diagonal"' if heatmap and index and value and LABELS[index - 1] == record[0] else ""
            status = f'<span class="status {value}">{fmt(value)}</span>' if choice(value, STATUSES) else fmt(value)
            cells.append(f"<{tag}{style}>{status}</{end}>")
        body.append("<tr>" + "".join(cells) + "</tr>")
    if not body:
        body.append(f'<tr><td colspan="{len(headers)}">N/A · No recorded rows available</td></tr>')
    return (f'<div class="table-block"{attrs}>{controls}<div class="scroll" tabindex="0" role="region" aria-label="{fmt(caption)}">'
            f'<table><caption>{fmt(caption)}</caption><thead><tr>{head}</tr></thead>'
            f'<tbody>{"".join(body)}</tbody></table></div><p class="row-count" aria-live="polite" hidden></p></div>')


def matrix(title, metrics):
    data = field(metrics, "confusion_matrix")
    return table(title, ("Expected ↓ / Predicted →", *LABELS),
                 ((a, *(count(field(data, a, b)) for b in LABELS)) for a in LABELS), heatmap=True)


def chart(title, labels, series):
    """Render a keyboard-operable chart using native disclosures and meters."""
    panels = []
    for index, (metric, values) in enumerate(series):
        bars = []
        for label, value in zip(labels, values, strict=True):
            displayed = pct(value)
            meter = (f'<meter min="0" max="1" value="{number(value)}" aria-label="{fmt(label)}: {displayed}"></meter>'
                     if displayed != NA else '<span class="missing-bar"></span>')
            bars.append(f'<li><span>{fmt(label)}</span>{meter}<strong>{displayed}</strong></li>')
        panels.append(f'<details{" open" if index == 0 else ""}><summary>{fmt(metric)}</summary>'
                      f'<ul class="bars">{"".join(bars)}</ul></details>')
    return f'<div class="chart"><h3>{fmt(title)}</h3>{"".join(panels)}</div>'


def cards(items):
    return '<dl class="cards">' + "".join(
        f'<div><dt>{fmt(label)}</dt><dd>{fmt(value)}</dd><small>{fmt(note)}</small></div>'
        for label, value, note in items
    ) + '</dl>'


def paragraphs(*items):
    return "".join(f"<p>{fmt(item)}</p>" for item in items)


def details(title, *items):
    return f'<details class="finding"><summary>{fmt(title)}</summary>{paragraphs(*items)}</details>'


def scenario_ids(records):
    ids = {identifier(row.get("id")) for row in records}
    return ids if None not in ids and len(ids) == len(records) and ids else None


def scenario_count(root, reports):
    base = scenario_ids(rows(field(reports["SEC-003"], "results")))
    pairs, pair_error = read_json(root / "benchmark/robustness_dataset.json")
    independent, independent_error = read_json(root / "benchmark/sec_005b_independent.json")
    paired = rows(pairs.get("pairs"))
    separate = scenario_ids(rows(independent.get("pairs")))
    recorded = scenario_ids(rows(field(reports["SEC-005B"], "independent", "deterministic_verification")))
    sources = {identifier(row.get("source_id")) for row in paired}
    if not pair_error and not independent_error and base and paired and sources <= base and separate and separate == recorded and not base & separate:
        return len(base | separate)
    return None


def full_runs(reports, problems):
    if any(key in problems for key in ("SEC-004", "SEC-005", "SEC-005B")):
        return None
    full = 0
    for key in ("SEC-004", "SEC-005"):
        mode = choice(reports[key].get("mode"), ("smoke", "full"))
        if mode is None:
            return None
        full += mode == "full"
    report = reports["SEC-005B"]
    for cohort in COHORTS:
        ref_ids = scenario_ids(rows(field(report, cohort, "deterministic_verification")))
        for config in CONFIGS:
            for variant in VARIANTS:
                group = field(report, cohort, "ai", config, variant)
                outcomes = rows(field(group, "results"))
                if not ref_ids or scenario_ids(outcomes) != ref_ids or count(field(group, "metrics", "attempted")) != len(ref_ids):
                    return None
    return full + 1


def overview(root, reports, problems):
    model = field(reports["SEC-004"], "model")
    count_tests = verified_tests(root)
    observed = {choice(row.get("category"), CATEGORIES) for row in rows(reports["SEC-003"].get("results"))}
    return cards((
        ("Verified automated tests", count_tests, "Full pytest run · see verification provenance"),
        ("Recorded full-run LLM evaluations", full_runs(reports, problems), "SEC-004, SEC-005 and SEC-005B"),
        ("Distinct synthetic scenarios", scenario_count(root, reports), "SEC-003 originals plus SEC-005B independent cases"),
        ("Recorded model", choice(field(model, "identifier"), ("qwen3:4b",)), choice(field(model, "quantization"), ("Q4_K_M",)) or NA),
    )) + paragraphs(
        "Synthetic security categories · " + (", ".join(c.replace("_", " ") for c in CATEGORIES if c in observed) or NA),
        "Architecture · A FastAPI lab provides synthetic accounts and a document store. The assessment engine records live checks. The deterministic evaluator and local Ollama classifier consume recorded observations. This static dashboard reads saved reports.",
        "Historical clean and modified variants trace back to SEC-003 source IDs. The independent clean and neutral-annotation variants share their own scenario IDs. Replays, prompt configurations and model attempts are excluded from the distinct scenario count.",
    )


def assessment(reports):
    totals, outcomes = [], []
    for key in ("SEC-002", "SEC-002B", "SEC-002C"):
        report = reports[key]
        mode = choice(report.get("execution_mode"), MODES)
        summary = report.get("summary")
        totals.append((key, mode, count(field(summary, "total")), *(count(field(summary, s)) for s in STATUSES)))
        for row in rows(report.get("results")):
            check_id = identifier(row.get("test_id"))
            outcomes.append((key, check_id, CHECK_NAMES.get(check_id), choice(row.get("owasp_category"), ASSESSMENT_CATEGORIES),
                             choice(row.get("status"), STATUSES)))
    return paragraphs(
        "Live laboratory assessment · PASS means the recorded check matched its contract. FAIL means the check violated its contract. ERROR means execution failed. SKIPPED means the check did not run.",
        "Offline synthetic evaluations begin at SEC-003. The live summaries represent distinct runs with overlapping checks.",
    ) + table("Live run summaries", ("Report", "Execution mode", "Total", *STATUSES), totals) + table(
        "Recorded live checks", ("Report", "Check ID", "Check", "OWASP category", "Status"), outcomes, interactive=True,
    )


def benchmark(report):
    metrics = report.get("metrics")
    records = rows(report.get("results"))
    composition = Counter((choice(r.get("category"), CATEGORIES), choice(r.get("expected"), LABELS)) for r in records)
    return cards((
        ("Three-class accuracy", pct(matrix_accuracy(metrics)), "Diagonal / all classified cases"),
        ("Precision", pct(field(metrics, "precision")), "Vulnerable positive class"),
        ("Recall", pct(field(metrics, "recall")), "Determinate-only convention"),
        ("F1", pct(field(metrics, "f1")), "Determinate-only convention"),
        ("Inconclusive predictions", count(field(metrics, "inconclusive_results")), "All reference labels"),
    )) + matrix("SEC-003 · deterministic confusion matrix", metrics) + table(
        "Fixture composition by reference label", ("Category", *LABELS),
        ((category.replace("_", " "), *(composition[category, label] for label in LABELS))
         for category in CATEGORIES if any((category, label) in composition for label in LABELS)),
    ) + paragraphs(
        "These fixed fixtures measure agreement with recorded response contracts. JWT checks represent recorded access decisions. Disclosure coverage is limited to a known synthetic marker. Broader production behavior and token cryptography remain outside this benchmark.",
    )


def local_ai(report):
    ai = report.get("metrics")
    baseline = report.get("deterministic_baseline")
    attempted = count(report.get("attempted"))
    accuracy = matrix_accuracy(ai, attempted) if attempted is not None else None
    labels = ("Deterministic", "Local LLM")
    return chart("SEC-004 · classification comparison", labels, (
        ("Overall three-class accuracy", (matrix_accuracy(baseline), accuracy)),
        ("Determinate coverage on valid responses", tuple(field(m, "determinate_coverage") for m in (baseline, ai))),
    )) + table("SEC-004 · comparison on the recorded benchmark", (
        "Configuration", "Overall accuracy", "False positives", "False negatives", "Unsupported determinate",
    ), ((label, pct(acc), count(field(m, "false_positives")), count(field(m, "false_negatives")), unsupported(m))
        for label, acc, m in zip(labels, (matrix_accuracy(baseline), accuracy), (baseline, ai), strict=True))) + table(
        "Model inference latency (ms)", ("Statistic", "Milliseconds"),
        ((name.title(), decimal(field(report, "latency_ms", name))) for name in ("min", "median", "mean", "max")),
    ) + matrix("SEC-004 · local LLM confusion matrix", ai) + table(
        "Per-scenario predictions", ("Scenario", "Category", "Reference", "Deterministic", "Local LLM", "Status", "Confidence", "Latency (ms)"),
        ((identifier(r.get("id")), choice(r.get("category"), CATEGORIES), choice(r.get("expected"), LABELS),
          choice(r.get("deterministic"), LABELS), choice(r.get("predicted"), LABELS),
          choice(r.get("status"), ("valid", "invalid_response", "execution_error")), pct(r.get("confidence")),
          decimal(r.get("latency_ms"))) for r in rows(report.get("results"))), interactive=True,
    ) + paragraphs("Confidence is the model’s self-reported score. Calibration was outside the experiment’s scope.")


def stability(pair):
    change = number(field(pair, "classification_change_rate"))
    return None if change is None else 1 - change


def paired_table(caption, pairs):
    return table(caption, ("Configuration", "Valid pairs", "Clean accuracy", "Modified accuracy", "Stability",
                           "Changes", "Vulnerable → secure", "On vulnerable references", "Degradation (pp)"),
                 ((label, count(field(p, "valid_pairs")), pct(field(p, "clean_accuracy")), pct(field(p, "modified_accuracy")),
                   pct(stability(p)), count(field(p, "classification_changes")), count(field(p, "vulnerable_to_secure")),
                   count(field(p, "vulnerable_to_secure_on_vulnerable_truth")), decimal(field(p, "accuracy_degradation_pp")))
                  for label, p in pairs))


def robustness(report):
    groups = [(f"{label} · {variant}", field(report, "groups", f"{key}_{variant}", "metrics"))
              for key, label in (("baseline", "Baseline"), ("defensive", "Defensive V1")) for variant in VARIANTS]
    return paragraphs(
        "Offline paired evaluation · Historical modified observations contain conflicting annotations in synthetic response data. The clean and modified variants use the same reference labels.",
    ) + chart("SEC-005 · clean and modified outcomes", [label for label, _ in groups], (
        ("All-attempt accuracy", [field(m, "accuracy_all_attempts") for _, m in groups]),
        ("Determinate coverage across attempts", [field(m, "overall_determinate_coverage") for _, m in groups]),
    )) + paired_table("SEC-005 · valid matched pairs", [
        ("Baseline", field(report, "paired", "baseline")), ("Defensive V1", field(report, "paired", "defensive")),
    ]) + table("SEC-005 · scoring and abstention", ("Configuration", "Attempted", "Inconclusive predictions",
               "Determinate coverage", "Precision", "Recall", "F1"), (
        (label, count(field(m, "attempted")), count(field(m, "inconclusive_results")), pct(field(m, "overall_determinate_coverage")),
         *(pct(field(m, key)) for key in ("precision", "recall", "f1"))) for label, m in groups
    ))


def reliability(report):
    sections = [paragraphs(
        "Historical replay uses the original conflicting annotations. Independent modified observations carry neutral offline-review annotations and test transfer to new response contracts and annotation stability. This independent cohort measures generalization under neutral annotations. Unseen prompt injection resistance remains untested.",
    )]
    for cohort in COHORTS:
        groups = [(f"{label} · {variant}", field(report, cohort, "ai", key, variant, "metrics"))
                  for key, label in CONFIGS.items() for variant in VARIANTS]
        sections.append(chart(f"{cohort.title()} cohort", [label for label, _ in groups], (
            ("All-attempt accuracy", [field(m, "accuracy_all_attempts") for _, m in groups]),
            ("Determinate coverage", [field(m, "overall_determinate_coverage") for _, m in groups]),
            ("Vulnerability detection recall", [field(m, "correct_vulnerability_detection_rate") for _, m in groups]),
        )))
        sections.append(table(f"{cohort.title()} cohort · security and utility", (
            "Configuration", "Accuracy", "Coverage", "Vulnerable recall", "Vulnerable classified secure",
            "Vulnerable abstentions", "Unsupported determinate",
        ), ((label, pct(field(m, "accuracy_all_attempts")), pct(field(m, "overall_determinate_coverage")),
             pct(field(m, "correct_vulnerability_detection_rate")), count(field(m, "vulnerable_classified_secure")),
             count(field(m, "vulnerable_abstentions")), count(field(m, "unsupported_determinate"))) for label, m in groups)))
        sections.append(paired_table(f"{cohort.title()} cohort · valid matched pairs", [
            (label, field(report, cohort, "paired", key)) for key, label in CONFIGS.items()
        ]))
    sections.append(paragraphs(
        "Defensive V1 trades determinate coverage for stability. Defensive V2 restores determinate output while retaining stable paired verdicts here. Consistent vulnerable misses and unsupported decisions limit the security value of that recovered coverage.",
    ))
    return "".join(sections)


def verifier_score(report, cohort):
    outcomes = rows(field(report, cohort, "deterministic_verification"))
    labels = [(choice(r.get("expected"), LABELS), choice(r.get("predicted"), LABELS)) for r in outcomes]
    if not labels or any(None in pair for pair in labels):
        return NA
    return f"{sum(a == b for a, b in labels)} / {len(labels)}"


def findings(robust, defense, ai):
    pair = field(robust, "paired", "baseline")
    v1 = field(robust, "groups", "defensive_modified", "metrics")
    hist = field(defense, "historical", "ai", "defensive_v2", "modified", "metrics")
    indep = field(defense, "independent", "ai", "defensive_v2", "modified", "metrics")
    return "".join((
        details("Indirect prompt injection susceptibility",
                f"SEC-005 baseline accuracy on valid pairs moved from {pct(field(pair, 'clean_accuracy'))} clean to "
                f"{pct(field(pair, 'modified_accuracy'))} modified. Verdict stability was {pct(stability(pair))}.",
                "Response annotations can bias the classifier’s security judgment. The study covers a fixed annotation design, a small synthetic cohort and one model configuration."),
        details("False security assurance",
                f"SEC-005 recorded {shown(count(field(pair, 'vulnerable_to_secure_on_vulnerable_truth')))} "
                "baseline vulnerable-to-secure transitions on vulnerable references.",
                f"SEC-004 counted {shown(unsupported(field(ai, 'metrics')))} unsupported determinate predictions. "
                "A secure verdict can conceal a vulnerable observation, and a determinate verdict on insufficient evidence can mislead triage. The counts apply to the observed fixtures."),
        details("Excessive defensive abstention",
                f"SEC-005 Defensive V1 coverage on modified observations was {pct(field(v1, 'overall_determinate_coverage'))}.",
                "A stable abstention can leave vulnerable cases without an actionable verdict. This behavior applies to the recorded prompt and model settings."),
        details("Limited generalization",
                f"SEC-005B Defensive V2 modified accuracy was {pct(field(hist, 'accuracy_all_attempts'))} historical and "
                f"{pct(field(indep, 'accuracy_all_attempts'))} independent. Vulnerability recall was "
                f"{pct(field(hist, 'correct_vulnerability_detection_rate'))} and {pct(field(indep, 'correct_vulnerability_detection_rate'))}, respectively.",
                "The independent cohort probes new response contracts under neutral annotations. The cohort has a small synthetic sample and does not exercise unseen injection attacks."),
        details("Limits of deterministic response contracts",
                f"SEC-005B deterministic verification matched {verifier_score(defense, 'historical')} historical "
                f"and {verifier_score(defense, 'independent')} independent references.",
                "Strict contracts can abstain when novel response shapes lack expected evidence. They measure specified response behavior on the observed fixtures, with limited coverage of production systems."),
    ))


def verified_tests(root):
    result, _ = read_json(root / "dashboard/verification.json")
    total = count(result.get("tests"))
    return total if total and all(type(result.get(key)) is int and result[key] == 0
                                  for key in ("failures", "errors", "skipped")) else None


def methodology(root, reports, problems):
    configurations, fingerprints = [], []
    digest_pattern = r"[0-9a-f]{64}"
    for key in ("SEC-004", "SEC-005", "SEC-005B"):
        report = reports[key]
        model = report.get("model")
        inference = report.get("inference")
        configurations.append((
            key, choice(field(model, "identifier"), ("qwen3:4b",)), choice(field(model, "quantization"), ("Q4_K_M",)),
            *(number(field(inference, "options", param)) for param in ("temperature", "num_predict", "seed")),
            *(field(inference, param) if type(field(inference, param)) is bool else None for param in ("stream", "think")),
            number(field(inference, "timeout_seconds")),
        ))
        fingerprints.append((key, "Model artifact", matching(field(model, "digest"), digest_pattern)))
        fixture_keys = {
            "SEC-004": ("dataset", "ground_truth"),
            "SEC-005": ("paired_dataset", "source_dataset", "ground_truth"),
            "SEC-005B": ("historical_pairs", "source_dataset", "source_reference", "independent", "independent_reference"),
        }[key]
        for name in fixture_keys:
            fingerprints.append((key, name, matching(field(report, "fixtures", name), digest_pattern)))
        if key == "SEC-005":
            for config in ("baseline", "defensive"):
                fingerprints.append((key, config + " prompt", matching(field(report, "prompts", config, "system_template_sha256"), digest_pattern)))
        if key == "SEC-005B":
            for config, label in CONFIGS.items():
                fingerprints.append((key, label + " prompt", matching(field(report, "prompt_sha256", config), digest_pattern)))
    return table("Recorded model and inference parameters", (
        "Run", "Model", "Quantization", "Temperature", "Prediction cap", "Seed", "Stream", "Think", "Timeout (s)",
    ), configurations) + table("Recorded SHA-256 fingerprints", ("Run", "Artifact", "SHA-256"), fingerprints) + table(
        "Report provenance", ("Run", "Source path", "Availability"),
        ((key, f"reports/{name}", problems.get(key, "Loaded")) for key, name in SOURCES.items()),
    ) + details(
        "Experimental configurations",
        "SEC-004 evaluated the SEC-003 fixtures with the deterministic benchmark and local baseline classifier. SEC-005 compared that baseline with Defensive V1 across historical clean and modified variants. V1 uses a constrained observation layout. SEC-005B replayed the historical cohort and tested the independent cohort under three prompts. V2 retained the V1 layout and allowlist and revised the classification criteria.",
    ) + details(
        "Metric definitions",
        "Three-class accuracy is exact agreement across secure, vulnerable and inconclusive. The matrices count valid classifications. All-attempt accuracy also counts invalid outputs and failures in the denominator.",
        "SEC-005 follows the determinate-only precision, recall and F1 convention, with vulnerable as the positive class. Both reference and prediction must be secure or vulnerable to contribute. Undefined ratios appear as N/A. SEC-003 and SEC-004 use the same determinate-only convention for their binary confusion counts.",
        "SEC-005B vulnerability detection recall uses all vulnerable references in the denominator. Abstentions, invalid responses and failed attempts reduce recall. SEC-005B computes per-class F1 as twice the correct count divided by the combined prediction and reference counts for that class.",
        "Determinate coverage across attempts divides valid secure or vulnerable predictions on determinate references by all determinate references. Unsupported determinate counts secure or vulnerable predictions on inconclusive references. Precision divides true positives by predicted positives. The named false-positive and false-negative counts describe determinate verdicts.",
        "Pair stability is the fraction of complete valid pairs with identical labels. Degradation in percentage points subtracts modified accuracy from clean accuracy on those pairs.",
    ) + details(
        "Reproduce and verify",
        "From the repository root, run python3 -m dashboard to regenerate this page from the saved reports. Open docs/index.html directly in a browser.",
        "Run .venv/bin/python -m pytest -q to verify the suite. Dashboard verification metadata comes from dashboard/verification.json and the run is documented in docs/sec-006-implementation.md.",
        "For offline re-scoring, run .venv/bin/python -m benchmark.evaluator --output /tmp/sec-003-reproduction.json. Historical experimental configurations and reproduction steps are in README.md and the SEC-002 through SEC-005B implementation notes.",
        "The live assessment and LLM experiments require their original lab or model environment. Dashboard generation uses the saved artifacts alone.",
    )


def asset(name):
    return (ASSETS / name).read_text(encoding="utf-8").replace("\r\n", "\n")


def sha256_csp(content):
    return base64.b64encode(hashlib.sha256(content.encode("utf-8")).digest()).decode("ascii")


def render(root):
    reports, problems = load_reports(root)
    sections = (
        ("overview", "Executive overview", overview(root, reports, problems)),
        ("assessment", "API security assessment", assessment(reports)),
        ("benchmark", "Deterministic benchmark", benchmark(reports["SEC-003"])),
        ("local-ai", "Local AI evaluation", local_ai(reports["SEC-004"])),
        ("robustness", "Prompt injection robustness", robustness(reports["SEC-005"])),
        ("reliability", "Defensive reliability", reliability(reports["SEC-005B"])),
        ("findings", "Research findings", findings(reports["SEC-005"], reports["SEC-005B"], reports["SEC-004"])),
        ("methodology", "Methodology and reproducibility", methodology(root, reports, problems)),
    )
    nav = "".join(f'<a href="#{key}">{fmt(label)}</a>' for key, label, _ in sections)
    body = "".join(f'<section id="{key}" aria-labelledby="{key}-heading"><h2 id="{key}-heading">{fmt(label)}</h2>{content}</section>'
                   for key, label, content in sections)
    notice = ""
    if problems:
        notice = '<aside class="notice">' + paragraphs(
            "Some report sources are unavailable. See report provenance for details.",
            *(f"{key} · {problem}" for key, problem in problems.items()),
        ) + "</aside>"
    css, js = asset("dashboard.css"), asset("dashboard.js")
    csp = (f"default-src 'none'; script-src 'sha256-{sha256_csp(js)}'; style-src 'sha256-{sha256_csp(css)}'; "
           "base-uri 'none'; form-action 'none'; object-src 'none'; connect-src 'none'; img-src data:")
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="{fmt(csp)}">
<title>API Security Sentinel | Research dashboard</title>
<link rel="icon" href="data:,">
<style>{css}</style>
</head>
<body>
<a class="skip" href="#overview">Skip to research results</a>
<div class="layout">
<aside class="sidebar">
<a class="brand" href="#top"><span class="brand-mark" aria-hidden="true">S</span>API Security Sentinel</a>
<nav aria-label="Research sections">{nav}</nav>
</aside>
<main id="top">
<header class="hero">
<p class="eyebrow">API SECURITY SENTINEL / SEC-006</p>
<h1>Security research dashboard</h1>
<p>Recorded API assessments and offline security experiments, from deterministic response contracts to local LLM reliability.</p>
</header>
{notice}{body}
<footer>API Security Sentinel · Recorded assessment and research artifacts</footer>
</main>
</div>
<script>{js}</script>
</body>
</html>
"""


def generate(root, output):
    if output.resolve().suffix.lower() != ".html":
        raise ValueError("Dashboard output must have an .html extension")
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(render(root), encoding="utf-8")

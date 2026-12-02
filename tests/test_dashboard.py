"""Regression checks for the offline SEC-006 dashboard."""

import base64
import hashlib
from html.parser import HTMLParser
import json

import pytest

from dashboard import generator as dashboard


def write_report(root, key, value):
    path = root / "reports" / dashboard.SOURCES[key]
    path.parent.mkdir(exist_ok=True)
    path.write_text(json.dumps(value), encoding="utf-8")
    return path


def test_recorded_reports_and_scenario_provenance():
    reports, problems = dashboard.load_reports(dashboard.ROOT)
    assert not problems
    assert dashboard.full_runs(reports, problems) == 3
    assert dashboard.scenario_count(dashboard.ROOT, reports) == 50
    assert reports["SEC-002"]["summary"] == {"total": 12, "PASS": 1, "FAIL": 0, "ERROR": 0, "SKIPPED": 11}
    assert reports["SEC-002C"]["summary"]["SKIPPED"] == 9


def test_metrics_agree_with_recorded_outcomes():
    reports, _ = dashboard.load_reports(dashboard.ROOT)
    det = reports["SEC-003"]["metrics"]
    ai = reports["SEC-004"]
    assert dashboard.matrix_accuracy(det) == 1
    assert dashboard.matrix_accuracy(ai["metrics"], ai["attempted"]) == pytest.approx(26 / 35)
    assert dashboard.unsupported(ai["metrics"]) == 8
    pair = reports["SEC-005"]["paired"]["baseline"]
    assert dashboard.stability(pair) == pytest.approx(4 / 15)
    assert pair["vulnerable_to_secure_on_vulnerable_truth"] == 4
    section = dashboard.reliability(reports["SEC-005B"])
    assert "Historical cohort" in section and "Independent cohort" in section
    assert "40.0%</td><td>3</td><td>0</td><td>4" in section


@pytest.mark.parametrize("bad, message", [
    ("{broken", "Unreadable or malformed"),
    ("[]", "Unsupported or malformed schema"),
    ('{"schema_version": true}', "Unsupported or malformed schema"),
    ('{"schema_version": 1, "metrics": [], "results": {}}', "Malformed report structure"),
])
def test_malformed_and_missing_reports(tmp_path, bad, message):
    path = write_report(tmp_path, "SEC-003", {})
    path.write_text(bad, encoding="utf-8")
    reports, problems = dashboard.load_reports(tmp_path)
    assert reports["SEC-003"] == {}
    assert problems["SEC-003"] == message
    assert problems["SEC-004"] == "Missing"
    html = dashboard.render(tmp_path)
    assert message in html
    assert "N/A" in html
    assert "No recorded rows available" in html


def test_undefined_metrics_keep_zero_distinct_from_missing():
    assert dashboard.pct(None) == "N/A"
    assert dashboard.pct(float("nan")) == "N/A"
    assert dashboard.pct(False) == "N/A"
    assert dashboard.pct(0) == "0.0%"
    assert dashboard.matrix_accuracy({"confusion_matrix": {}}) is None
    matrix = {key: dict.fromkeys(dashboard.LABELS, 0) for key in dashboard.LABELS}
    assert dashboard.matrix_accuracy({"confusion_matrix": matrix}) is None
    assert dashboard.stability({"classification_change_rate": None}) is None
    reports, _ = dashboard.load_reports(dashboard.ROOT)
    assert "0.0%</td><td>N/A</td><td>N/A</td><td>N/A" in dashboard.robustness(reports["SEC-005"])


def test_html_escapes_text_and_attributes():
    value = '<img src=x onerror="alert(1)"> & \''
    html = dashboard.table(value, (value,), [(value,)])
    assert "<img" not in html
    assert "&lt;img" in html
    assert "&quot;alert(1)&quot;" in html
    assert "&amp;" in html and "&#x27;" in html


def test_malicious_report_values_do_not_reach_html(tmp_path):
    payload = '</script><img src="https://invalid.example" onerror="alert(1)">'
    write_report(tmp_path, "SEC-002", {
        "schema_version": 1, "execution_mode": payload, "summary": {},
        "results": [{"test_id": "SEC-002-001", "status": payload, "description": payload, "owasp_category": payload}],
    })
    write_report(tmp_path, "SEC-004", {
        "schema_version": 1, "model": {"identifier": payload, "digest": payload},
        "fixtures": {"dataset": payload}, "metrics": {}, "deterministic_baseline": {},
        "results": [{"id": payload, "confidence": payload, "predicted": [payload], "status": payload}],
    })
    html = dashboard.render(tmp_path)
    assert html.count("<script>") == html.count("</script>") == 1
    assert "invalid.example" not in html
    assert "onerror" not in html
    assert "N/A" in html


def test_public_projection_omits_sensitive_fields(tmp_path):
    write_report(tmp_path, "SEC-002", {
        "schema_version": 1, "execution_mode": "live_health", "summary": {},
        "target": "http://user:credential-sentinel@machine-sentinel",
        "results": [{"test_id": "SEC-002-001", "status": "PASS", "evidence": {"secret": "credential-sentinel"}}],
    })
    write_report(tmp_path, "SEC-004", {
        "schema_version": 1, "model": {"identifier": "qwen3:4b", "hostname": "machine-sentinel"},
        "metrics": {}, "deterministic_baseline": {},
        "results": [{"id": "SEC-003-001", "predicted": "secure", "raw_response": "response-sentinel"}],
    })
    html = dashboard.render(tmp_path)
    assert "SEC-003-001" in html and "qwen3:4b" in html and ">PASS</span>" in html
    for secret in ("credential-sentinel", "machine-sentinel", "response-sentinel"):
        assert secret not in html


class DashboardHTML(HTMLParser):
    def __init__(self):
        super().__init__()
        self.sections = set()
        self.links = set()
        self.resources = []
        self.policy = ""
        self.inline = {}
        self.current = None

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == "section":
            self.sections.add(attrs["id"])
        if tag == "a":
            self.links.add(attrs["href"])
        if "src" in attrs or tag == "link":
            self.resources.append(attrs.get("src", attrs.get("href")))
        if tag == "meta" and attrs.get("http-equiv") == "Content-Security-Policy":
            self.policy = attrs["content"]
        if tag in ("style", "script"):
            self.current = tag
            self.inline[tag] = ""

    def handle_data(self, data):
        if self.current:
            self.inline[self.current] += data

    def handle_endtag(self, tag):
        if tag == self.current:
            self.current = None


def test_generates_offline_document_with_hashed_assets(tmp_path):
    output = tmp_path / "nested" / "index.html"
    dashboard.generate(dashboard.ROOT, output)
    html = output.read_text(encoding="utf-8")
    assert html == dashboard.render(dashboard.ROOT)
    parser = DashboardHTML()
    parser.feed(html)
    assert len(parser.sections) == 8
    assert {f"#{section}" for section in parser.sections} <= parser.links
    assert parser.resources == ["data:,"]
    directives = dict(directive.split(maxsplit=1) for directive in parser.policy.split("; "))
    for name in ("script", "style"):
        digest = base64.b64encode(hashlib.sha256(parser.inline[name].encode()).digest()).decode()
        assert directives[f"{name}-src"] == f"'sha256-{digest}'"
    assert directives["default-src"] == "'none'"
    assert directives["connect-src"] == "'none'"
    assert directives["img-src"] == "data:"
    assert set(directives) == {
        "default-src", "script-src", "style-src", "base-uri",
        "form-action", "object-src", "connect-src", "img-src",
    }
    assert "innerHTML" not in parser.inline["script"]
    assert "eval(" not in parser.inline["script"]

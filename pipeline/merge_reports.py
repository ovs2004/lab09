#!/usr/bin/env python3
"""Merge exported Semgrep, Checkov, Dependency-Check, Trivy and ZAP JSON reports.

Missing reports are explicitly marked as missing: a skipped job is not a clean scan.
"""

import json
from datetime import datetime, timezone
from pathlib import Path

from jinja2 import Environment

ROOT = Path(__file__).resolve().parent
ARTIFACTS = ROOT / "artifacts"
OUT = ROOT / "unified-report.html"
MAX_ROWS = 150


def load_report(artifact: str, name: str, local: str):
    paths = sorted((ARTIFACTS / artifact).rglob(name)) if (ARTIFACTS / artifact).exists() else []
    fallback = ROOT / local
    if not paths and fallback.is_file():
        paths = [fallback]
    if not paths:
        return None, "Missing artifact (scan failed, skipped or report not uploaded)"
    try:
        return json.loads(paths[0].read_text(encoding="utf-8")), str(paths[0].relative_to(ROOT))
    except (OSError, ValueError, UnicodeError) as exc:
        return None, f"Unreadable report: {type(exc).__name__}"


def item(severity: str, title: str, location: str, detail: str = ""):
    return {"severity": severity, "title": title, "location": location, "detail": detail}


def semgrep():
    data, status = load_report("sast-reports", "semgrep-report.json", "sast/semgrep-report.json")
    if data is None:
        return {"name": "Semgrep", "present": False, "status": status, "items": [], "summary": "Not available"}
    findings = data.get("results", [])
    return {
        "name": "Semgrep", "present": True, "status": status,
        "summary": f"{len(findings)} findings; {len(data.get('errors', []))} errors",
        "items": [item(f.get("extra", {}).get("severity", "UNKNOWN"),
                       f.get("check_id", "rule unknown"),
                       f"{f.get('path', '')}:{f.get('start', {}).get('line', '?')}",
                       f.get("extra", {}).get("message", "")) for f in findings],
    }


def checkov():
    data, status = load_report("sast-reports", "checkov-report.json", "sast/checkov-report.json")
    if data is None:
        return {"name": "Checkov", "present": False, "status": status, "items": [], "summary": "Not available"}
    if isinstance(data, list):
        data = data[0] if data else {}
    result = data.get("results", {})
    failed = result.get("failed_checks", [])
    passed = result.get("passed_checks", [])
    return {
        "name": "Checkov", "present": True, "status": status,
        "summary": f"{len(failed)} failed; {len(passed)} passed",
        "items": [item("FAILED", x.get("check_id", "unknown"),
                       x.get("file_path", x.get("repo_file_path", "")),
                       x.get("check_name", "")) for x in failed],
    }


def sca():
    data, status = load_report("sca-reports", "dependency-check-report.json", "sca/dependency-check-report.json")
    if data is None:
        return {"name": "OWASP Dependency-Check", "present": False, "status": status, "items": [], "summary": "Not available"}
    dependencies = data.get("dependencies", [])
    findings = []
    for dep in dependencies:
        for v in dep.get("vulnerabilities", []):
            ratings = v.get("cvssv3", {}) or {}
            score = ratings.get("baseScore", "N/A")
            findings.append(item(v.get("severity", "UNKNOWN"), v.get("name", "CVE"),
                                 dep.get("fileName", "unknown package"), f"CVSS v3: {score}"))
    return {"name": "OWASP Dependency-Check", "present": True, "status": status,
            "summary": f"{len(dependencies)} dependencies; {len(findings)} CVE matches",
            "items": findings}


def trivy():
    data, status = load_report("trivy-report", "trivy-report.json", "trivy-report.json")
    if data is None:
        return {"name": "Trivy", "present": False, "status": status, "items": [], "summary": "Not available"}
    findings = []
    for result in data.get("Results", []):
        for v in result.get("Vulnerabilities") or []:
            findings.append(item(v.get("Severity", "UNKNOWN"), v.get("VulnerabilityID", "CVE"),
                                 result.get("Target", "") + ": " + v.get("PkgName", ""),
                                 f"{v.get('InstalledVersion', '')} -> {v.get('FixedVersion') or 'no fix listed'}"))
    return {"name": "Trivy", "present": True, "status": status,
            "summary": f"{len(findings)} reported vulnerabilities", "items": findings}


def zap():
    data, status = load_report("dast-reports", "zap-report.json", "dast/reports/zap-report.json")
    if data is None:
        return {"name": "OWASP ZAP", "present": False, "status": status, "items": [], "summary": "Not available"}
    alerts = [a for site in data.get("site", []) for a in site.get("alerts", [])]
    levels = {"3": "HIGH", "2": "MEDIUM", "1": "LOW", "0": "INFO"}
    findings = []
    for a in alerts:
        instances = a.get("instances", [])
        loc = instances[0].get("uri", "") if instances else ""
        findings.append(item(levels.get(str(a.get("riskcode")), "UNKNOWN"),
                             a.get("name") or a.get("alert", "unknown"), loc,
                             f"CWE: {a.get('cweid', 'N/A')}; instances: {len(instances)}"))
    return {"name": "OWASP ZAP", "present": True, "status": status,
            "summary": f"{len(alerts)} alert categories", "items": findings}


HTML = """<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Lab09 — DevSecOps Unified Security Report</title>
<style>
body{max-width:1100px;margin:40px auto;padding:0 20px;font:15px/1.55 system-ui,Arial,sans-serif;color:#142231}
h1{font-size:30px}h2{border-top:1px solid #d6dde4;padding-top:22px;margin-top:35px}
small,.muted{color:#65717f}.ok{color:#117747}.bad{color:#a72424}
table{border-collapse:collapse;width:100%;margin:12px 0 20px}th,td{padding:10px;border:1px solid #dce1e5;text-align:left;vertical-align:top;word-break:break-word}
th{background:#edf1f5}tr:nth-child(even){background:#fafbfc}code{background:#f0f3f6;padding:2px 4px}
</style></head><body>
<h1>Lab09 — DevSecOps Unified Security Report</h1>
<p class="muted">Generated at {{ generated }} UTC. Missing reports are not interpreted as zero findings.</p>
<table><thead><tr><th>Scanner</th><th>Status</th><th>Summary</th></tr></thead><tbody>
{% for s in sections %}<tr><td>{{ s.name }}</td><td class="{{ 'ok' if s.present else 'bad' }}">{{ 'Report available' if s.present else 'Missing report' }}</td><td>{{ s.summary }}</td></tr>{% endfor %}
</tbody></table>
{% for s in sections %}
<h2>{{ s.name }}</h2><p>{{ s.summary }}. <small>Source: {{ s.status }}</small></p>
{% if not s.present %}<p class="bad">No scan result available: this does NOT mean the scan was clean.</p>
{% elif s["items"] %}
<table><thead><tr><th>Severity</th><th>Rule / CVE / alert</th><th>File / URL / dependency</th><th>Details</th></tr></thead><tbody>
{% for f in s["items"][:max_rows] %}<tr><td>{{ f.severity }}</td><td>{{ f.title }}</td><td>{{ f.location }}</td><td>{{ f.detail }}</td></tr>{% endfor %}
</tbody></table>
{% if s["items"]|length > max_rows %}<p class="muted">Showing first {{ max_rows }} of {{ s["items"]|length }} entries.</p>{% endif %}
{% else %}<p>No findings in this scanner's exported JSON.</p>{% endif %}
{% endfor %}
</body></html>"""


def main():
    sections = [semgrep(), checkov(), sca(), trivy(), zap()]
    html = Environment(autoescape=True).from_string(HTML).render(
        generated=datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S"),
        sections=sections, max_rows=MAX_ROWS,
    )
    OUT.write_text(html, encoding="utf-8")
    for s in sections:
        print(f"{s['name']}: {s['summary']} ({'available' if s['present'] else 'MISSING'})")
    print(f"Unified report: {OUT}")


if __name__ == "__main__":
    main()

"""Build SonarQube reports from selected scanner findings without source snippets."""

import json
import re
from pathlib import PurePosixPath

HADOLINT_SEVERITY = {
    "ERROR": ("CRITICAL", "HIGH"),
    "WARNING": ("MAJOR", "MEDIUM"),
    "INFO": ("MINOR", "LOW"),
    "STYLE": ("INFO", "LOW"),
}
SEMGREP_LEVEL = {
    "ERROR": "error",
    "HIGH": "error",
    "CRITICAL": "error",
    "WARNING": "warning",
    "MEDIUM": "warning",
}


def repository_path(value):
    if not isinstance(value, str) or not value or ":" in value or "\\" in value:
        return None
    path = PurePosixPath(value)
    if path.is_absolute() or ".." in path.parts or not path.parts:
        return None
    return path.as_posix()


def is_secret_finding(extra, metadata):
    if extra.get("is_secret") or extra.get("validation_state") not in (
        None,
        "NO_VALIDATOR",
    ):
        return True
    if metadata.get("is_secret") or metadata.get("secret_detection"):
        return True
    for field in (
        "product",
        "category",
        "subcategory",
        "technology",
        "tags",
        "rule_type",
    ):
        values = metadata.get(field, [])
        if isinstance(values, str):
            values = [values]
        if not isinstance(values, list):
            continue
        for value in values:
            if isinstance(value, str) and {
                "secret",
                "secrets",
                "credential",
                "credentials",
            }.intersection(re.findall(r"[a-z0-9]+", value.lower())):
                return True
    return False


def semgrep_sarif(report):
    rules = {}
    results = []
    for finding in report["results"]:
        extra = finding["extra"]
        metadata = extra.get("metadata") or {}
        if metadata.get("category") != "security" or is_secret_finding(extra, metadata):
            continue
        path = repository_path(finding["path"])
        if path is None:
            continue
        rule_id = finding["check_id"]
        level = SEMGREP_LEVEL.get(extra.get("severity"), "note")
        rules[rule_id] = {
            "id": rule_id,
            "defaultConfiguration": {"level": level},
        }
        location = {
            "artifactLocation": {"uri": path},
            "region": {"startLine": finding["start"]["line"]},
        }
        # Do not copy source lines, metavariables, or interpolated rule messages.
        results.append(
            {
                "ruleId": rule_id,
                "level": level,
                "message": {"text": f"Semgrep security rule: {rule_id}"},
                "locations": [{"physicalLocation": location}],
            }
        )
    return {
        "version": "2.1.0",
        "runs": [
            {
                "tool": {"driver": {"name": "Semgrep", "rules": list(rules.values())}},
                "results": results,
            }
        ],
    }


def hadolint_issues(report):
    rules = {}
    issues = []
    for finding in report:
        path = repository_path(finding["file"])
        if path is None:
            continue
        rule_id = finding["code"]
        severity, impact = HADOLINT_SEVERITY.get(
            finding["level"].upper(), HADOLINT_SEVERITY["WARNING"]
        )
        rules[rule_id] = {
            "id": rule_id,
            "name": f"Hadolint {rule_id}",
            "description": f"Dockerfile guidance from Hadolint rule {rule_id}.",
            "engineId": "hadolint",
            "cleanCodeAttribute": "CONVENTIONAL",
            "type": "CODE_SMELL",
            "severity": severity,
            "impacts": [{"softwareQuality": "MAINTAINABILITY", "severity": impact}],
        }
        issues.append(
            {
                "ruleId": rule_id,
                "primaryLocation": {
                    "filePath": path,
                    "message": finding["message"],
                    "textRange": {"startLine": finding["line"]},
                },
            }
        )
    return {"rules": list(rules.values()), "issues": issues}


def render_report(tool, raw_output):
    report = json.loads(raw_output)
    if tool == "semgrep":
        return "semgrep.sarif", semgrep_sarif(report)
    if tool == "hadolint" and isinstance(report, list):
        return "hadolint.json", hadolint_issues(report)
    raise ValueError(f"Unexpected report format for {tool}")

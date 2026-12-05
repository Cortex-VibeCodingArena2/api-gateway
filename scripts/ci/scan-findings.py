#!/usr/bin/env python3
"""Run a scanner command and normalize findings into ci-findings/<tool>.json."""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from pathlib import Path

from sonar_external_reports import render_report


def parse_findings(tool: str, raw_text: str) -> list[dict]:
    findings: list[dict] = []
    if not raw_text.strip():
        return findings
    try:
        data = json.loads(raw_text)
    except json.JSONDecodeError:
        return [{"tool": tool, "severity": "INFO", "message": f"Invalid JSON output from {tool}"}]

    if tool == "gitleaks" and isinstance(data, list):
        for item in data:
            findings.append(
                {
                    "tool": "gitleaks",
                    "rule": item.get("RuleID"),
                    "severity": "CRITICAL",
                    "file": item.get("File"),
                    "line": item.get("StartLine"),
                    "message": item.get("Description"),
                }
            )
    elif tool == "semgrep" and isinstance(data, dict):
        for res in data.get("results", []):
            rule_id = res.get("check_id")
            findings.append(
                {
                    "tool": "semgrep",
                    "rule": rule_id,
                    "severity": (res.get("extra") or {}).get("severity", "WARNING"),
                    "file": res.get("path"),
                    "line": (res.get("start") or {}).get("line"),
                    "message": f"Semgrep rule: {rule_id}",
                }
            )
    elif tool == "trivy" and isinstance(data, dict):
        for result in data.get("Results", []):
            target = result.get("Target")
            for vuln in result.get("Vulnerabilities") or []:
                findings.append(
                    {
                        "tool": "trivy",
                        "rule": vuln.get("VulnerabilityID"),
                        "severity": vuln.get("Severity", "UNKNOWN"),
                        "file": target,
                        "package": vuln.get("PkgName"),
                        "installed": vuln.get("InstalledVersion"),
                        "fixed": vuln.get("FixedVersion"),
                        "message": vuln.get("Title") or vuln.get("Description"),
                    }
                )
            for secret in result.get("Secrets") or []:
                findings.append(
                    {
                        "tool": "trivy-secret",
                        "rule": secret.get("RuleID"),
                        "severity": secret.get("Severity", "CRITICAL"),
                        "file": target,
                        "line": secret.get("StartLine"),
                        "message": secret.get("Title"),
                    }
                )
    elif tool == "hadolint" and isinstance(data, list):
        for item in data:
            findings.append(
                {
                    "tool": "hadolint",
                    "rule": item.get("code"),
                    "severity": str(item.get("level", "warning")).upper(),
                    "file": item.get("file"),
                    "line": item.get("line"),
                    "message": item.get("message"),
                }
            )
    elif tool in ("checkov", "checkov-k8s"):
        reports = data if isinstance(data, list) else [data]
        for rep in reports:
            for item in (rep.get("results") or {}).get("failed_checks", []):
                findings.append(
                    {
                        "tool": tool,
                        "rule": item.get("check_id"),
                        "severity": item.get("severity") or "MEDIUM",
                        "file": item.get("file_path"),
                        "line": (item.get("file_line_range") or [None])[0],
                        "message": item.get("check_name"),
                    }
                )
    elif tool == "npm" and isinstance(data, dict):
        for pkg, info in (data.get("vulnerabilities") or {}).items():
            findings.append(
                {
                    "tool": "npm-audit",
                    "rule": pkg,
                    "severity": str(info.get("severity", "unknown")).upper(),
                    "file": "package-lock.json",
                    "message": f"{pkg}: {info.get('severity')} vulnerability",
                }
            )
    elif tool == "pip-audit" and isinstance(data, dict):
        for dep in data.get("dependencies", []):
            for vuln in dep.get("vulns", []):
                findings.append(
                    {
                        "tool": "pip-audit",
                        "rule": vuln.get("id"),
                        "severity": "HIGH",
                        "file": "pyproject.toml",
                        "package": dep.get("name"),
                        "message": vuln.get("description"),
                    }
                )
    elif tool == "zap" and isinstance(data, dict):
        for site in data.get("site", []):
            for alert in site.get("alerts", []):
                findings.append(
                    {
                        "tool": "zap",
                        "rule": str(alert.get("pluginid")),
                        "severity": alert.get("riskdesc", "INFO"),
                        "file": site.get("@name"),
                        "message": alert.get("name"),
                    }
                )
    return findings


def print_semgrep_diagnostics(findings: list[dict], exit_code: int) -> None:
    print(f"[semgrep] Scan exited with status {exit_code}.", file=sys.stderr)
    for finding in findings:
        path, line, rule = (finding.get(key) for key in ("file", "line", "rule"))
        if isinstance(path, str) and type(line) is int and isinstance(rule, str):
            # Escape controls from scanner-controlled fields and never log the match.
            print(f"[semgrep] {path!r}:{line}: {rule!r}", file=sys.stderr)


def print_trivy_diagnostics(findings: list[dict], exit_code: int) -> None:
    print(f"[trivy] Scan exited with status {exit_code}.", file=sys.stderr)
    for finding in findings:
        path = finding.get("file")
        rule = finding.get("rule")
        severity = finding.get("severity")
        if isinstance(path, str) and isinstance(rule, str):
            print(f"[trivy] {path!r}: {rule!r} ({severity!r})", file=sys.stderr)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "tool",
        choices=(
            "checkov",
            "checkov-k8s",
            "gitleaks",
            "hadolint",
            "npm",
            "pip-audit",
            "semgrep",
            "trivy",
            "zap",
        ),
    )
    parser.add_argument("--report", default="")
    parser.add_argument("--sonar-report", action="store_true")
    options = sys.argv[1:]
    cmd = []
    if "--" in options:
        separator = options.index("--")
        options, cmd = options[:separator], options[separator + 1 :]
    args = parser.parse_args(options)
    if not cmd and not args.report:
        parser.error("provide --report or a command after --")

    exit_code = 0
    raw_output = ""
    if cmd:
        proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
        exit_code = proc.returncode
        raw_output = proc.stdout
        if proc.stderr:
            if args.tool in ("semgrep", "gitleaks", "trivy"):
                print(
                    f"[scan-findings] {args.tool} stderr suppressed ({len(proc.stderr)} bytes).",
                    file=sys.stderr,
                )
            else:
                sys.stderr.write(proc.stderr)

    if args.report:
        try:
            raw_output = Path(args.report).read_text(encoding="utf-8")
        except OSError as exc:
            print(f"[scan-findings] Cannot read report: {exc}", file=sys.stderr)
            return exit_code or 1

    findings = parse_findings(args.tool, raw_output)
    if args.tool == "semgrep" and args.sonar_report and exit_code:
        print_semgrep_diagnostics(findings, exit_code)
    elif args.tool == "trivy" and exit_code:
        print_trivy_diagnostics(findings, exit_code)
    out_dir = Path("ci-findings")
    out_dir.mkdir(parents=True, exist_ok=True)
    payload = {
        "tool": args.tool,
        "repository": os.environ.get("CI_FINDINGS_SOURCE_REPOSITORY")
        or os.environ.get("GITHUB_REPOSITORY", ""),
        "commit": os.environ.get("CI_FINDINGS_SOURCE_COMMIT")
        or os.environ.get("GITHUB_SHA", ""),
        "count": len(findings),
        "findings": findings,
    }
    (out_dir / f"{args.tool}.json").write_text(
        json.dumps(payload, indent=2), encoding="utf-8"
    )
    print(f"[scan-findings] {args.tool}: {len(findings)} finding(s) written.")
    if args.sonar_report:
        try:
            name, report = render_report(args.tool, raw_output)
        except (KeyError, TypeError, ValueError):
            print(
                f"[scan-findings] Invalid {args.tool} report for SonarQube.",
                file=sys.stderr,
            )
            return exit_code or 1
        sonar_dir = out_dir / "sonar"
        sonar_dir.mkdir(exist_ok=True)
        (sonar_dir / name).write_text(json.dumps(report), encoding="utf-8")
    return exit_code


if __name__ == "__main__":
    sys.exit(main())

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

CI_SCRIPTS = Path(__file__).resolve().parents[1]


class SonarExternalReportTests(unittest.TestCase):
    def run_scan(self, tool, report, status=0):
        with tempfile.TemporaryDirectory() as directory:
            result = subprocess.run(
                [
                    sys.executable,
                    str(CI_SCRIPTS / "scan-findings.py"),
                    tool,
                    "--sonar-report",
                    "--",
                    sys.executable,
                    "-c",
                    f"print({json.dumps(report)!r}); raise SystemExit({status})",
                ],
                cwd=directory,
                capture_output=True,
                text=True,
                check=False,
            )
            outputs = {
                path.name: json.loads(path.read_text(encoding="utf-8"))
                for path in (Path(directory) / "ci-findings" / "sonar").glob("*")
            }
            raw_finding = Path(directory) / "ci-findings" / f"{tool}.json"
            self._last_raw = (
                json.loads(raw_finding.read_text(encoding="utf-8"))
                if raw_finding.exists()
                else None
            )
            return result, outputs

    def test_semgrep_exports_only_security_and_no_source_content(self):
        finding = {
            "check_id": "ts.fixture",
            "path": "./src/app.ts",
            "start": {"line": 4},
            "extra": {
                "message": "sensitive fixture detail",
                "lines": "sensitive fixture detail",
                "severity": "ERROR",
                "validation_state": "NO_VALIDATOR",
                "metadata": {"category": "security"},
            },
        }
        report = {
            "results": [
                finding,
                {**finding, "path": "../outside.ts"},
                {**finding, "extra": {**finding["extra"], "is_secret": True}},
                {
                    **finding,
                    "check_id": "secret-metadata-only",
                    "extra": {
                        **finding["extra"],
                        "metadata": {"category": "security", "product": "secrets"},
                    },
                },
                {
                    **finding,
                    "check_id": "credential-subcategory-only",
                    "extra": {
                        **finding["extra"],
                        "metadata": {
                            "category": "security",
                            "subcategory": ["hardcoded-credentials"],
                        },
                    },
                },
                {**finding, "extra": {**finding["extra"], "metadata": {}}},
            ],
        }
        result, outputs = self.run_scan("semgrep", report, status=1)
        self.assertEqual(result.returncode, 1, result.stderr)
        sarif = outputs["semgrep.sarif"]
        self.assertEqual(sarif["version"], "2.1.0")
        run = sarif["runs"][0]
        self.assertEqual(len(run["results"]), 1)
        self.assertEqual(run["tool"]["driver"]["rules"][0]["id"], "ts.fixture")
        location = run["results"][0]["locations"][0]["physicalLocation"]
        self.assertEqual(location["artifactLocation"]["uri"], "src/app.ts")
        self.assertEqual(location["region"], {"startLine": 4})
        self.assertNotIn("sensitive fixture detail", json.dumps(sarif))
        self.assertNotIn("sensitive fixture detail", json.dumps(self._last_raw))

    def test_blocking_nonsecurity_semgrep_finding_is_logged_without_source(self):
        report = {
            "results": [
                {
                    "check_id": "fixture.rule",
                    "path": "example.ts\n::warning::fixture",
                    "start": {"line": 4},
                    "extra": {
                        "message": "sensitive fixture detail",
                        "severity": "ERROR",
                        "metadata": {"category": "correctness"},
                    },
                },
            ],
        }
        result, outputs = self.run_scan("semgrep", report, status=1)
        self.assertEqual(result.returncode, 1)
        self.assertIn(
            r"'example.ts\n::warning::fixture':4: 'fixture.rule'", result.stderr
        )
        self.assertNotIn("\n::warning::", result.stderr)
        self.assertNotIn("sensitive fixture detail", result.stderr)
        self.assertEqual(outputs["semgrep.sarif"]["runs"][0]["results"], [])

    def test_hadolint_exports_one_maintainability_rule_for_multiple_findings(self):
        finding = {
            "code": "DL3015",
            "file": "Dockerfile",
            "line": 8,
            "level": "warning",
            "message": "Use --no-install-recommends",
        }
        result, outputs = self.run_scan("hadolint", [finding, {**finding, "line": 30}])
        self.assertEqual(result.returncode, 0, result.stderr)
        report = outputs["hadolint.json"]
        self.assertEqual(len(report["rules"]), 1)
        self.assertEqual(report["rules"][0]["type"], "CODE_SMELL")
        self.assertEqual(
            report["rules"][0]["impacts"][0]["softwareQuality"], "MAINTAINABILITY"
        )
        self.assertEqual(
            [issue["ruleId"] for issue in report["issues"]], ["DL3015", "DL3015"]
        )
        self.assertEqual(
            report["issues"][1]["primaryLocation"]["textRange"], {"startLine": 30}
        )

    def test_invalid_report_does_not_become_an_empty_success(self):
        result, outputs = self.run_scan("semgrep", {"unexpected": []})
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(outputs)

    def test_empty_valid_reports_are_written(self):
        result, outputs = self.run_scan("semgrep", {"results": []})
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(outputs["semgrep.sarif"]["runs"][0]["results"], [])
        result, outputs = self.run_scan("hadolint", [])
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(outputs["hadolint.json"], {"rules": [], "issues": []})

    def test_non_json_scanner_output_is_not_leaked_to_findings(self):
        with tempfile.TemporaryDirectory() as directory:
            result = subprocess.run(
                [
                    sys.executable,
                    str(CI_SCRIPTS / "scan-findings.py"),
                    "semgrep",
                    "--",
                    sys.executable,
                    "-c",
                    "import sys; sys.stderr.write('STDERR_SECRET=abcd\\n'); print('SECRET_LEAK_TOKEN=12345')",
                ],
                cwd=directory,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertNotIn("STDERR_SECRET", result.stderr)
            written = (Path(directory) / "ci-findings" / "semgrep.json").read_text(
                encoding="utf-8"
            )
            self.assertNotIn("SECRET_LEAK_TOKEN", written)

    def test_trivy_secret_match_and_stderr_are_not_leaked(self):
        report = {
            "Results": [
                {
                    "Target": "dist/config.js",
                    "Secrets": [
                        {
                            "RuleID": "generic-api-key",
                            "Severity": "CRITICAL",
                            "StartLine": 12,
                            "Title": "Generic API Key",
                            "Match": "RAW_SECRET_VALUE_9999",
                        }
                    ],
                }
            ]
        }
        with tempfile.TemporaryDirectory() as directory:
            result = subprocess.run(
                [
                    sys.executable,
                    str(CI_SCRIPTS / "scan-findings.py"),
                    "trivy",
                    "--",
                    sys.executable,
                    "-c",
                    f"import sys; sys.stderr.write('RAW_STDERR_SECRET\\n'); print({json.dumps(report)!r}); raise SystemExit(1)",
                ],
                cwd=directory,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(result.returncode, 1)
            self.assertNotIn("RAW_STDERR_SECRET", result.stderr)
            self.assertNotIn("RAW_SECRET_VALUE_9999", result.stderr)
            self.assertIn("generic-api-key", result.stderr)
            written = (Path(directory) / "ci-findings" / "trivy.json").read_text(
                encoding="utf-8"
            )
            self.assertNotIn("RAW_SECRET_VALUE_9999", written)

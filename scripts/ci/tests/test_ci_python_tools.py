import base64
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

CI_SCRIPTS = Path(__file__).resolve().parents[1]
if str(CI_SCRIPTS) not in sys.path:
    sys.path.insert(0, str(CI_SCRIPTS))


def load_module(name: str, filename: str):
    spec = importlib.util.spec_from_file_location(name, CI_SCRIPTS / filename)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


scan_findings = load_module("scan_findings", "scan-findings.py")


class ScanFindingsParserTests(unittest.TestCase):
    def test_parse_empty_and_invalid_json(self):
        self.assertEqual(scan_findings.parse_findings("gitleaks", "   \n"), [])
        invalid = scan_findings.parse_findings("trivy", "{not-json")
        self.assertEqual(
            invalid,
            [{"tool": "trivy", "severity": "INFO", "message": "Invalid JSON output from trivy"}],
        )

    def test_parse_all_supported_scanner_formats(self):
        self.assertEqual(
            scan_findings.parse_findings(
                "gitleaks",
                json.dumps([{"RuleID": "aws-key", "File": "a.env", "StartLine": 3, "Description": "Leak"}]),
            ),
            [{"tool": "gitleaks", "rule": "aws-key", "severity": "CRITICAL", "file": "a.env", "line": 3, "message": "Leak"}],
        )

        trivy_raw = json.dumps(
            {
                "Results": [
                    {
                        "Target": "package-lock.json",
                        "Vulnerabilities": [
                            {
                                "VulnerabilityID": "CVE-2026-0001",
                                "Severity": "HIGH",
                                "PkgName": "lodash",
                                "InstalledVersion": "4.17.20",
                                "FixedVersion": "4.17.21",
                                "Title": "Prototype pollution",
                            }
                        ],
                        "Secrets": [
                            {
                                "RuleID": "private-key",
                                "Severity": "CRITICAL",
                                "StartLine": 9,
                                "Title": "Private key",
                            }
                        ],
                    }
                ]
            }
        )
        trivy_parsed = scan_findings.parse_findings("trivy", trivy_raw)
        self.assertEqual(len(trivy_parsed), 2)
        self.assertEqual(trivy_parsed[0]["tool"], "trivy")
        self.assertEqual(trivy_parsed[0]["rule"], "CVE-2026-0001")
        self.assertEqual(trivy_parsed[1]["tool"], "trivy-secret")
        self.assertEqual(trivy_parsed[1]["line"], 9)

        checkov_payload = {
            "results": {
                "failed_checks": [
                    {
                        "check_id": "CKV_DOCKER_3",
                        "severity": None,
                        "file_path": "/Dockerfile",
                        "file_line_range": [1, 20],
                        "check_name": "Ensure USER set",
                    }
                ]
            }
        }
        for raw in (json.dumps(checkov_payload), json.dumps([checkov_payload])):
            parsed = scan_findings.parse_findings("checkov", raw)
            self.assertEqual(len(parsed), 1)
            self.assertEqual(parsed[0]["severity"], "MEDIUM")
            self.assertEqual(parsed[0]["line"], 1)

        npm_parsed = scan_findings.parse_findings(
            "npm",
            json.dumps({"vulnerabilities": {"undici": {"severity": "high"}}}),
        )
        self.assertEqual(
            npm_parsed,
            [{"tool": "npm-audit", "rule": "undici", "severity": "HIGH", "file": "package-lock.json", "message": "undici: high vulnerability"}],
        )

        pip_parsed = scan_findings.parse_findings(
            "pip-audit",
            json.dumps({"dependencies": [{"name": "requests", "vulns": [{"id": "PYSEC-1", "description": "Redirect"}]}]}),
        )
        self.assertEqual(
            pip_parsed,
            [{"tool": "pip-audit", "rule": "PYSEC-1", "severity": "HIGH", "file": "pyproject.toml", "package": "requests", "message": "Redirect"}],
        )

        zap_parsed = scan_findings.parse_findings(
            "zap",
            json.dumps({"site": [{"@name": "http://127.0.0.1:8080", "alerts": [{"pluginid": 10021, "riskdesc": "Low (Medium)", "name": "X-Content-Type-Options"}]}]}),
        )
        self.assertEqual(
            zap_parsed,
            [{"tool": "zap", "rule": "10021", "severity": "Low (Medium)", "file": "http://127.0.0.1:8080", "message": "X-Content-Type-Options"}],
        )

    def test_cli_report_mode_env_overrides_and_errors(self):
        with tempfile.TemporaryDirectory() as directory:
            tmp = Path(directory)
            report = tmp / "zap.json"
            report.write_text(
                json.dumps({"site": [{"@name": "http://svc", "alerts": [{"pluginid": "10038", "name": "CSP"}]}]}),
                encoding="utf-8",
            )
            env = {
                **os.environ,
                "CI_FINDINGS_SOURCE_REPOSITORY": "cortex/test-repo",
                "CI_FINDINGS_SOURCE_COMMIT": "deadbeef1234",
            }
            res = subprocess.run(
                [sys.executable, str(CI_SCRIPTS / "scan-findings.py"), "zap", "--report", str(report)],
                cwd=tmp,
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            written = json.loads((tmp / "ci-findings" / "zap.json").read_text(encoding="utf-8"))
            self.assertEqual(written["repository"], "cortex/test-repo")
            self.assertEqual(written["commit"], "deadbeef1234")
            self.assertEqual(written["count"], 1)

            missing = subprocess.run(
                [sys.executable, str(CI_SCRIPTS / "scan-findings.py"), "zap", "--report", str(tmp / "missing.json")],
                cwd=tmp,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(missing.returncode, 1)

            no_args = subprocess.run(
                [sys.executable, str(CI_SCRIPTS / "scan-findings.py"), "zap"],
                cwd=tmp,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(no_args.returncode, 2)


class ExportSonarFindingsTests(unittest.TestCase):
    def test_skips_when_required_config_missing(self):
        with tempfile.TemporaryDirectory() as directory:
            env = {k: v for k, v in os.environ.items() if not k.startswith("SONAR_")}
            res = subprocess.run(
                [sys.executable, str(CI_SCRIPTS / "export-sonar-findings.py")],
                cwd=directory,
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res.returncode, 0)
            self.assertIn("skipping", res.stdout)
            self.assertFalse((Path(directory) / "ci-findings" / "sonarqube.json").exists())

    def test_does_not_follow_redirects(self):
        requests = []

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                requests.append(self.path)
                if self.path.startswith("/api/issues/search?"):
                    self.send_response(302)
                    self.send_header("Location", "/redirect-target")
                    self.end_headers()
                    return
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b'{"issues": []}')

            def log_message(self, *args):
                pass

        with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                with tempfile.TemporaryDirectory() as directory:
                    result = self.run_export(f"http://127.0.0.1:{server.server_port}", directory)
                    self.assertFalse((Path(directory) / "ci-findings" / "sonarqube.json").exists())
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertIn("SonarQube returned HTTP 302", result.stderr)
                self.assertEqual(len(requests), 1)
            finally:
                server.shutdown()
                thread.join()

    def test_rejects_non_http_urls_and_embedded_credentials(self):
        with tempfile.TemporaryDirectory() as directory:
            for host in ("file:///tmp/sonar", "https://user:password@sonar.example"):
                with self.subTest(host=host):
                    result = self.run_export(host, directory)
                    self.assertEqual(result.returncode, 1, result.stderr)
                    self.assertIn("must be an HTTP(S) server URL without credentials", result.stderr)

    def run_export(self, host, directory):
        return subprocess.run(
            [sys.executable, str(CI_SCRIPTS / "export-sonar-findings.py")],
            cwd=directory,
            env={**os.environ, "SONAR_HOST_URL": host, "SONAR_TOKEN": "test-token", "SONAR_PROJECT_KEY": "gateway"},
            capture_output=True,
            text=True,
            check=False,
        )

    def test_exports_issues_using_sonar_properties_fallback(self):
        captured = {}

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                captured["path"] = self.path
                captured["auth"] = self.headers.get("Authorization")
                body = json.dumps(
                    {
                        "issues": [
                            {
                                "rule": "typescript:S1234",
                                "severity": "MAJOR",
                                "component": "repo:src/app.ts",
                                "line": 42,
                                "message": "Avoid complexity",
                            }
                        ]
                    }
                ).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with tempfile.TemporaryDirectory() as directory:
                tmp = Path(directory)
                (tmp / "sonar-project.properties").write_text("sonar.projectKey=cortex-prop-key\n", encoding="utf-8")
                env = {
                    **os.environ,
                    "SONAR_HOST_URL": f"127.0.0.1:{server.server_port}/sonarqube/",
                    "SONAR_TOKEN": "tok_secret_123",
                    "SONAR_PROJECT_KEY": "",
                }
                res = subprocess.run(
                    [sys.executable, str(CI_SCRIPTS / "export-sonar-findings.py")],
                    cwd=tmp,
                    env=env,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(res.returncode, 0, res.stderr)
                expected_auth = "Basic " + base64.b64encode(b"tok_secret_123:").decode("ascii")
                self.assertEqual(captured["auth"], expected_auth)
                self.assertTrue(captured["path"].startswith("/sonarqube/api/issues/search?"))
                self.assertIn("componentKeys=cortex-prop-key", captured["path"])
                self.assertIn("resolved=false", captured["path"])
                payload = json.loads((tmp / "ci-findings" / "sonarqube.json").read_text(encoding="utf-8"))
                self.assertEqual(payload["count"], 1)
                self.assertEqual(payload["findings"][0]["rule"], "typescript:S1234")
                self.assertEqual(payload["findings"][0]["line"], 42)
        finally:
            server.shutdown()
            server.server_close()

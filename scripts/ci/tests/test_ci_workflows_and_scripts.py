import re
import shutil
import subprocess
import unittest
from pathlib import Path

try:
    import yaml
except ImportError:  # Minimal runner images may not ship PyYAML.
    yaml = None

CI_SCRIPTS = Path(__file__).resolve().parents[1]
REPO_ROOT = CI_SCRIPTS.parents[1]


class CiIntegrityTests(unittest.TestCase):
    def test_all_ci_shell_scripts_pass_bash_syntax_check(self):
        scripts = sorted(CI_SCRIPTS.glob("*.sh"))
        self.assertTrue(scripts)
        for script in scripts:
            res = subprocess.run(["bash", "-n", str(script)], capture_output=True, text=True, check=False)
            self.assertEqual(res.returncode, 0, f"{script.name}: {res.stderr}")

    @unittest.skipIf(shutil.which("shellcheck") is None, "shellcheck not installed")
    def test_all_ci_shell_scripts_pass_shellcheck_warnings(self):
        scripts = [str(s) for s in sorted(CI_SCRIPTS.glob("*.sh"))]
        res = subprocess.run(
            ["shellcheck", "--severity=warning", *scripts],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)

    @unittest.skipIf(yaml is None, "PyYAML not installed")
    def test_workflows_parse_as_yaml_and_step_scripts_pass_bash_n(self):
        workflow_paths = sorted(
            list((REPO_ROOT / ".gitea" / "workflows").glob("*.yaml"))
            + list((REPO_ROOT / ".gitea" / "workflow-drafts").glob("*.yaml"))
        )
        self.assertTrue(workflow_paths)
        for path in workflow_paths:
            data = yaml.safe_load(path.read_text(encoding="utf-8"))
            self.assertIsInstance(data, dict, str(path))
            self.assertIn("jobs", data, str(path))
            for job_id, job in data["jobs"].items():
                if not isinstance(job, dict):
                    continue
                for step in job.get("steps", []):
                    if "run" in step and step.get("shell", "bash") in ("bash", "sh"):
                        script = re.sub(r"\$\{\{[^}]*\}\}", "dummy", step["run"])
                        res = subprocess.run(["bash", "-n"], input=script, capture_output=True, text=True, check=False)
                        self.assertEqual(res.returncode, 0, f"{path.name}:{job_id}: {res.stderr}")

    @unittest.skipIf(yaml is None, "PyYAML not installed")
    def test_dev_deployment_is_blocking_but_does_not_gate_smoke_tests(self):
        workflow = REPO_ROOT / ".gitea" / "workflows" / "ci-cd-dev.yaml"
        jobs = yaml.safe_load(workflow.read_text(encoding="utf-8"))["jobs"]
        deploy = jobs["deploy-dev"]
        self.assertIn("build-and-publish", deploy["needs"])
        self.assertFalse(deploy.get("continue-on-error", False))
        self.assertIn("update-argocd-tag.sh dev", deploy["steps"][-1]["run"])
        smoke_dependencies = jobs["api-smoke-bruno-and-zap"]["needs"]
        self.assertIn("build-and-publish", smoke_dependencies)
        self.assertNotIn("deploy-dev", smoke_dependencies)
        notification = jobs["notify-discord"]
        self.assertIn("deploy-dev", notification["needs"])
        self.assertEqual(notification["steps"][-1]["env"]["CI_CHECK_DEPLOY_DEV"], "${{ needs.deploy-dev.result }}")

    @unittest.skipIf(yaml is None, "PyYAML not installed")
    def test_notifications_use_final_job_status_and_preserve_advisory_failures(self):
        workflows = REPO_ROOT / ".gitea" / "workflows"
        dev = (workflows / "ci-cd-dev.yaml").read_text(encoding="utf-8")
        self.assertNotIn("--output json --quiet || true", dev)
        reported_jobs = (
            "api-smoke-bruno-and-zap", "gitleaks", "semgrep", "trivy-fs",
            "hadolint", "checkov", "sonarqube",
        )
        nightly = yaml.safe_load((workflows / "qa-nightly.yaml").read_text(encoding="utf-8"))["jobs"]
        nightly_jobs = (set(nightly) - {"notify-discord", "resolve-ci-registry"})
        self.assertEqual(len(nightly_jobs), 1)
        plans = [
            (yaml.safe_load(dev)["jobs"], reported_jobs),
            (nightly, nightly_jobs),
        ]
        for jobs, job_ids in plans:
            notification = jobs["notify-discord"]["steps"][-1]["env"]
            for name in job_ids:
                with self.subTest(job=name):
                    job = jobs[name]
                    self.assertEqual(job["outputs"]["status"], "${{ steps.outcome.outputs.status }}")
                    last_step = job["steps"][-1]
                    self.assertEqual(last_step["id"], "outcome")
                    self.assertEqual(last_step["if"], "always()")
                    scan = "zap" if any(step.get("id") == "zap" for step in job["steps"]) else "scan"
                    self.assertEqual(
                        last_step["env"]["CHECK_STATUS"],
                        "${{ job.status != 'success' && job.status || steps." + scan + ".outcome || 'failure' }}",
                    )
                    ref = f"needs.{name}"
                    self.assertIn(
                        "${{ " + f"{ref}.result != 'success' && {ref}.result || {ref}.outputs.status || {ref}.result" + " }}",
                        notification.values(),
                    )

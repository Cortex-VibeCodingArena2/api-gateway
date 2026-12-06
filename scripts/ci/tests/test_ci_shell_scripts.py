import json
import os
import shutil
import stat
import subprocess
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

CI_SCRIPTS = Path(__file__).resolve().parents[1]


class ResolveRegistryAndArchTests(unittest.TestCase):
    def test_resolve_registry_precedence_tls_and_errors(self):
        script = str(CI_SCRIPTS / "resolve-registry.sh")

        def run_resolve(extra_env):
            base_env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin")}
            base_env.update(extra_env)
            return subprocess.run(
                ["bash", "-eu", "-c", f'source "{script}" && resolve_oci_registry && printf "%s|%s\\n" "$OCI_REGISTRY_HOST" "$OCI_REGISTRY_TLS"'],
                env=base_env,
                capture_output=True,
                text=True,
                check=False,
            )

        missing = run_resolve({})
        self.assertNotEqual(missing.returncode, 0)
        self.assertIn("Neither TAILSCALE_GITEA_IP", missing.stderr)

        self.assertEqual(
            run_resolve({"TAILSCALE_GITEA_IP": "http://100.64.0.5:3000/org"}).stdout.strip(),
            "100.64.0.5:3000|disabled",
        )
        self.assertEqual(
            run_resolve({"TAILSCALE_GITEA_IP": "https://git.tail.ts.net/extra"}).stdout.strip(),
            "git.tail.ts.net|enabled",
        )
        self.assertEqual(
            run_resolve({"TAILSCALE_GITEA_IP": "100.64.0.5", "TAILSCALE_GITEA_TLS": "enabled"}).stdout.strip(),
            "100.64.0.5|enabled",
        )
        self.assertEqual(
            run_resolve({"GITEA_OCI_REGISTRY_HOST": "registry.example.com/ns"}).stdout.strip(),
            "registry.example.com|enabled",
        )

    def test_detect_arch_mapping_with_mocked_uname(self):
        with tempfile.TemporaryDirectory() as directory:
            tmp = Path(directory)
            uname = tmp / "uname"
            uname.write_text('#!/usr/bin/env bash\necho "${MOCK_UNAME:-x86_64}"\n', encoding="utf-8")
            uname.chmod(0o755)
            path_env = f"{tmp}:{os.environ.get('PATH', '/usr/bin:/bin')}"

            expected = {
                "x86_64": {"gitleaks": "x64", "trivy": "64bit", "hadolint": "x86_64", "regctl": "amd64"},
                "aarch64": {"gitleaks": "arm64", "trivy": "ARM64", "hadolint": "arm64", "regctl": "arm64"},
            }
            for machine, mapping in expected.items():
                for tool, want in mapping.items():
                    res = subprocess.run(
                        ["bash", str(CI_SCRIPTS / "detect-arch.sh"), tool],
                        env={"PATH": path_env, "MOCK_UNAME": machine},
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                    self.assertEqual(res.returncode, 0, res.stderr)
                    self.assertEqual(res.stdout.strip(), want)

            bad_arch = subprocess.run(
                ["bash", str(CI_SCRIPTS / "detect-arch.sh"), "regctl"],
                env={"PATH": path_env, "MOCK_UNAME": "s390x"},
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(bad_arch.returncode, 0)

            bad_tool = subprocess.run(
                ["bash", str(CI_SCRIPTS / "detect-arch.sh"), "unknown"],
                env={"PATH": path_env, "MOCK_UNAME": "x86_64"},
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(bad_tool.returncode, 0)


class NextVersionTests(unittest.TestCase):
    def _init_repo(self, directory: Path):
        env = {
            **os.environ,
            "GIT_AUTHOR_NAME": "CI",
            "GIT_AUTHOR_EMAIL": "ci@example.com",
            "GIT_COMMITTER_NAME": "CI",
            "GIT_COMMITTER_EMAIL": "ci@example.com",
        }
        subprocess.run(["git", "init", "-q"], cwd=directory, env=env, check=True)
        (directory / "README.md").write_text("hi\n", encoding="utf-8")
        subprocess.run(["git", "add", "README.md"], cwd=directory, env=env, check=True)
        subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=directory, env=env, check=True)
        return env

    def test_next_version_computes_initial_and_incremented_semver(self):
        with tempfile.TemporaryDirectory() as directory:
            tmp = Path(directory)
            env = self._init_repo(tmp)

            first = subprocess.run(["bash", str(CI_SCRIPTS / "next-version.sh")], cwd=tmp, capture_output=True, text=True, check=True)
            self.assertEqual(first.stdout.strip(), "v0.1.0")

            for tag in ("v0.1.9", "v0.1.2", "v1.0.0-rc1", "release-2026"):
                subprocess.run(["git", "tag", tag], cwd=tmp, env=env, check=True)
            bumped = subprocess.run(["bash", str(CI_SCRIPTS / "next-version.sh")], cwd=tmp, capture_output=True, text=True, check=True)
            self.assertEqual(bumped.stdout.strip(), "v0.1.10")


class RunZapScansMockDockerTests(unittest.TestCase):
    def test_named_volume_chown_copy_exit_codes_and_cleanup(self):
        with tempfile.TemporaryDirectory() as directory:
            tmp = Path(directory)
            log_file = tmp / "docker.log"
            mock_docker = tmp / "docker"
            mock_docker.write_text(
                """#!/usr/bin/env bash
set -euo pipefail
echo "$*" >> "$MOCK_DOCKER_LOG"
case "${1:-}" in
  volume)
    exit 0
    ;;
  run)
    exit 0
    ;;
  create)
    echo "cid_test_123"
    ;;
  start)
    exit "${MOCK_ZAP_RC:-0}"
    ;;
  cp)
    dest="${@: -1}"
    echo '{"site":[]}' > "$dest"
    ;;
  rm)
    exit 0
    ;;
esac
""",
                encoding="utf-8",
            )
            mock_docker.chmod(mock_docker.stat().st_mode | stat.S_IEXEC)

            for rc_in, rc_want in (("0", 0), ("2", 0), ("3", 3), ("1", 1)):
                log_file.write_text("", encoding="utf-8")
                work = tmp / f"work_{rc_in}"
                work.mkdir()
                res = subprocess.run(
                    ["bash", str(CI_SCRIPTS / "run-zap-scans.sh")],
                    cwd=work,
                    env={
                        "PATH": f"{tmp}:{os.environ.get('PATH', '/usr/bin:/bin')}",
                        "MOCK_DOCKER_LOG": str(log_file),
                        "MOCK_ZAP_RC": rc_in,
                        "GITHUB_RUN_ID": "99",
                    },
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(res.returncode, rc_want, res.stderr)
                commands = log_file.read_text(encoding="utf-8").splitlines()
                self.assertTrue(any(line.startswith("volume create zap_wrk_99_") for line in commands))
                self.assertTrue(any("chown ghcr.io/zaproxy/zaproxy:stable 1000:1000 /zap/wrk" in line for line in commands))
                self.assertTrue(any("create --network host -v zap_wrk_99_" in line and ":/zap/wrk:rw" in line for line in commands))
                self.assertTrue(any(line == "rm -f cid_test_123" for line in commands))
                self.assertTrue(any(line.startswith("volume rm -f zap_wrk_99_") for line in commands))
                self.assertTrue((work / "zap-reports" / "zap-report.json").exists())
                self.assertTrue((work / "zap-reports" / "zap-report.html").exists())


class NotifyDiscordTests(unittest.TestCase):
    def setUp(self):
        self.received = []

        class WebhookHandler(BaseHTTPRequestHandler):
            parent = self

            def do_POST(self):
                length = int(self.headers.get("Content-Length", "0"))
                payload = json.loads(self.rfile.read(length).decode("utf-8"))
                self.parent.received.append(payload)
                self.send_response(204)
                self.end_headers()

            def log_message(self, *args):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), WebhookHandler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.webhook_url = f"http://127.0.0.1:{self.server.server_port}/hook"

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()

    def _run_notify(self, extra_env):
        env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "DISCORD_WEBHOOK_URL": self.webhook_url,
            "GITHUB_REPOSITORY": "cortex/service",
            "GITHUB_REF_NAME": "develop",
            "GITHUB_SHA": "abcdef1234567890abcdef1234567890abcdef12",
            "GITHUB_ACTOR": "ci-bot",
            **extra_env,
        }
        return subprocess.run(
            ["bash", str(CI_SCRIPTS / "notify-discord.sh")],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )

    def test_requires_webhook_and_reports_verdicts_accurately(self):
        missing = subprocess.run(
            ["bash", str(CI_SCRIPTS / "notify-discord.sh")],
            env={"PATH": os.environ.get("PATH", "/usr/bin:/bin")},
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertNotEqual(missing.returncode, 0)

        # Non-blocking scan failure must turn verdict red (regression test).
        fail_res = self._run_notify(
            {
                "DEPLOY_ENV": "CI/CD dev",
                "CI_ADVISORY_SCANS": "true",
                "CI_CHECK_QUICK_CHECKS": "success",
                "CI_CHECK_BRUNO_ZAP": "failure",
                "CI_PUBLIC_URL": "https://gitea.example.com",
                "GITHUB_RUN_ID": "42",
                "IMAGE_STATUS": "ghcr.io/cortex/app:dev",
            }
        )
        self.assertEqual(fail_res.returncode, 0, fail_res.stderr)
        embed = self.received[-1]["embeds"][0]
        self.assertTrue(embed["title"].startswith("❌ Échec"))
        self.assertEqual(embed["color"], 0xE74C3C)
        self.assertIn("https://gitea.example.com/cortex/service/actions/runs/42", embed["description"])
        self.assertIn("Un scan non bloquant", embed["footer"]["text"])
        field_names = [f["name"] for f in embed["fields"]]
        self.assertIn("❌ En échec", field_names)
        self.assertIn("Artefacts / Déploiement", field_names)

        # Success case
        ok_res = self._run_notify(
            {
                "CI_CHECK_QUICK_CHECKS": "success",
                "CI_CHECK_BRUNO_ZAP": "success",
                "CI_PUBLIC_URL": "http://insecure.local",
                "GITHUB_RUN_ID": "43",
                "GITHUB_ACTOR": "bad`actor",
            }
        )
        self.assertEqual(ok_res.returncode, 0, ok_res.stderr)
        ok_embed = self.received[-1]["embeds"][0]
        self.assertTrue(ok_embed["title"].startswith("✅ Réussi"))
        self.assertEqual(ok_embed["color"], 0x2ECC71)
        self.assertNotIn("/actions/runs/43", ok_embed["description"])
        self.assertNotIn("bad`actor", ok_embed["description"])

        # Cancelled / Skipped / Empty cases
        self._run_notify({"CI_CHECK_QUICK_CHECKS": "cancelled"})
        self.assertTrue(self.received[-1]["embeds"][0]["title"].startswith("🚫 Interrompu"))

        self._run_notify({"CI_CHECK_QUICK_CHECKS": "skipped"})
        self.assertTrue(self.received[-1]["embeds"][0]["title"].startswith("⚠️ Incomplet"))

        self._run_notify({})
        self.assertTrue(self.received[-1]["embeds"][0]["title"].startswith("ℹ️ Aucun résultat"))


class VerifyGiteaPrAndSigTests(unittest.TestCase):
    def _git(self, cwd: Path, env: dict, *args: str) -> str:
        return subprocess.run(
            ["git", *args],
            cwd=cwd,
            env=env,
            capture_output=True,
            text=True,
            check=True,
        ).stdout.strip()

    def test_signature_and_merge_pr_provenance_validation(self):
        state = {
            "verified": {},
            "pulls": [],
            "statuses": [],
            "run": None,
            "jobs": [],
        }

        class MockGiteaHandler(BaseHTTPRequestHandler):
            def do_GET(self):
                path = self.path.split("?", 1)[0]
                if path.startswith("/api/v1/repos/org/repo/git/commits/"):
                    sha = path.rsplit("/", 1)[-1]
                    parents = self.server.parents.get(sha, [])
                    body = {
                        "sha": sha,
                        "parents": [{"sha": p} for p in parents],
                        "commit": {"verification": {"verified": state["verified"].get(sha, False), "reason": "test"}},
                    }
                    self._send(200, body)
                elif path == "/api/v1/repos/org/repo/pulls":
                    self._send(200, state["pulls"])
                elif "/status" in path:
                    self._send(200, {"statuses": state["statuses"]})
                elif path == "/api/v1/repos/org/repo/actions/runs/555/attempts/2/jobs":
                    self._send(200, {"jobs": state["jobs"]})
                elif path == "/api/v1/repos/org/repo/actions/workflows/pull-request.yaml/runs":
                    if state["run"] is None:
                        self._send(404, {})
                    else:
                        self._send(200, {"workflow_runs": [state["run"]]})
                else:
                    self._send(404, {})

            def _send(self, code, payload):
                raw = json.dumps(payload).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(raw)

            def log_message(self, *args):
                pass

        with tempfile.TemporaryDirectory() as directory:
            repo = Path(directory)
            git_env = {
                **os.environ,
                "GIT_AUTHOR_NAME": "CI",
                "GIT_AUTHOR_EMAIL": "ci@example.com",
                "GIT_COMMITTER_NAME": "CI",
                "GIT_COMMITTER_EMAIL": "ci@example.com",
            }
            self._git(repo, git_env, "init", "-q", "-b", "main")
            (repo / "f.txt").write_text("base\n", encoding="utf-8")
            self._git(repo, git_env, "add", "f.txt")
            self._git(repo, git_env, "commit", "-q", "-m", "base")
            before_sha = self._git(repo, git_env, "rev-parse", "HEAD")

            self._git(repo, git_env, "checkout", "-q", "-b", "feat")
            (repo / "f.txt").write_text("feat\n", encoding="utf-8")
            self._git(repo, git_env, "add", "f.txt")
            self._git(repo, git_env, "commit", "-q", "-m", "feat")
            pr_sha = self._git(repo, git_env, "rev-parse", "HEAD")

            self._git(repo, git_env, "checkout", "-q", "main")
            self._git(repo, git_env, "merge", "-q", "--no-ff", "feat", "-m", "merge feat")
            merge_sha = self._git(repo, git_env, "rev-parse", "HEAD")

            state["verified"] = {before_sha: True, pr_sha: True, merge_sha: True}
            state["pulls"] = [
                {
                    "number": 12,
                    "merged": True,
                    "merge_commit_sha": merge_sha,
                    "base": {"ref": "main"},
                    "head": {"sha": pr_sha},
                }
            ]
            state["statuses"] = [
                {
                    "context": "Pull Request Validation / Required QA (main) (pull_request)",
                    "status": "success",
                    "target_url": "https://gitea.example/org/repo/actions/runs/555",
                }
            ]
            state["run"] = {
                "id": 555, "head_sha": pr_sha, "event": "pull_request", "status": "completed",
                "conclusion": "success", "run_attempt": 2,
            }
            state["jobs"] = [{
                "name": "Required QA (main)", "run_id": 555, "head_sha": pr_sha,
                "status": "completed", "conclusion": "success",
            }]

            server = ThreadingHTTPServer(("127.0.0.1", 0), MockGiteaHandler)
            server.parents = {merge_sha: [before_sha, pr_sha]}
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                def run_verify(**overrides):
                    env = {
                        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                        "GITEA_SERVER": f"http://127.0.0.1:{server.server_port}",
                        "GITEA_REPO": "org/repo",
                        "GITEA_TOKEN": "tok",
                        "TARGET_SHA": merge_sha,
                        "BEFORE_SHA": before_sha,
                        "REQUIRE_PR_CHECKS": "true",
                        **overrides,
                    }
                    return subprocess.run(
                        ["bash", str(CI_SCRIPTS / "verify-gitea-pr-and-sig.sh")],
                        cwd=repo,
                        env=env,
                        capture_output=True,
                        text=True,
                        check=False,
                    )

                self.assertEqual(run_verify().returncode, 0)
                self.assertNotEqual(run_verify(TARGET_SHA="not-a-sha").returncode, 0)

                # Unsigned PR commit must fail
                state["verified"][pr_sha] = False
                self.assertNotEqual(run_verify().returncode, 0)
                state["verified"][pr_sha] = True

                # Spoofed run head_sha must fail
                state["run"]["head_sha"] = before_sha
                self.assertNotEqual(run_verify().returncode, 0)
                state["run"]["head_sha"] = pr_sha

                # No valid metadata, workflow identity, or successful QA proof: fail closed.
                valid_run = state["run"]
                for invalid in (None, {}, {**valid_run, "event": "push"}, {**valid_run, "id": 554},
                                {**valid_run, "run_attempt": 0}, {**valid_run, "conclusion": "failure"}):
                    with self.subTest(run=invalid):
                        state["run"] = invalid
                        self.assertNotEqual(run_verify().returncode, 0)
                state["run"] = valid_run
                valid_job = state["jobs"][0]
                for jobs in ([], [{**valid_job, "conclusion": "failure"}],
                             [{**valid_job, "name": "Other job"}], [valid_job, valid_job]):
                    with self.subTest(jobs=jobs):
                        state["jobs"] = jobs
                        self.assertNotEqual(run_verify().returncode, 0)
                state["jobs"] = [valid_job]

                # Missing or failing Required QA status must fail
                state["statuses"][0]["status"] = "failure"
                self.assertNotEqual(run_verify().returncode, 0)
                state["statuses"][0]["status"] = "success"

                # Missing merged PR must fail
                state["pulls"] = []
                self.assertNotEqual(run_verify().returncode, 0)
            finally:
                server.shutdown()
                server.server_close()


class UpdateArgocdTagTests(unittest.TestCase):
    def test_tailscale_uses_direct_http_and_scopes_auth_to_anja(self):
        with tempfile.TemporaryDirectory() as directory:
            config = Path(directory) / "gitconfig"
            config.write_text(
                '[url "http://192.0.2.1/"]\n    insteadOf = http://100.64.0.5/\n',
                encoding="utf-8",
            )
            git = Path(directory) / "git"
            git.write_text(
                """#!/usr/bin/env bash
set -eu
args=()
while [[ "$1" != clone ]]; do args+=("$1"); shift; done
test "$GIT_TERMINAL_PROMPT" = 0
url="${@: -2:1}"
if "$REAL_GIT" config --get-regexp '^(url\\.|remote\\.origin\\.proxy$|http\\.proxy$)'; then exit 91; fi
test "$("$REAL_GIT" "${args[@]}" config --get-urlmatch http.extraHeader "$url")" = 'Authorization: Basic eC1hY2Nlc3MtdG9rZW46dGVzdC10b2tlbg=='
test "$("$REAL_GIT" "${args[@]}" config --get-urlmatch http.followRedirects "$url")" = false
if "$REAL_GIT" "${args[@]}" config --get-urlmatch http.extraHeader "${url%/Anja.git}/other.git"; then exit 90; fi
if [[ "$url" == http://* ]]; then
    proxy=$("$REAL_GIT" "${args[@]}" config --get-urlmatch http.proxy "$url")
    test -z "$proxy"
fi
printf '%s\\n' "$url"
exit 42
""",
                encoding="utf-8",
            )
            git.chmod(0o755)
            env = {
                "PATH": f"{directory}:{os.environ.get('PATH', '/usr/bin:/bin')}",
                "REAL_GIT": shutil.which("git"),
                "GIT_CONFIG_GLOBAL": str(config),
                "GIT_CONFIG_COUNT": "1",
                "GIT_CONFIG_KEY_0": "remote.origin.proxy",
                "GIT_CONFIG_VALUE_0": "http://192.0.2.1:3128",
                "GIT_CONFIG_PARAMETERS": "'http.proxy'='http://192.0.2.1:3128'",
                "GITEA_OWNER": "Codex-VibeCodingArena",
                "GITEA_REPO_NAME": "api-gateway",
                "GITEA_SERVER": "https://gitea.mac-ops.dev",
                "ANJA_GIT_TOKEN": "test-token",
            }
            for ip, expected_server in (
                ("", "https://gitea.mac-ops.dev"),
                ("100.64.0.5", "http://100.64.0.5"),
                ("100.64.0.5:3000", "http://100.64.0.5:3000"),
                ("http://100.64.0.5:3000/", "http://100.64.0.5:3000"),
                ("fd7a:115c:a1e0::5", "http://[fd7a:115c:a1e0::5]"),
            ):
                with self.subTest(ip=ip):
                    result = subprocess.run(
                        ["bash", str(CI_SCRIPTS / "update-argocd-tag.sh"), "dev", "dev-test"],
                        cwd=directory, env={**env, "TAILSCALE_GITEA_IP": ip}, capture_output=True, text=True,
                    )
                    self.assertEqual(result.returncode, 42, result.stderr)
                    self.assertEqual(result.stdout.strip(), f"{expected_server}/Codex-VibeCodingArena/Anja.git")
                    self.assertIn("Could not clone Anja branch 'develop'", result.stderr)
                    self.assertIn("ANJA_GIT_TOKEN (or GITEA_TOKEN)", result.stderr)
                    self.assertNotIn("test-token", result.stderr)
            for invalid_ip in ("not-an-ip", "http://192.0.2.1:3000", "http://100.64.0.5:99999"):
                with self.subTest(invalid_ip=invalid_ip):
                    result = subprocess.run(
                        ["bash", str(CI_SCRIPTS / "update-argocd-tag.sh"), "dev", "dev-test"],
                        cwd=directory, env={**env, "TAILSCALE_GITEA_IP": invalid_ip}, capture_output=True, text=True,
                    )
                    self.assertNotEqual(result.returncode, 42)
                    self.assertIn("TAILSCALE_GITEA_IP must be a Tailscale IP", result.stderr)

    def test_updates_only_target_image_tag_and_is_idempotent(self):
        with tempfile.TemporaryDirectory() as directory:
            tmp = Path(directory)
            bare = tmp / "Anja.git"
            work = tmp / "work"
            git_env = {
                **os.environ,
                "GIT_AUTHOR_NAME": "CI",
                "GIT_AUTHOR_EMAIL": "ci@example.com",
                "GIT_COMMITTER_NAME": "CI",
                "GIT_COMMITTER_EMAIL": "ci@example.com",
            }
            subprocess.run(["git", "init", "--bare", "-q", str(bare)], check=True)
            subprocess.run(["git", "clone", "-q", str(bare), str(work)], check=True)

            def setup_branch(branch: str, rel: str, initial_tag: str):
                subprocess.run(["git", "checkout", "-B", branch, "-q"], cwd=work, check=True)
                target = work / rel
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text(
                    f"apiVersion: kustomize.config.k8s.io/v1beta1\nkind: Kustomization\nimages:\n"
                    f"  - name: gitea.mac-ops.dev/codex-vibecodingarena/api-gateway\n    newTag: {initial_tag}\n"
                    f"  - name: gitea.mac-ops.dev/codex-vibecodingarena/core-service\n    newTag: untouched\n",
                    encoding="utf-8",
                )
                subprocess.run(["git", "add", rel], cwd=work, env=git_env, check=True)
                subprocess.run(["git", "commit", "-q", "-m", f"init {branch}"], cwd=work, env=git_env, check=True)
                subprocess.run(["git", "push", "-q", "origin", branch], cwd=work, check=True)

            setup_branch("develop", "deploy/overlays/dev/apps/kustomization.yaml", "develop")
            setup_branch("main", "deploy/overlays/prod/apps/kustomization.yaml", "v0.1.0")

            base_env = {
                "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                "GITEA_OWNER": "Codex-VibeCodingArena",
                "GITEA_REPO_NAME": "api-gateway",
                "GITEA_OCI_REGISTRY_HOST": "gitea.mac-ops.dev",
                "ANJA_REPO_URL": str(bare),
            }
            script = str(CI_SCRIPTS / "update-argocd-tag.sh")

            # Simulate another CI job moving develop just before the first push.
            subprocess.run(["git", "checkout", "-q", "develop"], cwd=work, check=True)
            (work / "concurrent.txt").write_text("preserve me\n", encoding="utf-8")
            subprocess.run(["git", "add", "concurrent.txt"], cwd=work, check=True)
            subprocess.run(["git", "commit", "-qm", "concurrent change"], cwd=work, env=git_env, check=True)
            git = tmp / "git"
            git.write_text(
                """#!/usr/bin/env bash
set -eu
if [[ "$1" == push || "$1" == fetch ]]; then
    test "${@: -3:1}" = --
    test "${@: -2:1}" = "$ANJA_REPO_URL"
fi
if [[ "$1" == push && ! -f "$OTHER_WORK/push-once" ]]; then
    touch "$OTHER_WORK/push-once"
    "$REAL_GIT" -C "$OTHER_WORK" push -q origin develop
fi
exec "$REAL_GIT" "$@"
""",
                encoding="utf-8",
            )
            git.chmod(0o755)
            dev_env = {
                **base_env,
                "PATH": f"{tmp}:{base_env['PATH']}",
                "OTHER_WORK": str(work),
                "REAL_GIT": shutil.which("git"),
            }
            res_dev = subprocess.run(["bash", script, "dev", "dev-abc123456789"], env=dev_env, capture_output=True, text=True, check=False)
            self.assertEqual(res_dev.returncode, 0, res_dev.stderr)
            self.assertIn("Push rejected (attempt 1/5)", res_dev.stderr)
            res_idem = subprocess.run(["bash", script, "dev", "dev-abc123456789"], env=base_env, capture_output=True, text=True, check=False)
            self.assertEqual(res_idem.returncode, 0, res_idem.stderr)
            self.assertIn("already up to date", res_idem.stdout)

            res_prod = subprocess.run(["bash", script, "prod", "v0.1.1"], env=base_env, capture_output=True, text=True, check=False)
            self.assertEqual(res_prod.returncode, 0, res_prod.stderr)

            verify = tmp / "verify"
            subprocess.run(["git", "clone", "-q", str(bare), str(verify)], check=True)
            subprocess.run(["git", "checkout", "-q", "develop"], cwd=verify, check=True)
            dev_txt = (verify / "deploy/overlays/dev/apps/kustomization.yaml").read_text(encoding="utf-8")
            self.assertIn("newTag: dev-abc123456789", dev_txt)
            self.assertIn("newTag: untouched", dev_txt)
            self.assertEqual((verify / "concurrent.txt").read_text(encoding="utf-8"), "preserve me\n")

            subprocess.run(["git", "checkout", "-q", "main"], cwd=verify, check=True)
            prod_txt = (verify / "deploy/overlays/prod/apps/kustomization.yaml").read_text(encoding="utf-8")
            self.assertIn("newTag: v0.1.1", prod_txt)
            self.assertIn("newTag: untouched", prod_txt)

            bad = subprocess.run(["bash", script, "dev", "bad tag!"], env=base_env, capture_output=True, text=True, check=False)
            self.assertNotEqual(bad.returncode, 0)

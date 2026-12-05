#!/usr/bin/env python3
"""Export open SonarQube issues into ci-findings/sonarqube.json."""

from __future__ import annotations

import base64
import json
import os
import sys
import urllib.parse
import urllib.request
from pathlib import Path


def main() -> int:
    host = os.environ.get("SONAR_HOST_URL", "").strip()
    token = os.environ.get("SONAR_TOKEN", "").strip()
    project_key = os.environ.get("SONAR_PROJECT_KEY", "").strip()

    if not project_key:
        props = Path("sonar-project.properties")
        if props.exists():
            for line in props.read_text(encoding="utf-8").splitlines():
                if line.startswith("sonar.projectKey="):
                    project_key = line.split("=", 1)[1].strip()
                    break

    if not host or not token or not project_key:
        print(
            "[export-sonar] Missing SONAR_HOST_URL, SONAR_TOKEN, or projectKey; skipping."
        )
        return 0

    if not host.startswith(("http://", "https://")):
        host = f"http://{host}"
    host = host.rstrip("/")

    auth = base64.b64encode(f"{token}:".encode()).decode("ascii")
    query = urllib.parse.urlencode(
        {"componentKeys": project_key, "resolved": "false", "ps": "200"}
    )
    req = urllib.request.Request(
        f"{host}/api/issues/search?{query}",
        headers={"Authorization": f"Basic {auth}"},
    )
    with urllib.request.urlopen(req, timeout=20) as resp:
        data = json.loads(resp.read().decode("utf-8"))

    findings = [
        {
            "tool": "sonarqube",
            "rule": issue.get("rule"),
            "severity": issue.get("severity"),
            "file": issue.get("component"),
            "line": issue.get("line"),
            "message": issue.get("message"),
        }
        for issue in data.get("issues", [])
    ]

    out_dir = Path("ci-findings")
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "sonarqube.json").write_text(
        json.dumps(
            {"tool": "sonarqube", "count": len(findings), "findings": findings},
            indent=2,
        ),
        encoding="utf-8",
    )
    print(f"[export-sonar] Exported {len(findings)} open issue(s).")
    return 0


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
"""Export open SonarQube issues into ci-findings/sonarqube.json."""

from __future__ import annotations

import base64
import http.client
import json
import os
import sys
from pathlib import Path
from urllib.parse import urlencode, urlsplit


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

    try:
        server = urlsplit(host if "://" in host else f"http://{host}")
        port = server.port
    except ValueError:
        sys.exit("[export-sonar] Invalid SONAR_HOST_URL.")
    if (
        server.scheme not in {"http", "https"} or not server.hostname
        or server.username is not None or server.query or server.fragment
    ):
        sys.exit("[export-sonar] SONAR_HOST_URL must be an HTTP(S) server URL without credentials.")

    auth = base64.b64encode(f"{token}:".encode()).decode("ascii")
    query = urlencode({"componentKeys": project_key, "resolved": "false", "ps": "200"})
    path = f"{server.path.rstrip('/')}/api/issues/search?{query}"
    client = http.client.HTTPSConnection if server.scheme == "https" else http.client.HTTPConnection
    connection = client(server.hostname, port, timeout=20)
    try:
        connection.request("GET", path, headers={"Authorization": f"Basic {auth}"})
        with connection.getresponse() as response:
            # Never follow a redirect with the SonarQube token.
            if response.status != 200:
                sys.exit(f"[export-sonar] SonarQube returned HTTP {response.status}.")
            data = json.load(response)
    finally:
        connection.close()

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

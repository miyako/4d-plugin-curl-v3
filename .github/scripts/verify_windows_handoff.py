#!/usr/bin/env python3
"""Verify the current run's Windows-to-macOS signing handoff."""
import hashlib
import io
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import zipfile

from verify_windows_canary import sha256


FILES = {"cURL.4DX", "build-evidence.json", "signing-evidence.json"}


def verify(folder, env, run, artifact, archive):
    repo = env["GITHUB_REPOSITORY"]
    run_id, attempt, commit = env["GITHUB_RUN_ID"], env["GITHUB_RUN_ATTEMPT"], env["GITHUB_SHA"]
    artifact_id = env["VERIFIED_ARTIFACT_ID"]
    expected = sha256(env["VERIFIED_ARTIFACT_DIGEST"])
    if (repo != "miyako/4d-plugin-curl-v3" or env["GITHUB_REF"] != "refs/heads/main"
            or env["GITHUB_EVENT_NAME"] != "workflow_dispatch"
            or not re.fullmatch(r"[a-f0-9]{40}", commit)
            or not re.fullmatch(r"[1-9][0-9]*", artifact_id)):
        raise ValueError("Invalid Windows handoff caller identity")
    if (str(run["id"]) != run_id or str(run["run_attempt"]) != attempt
            or run["head_sha"] != commit or run["head_branch"] != "main"
            or run["event"] != "workflow_dispatch" or run["path"] != ".github/workflows/release.yml"
            or str(run["repository"]["id"]) != "353384057"):
        raise ValueError("Windows handoff run does not match the release")
    if (str(artifact["id"]) != artifact_id or artifact["expired"] is not False
            or artifact["name"] != f"verified-windows-release-{run_id}-{attempt}"
            or str(artifact["workflow_run"]["id"]) != run_id
            or str(artifact["workflow_run"]["repository_id"]) != "353384057"
            or artifact["workflow_run"]["head_sha"] != commit
            or sha256(artifact["digest"]) != expected
            or hashlib.sha256(archive).hexdigest() != expected):
        raise ValueError("Windows handoff artifact does not match the release")
    files = list(folder.iterdir())
    if {p.name for p in files} != FILES or any(p.is_symlink() or not p.is_file() for p in files):
        raise ValueError("Unexpected extracted Windows handoff inventory")
    with zipfile.ZipFile(io.BytesIO(archive)) as zipped:
        entries = zipped.infolist()
        if (len(entries) != len(FILES) or {i.filename for i in entries} != FILES
                or any(stat.S_ISLNK(i.external_attr >> 16) or i.is_dir() for i in entries)):
            raise ValueError("Unexpected Windows handoff archive inventory")
        for item in entries:
            if hashlib.sha256(zipped.read(item)).digest() != hashlib.sha256(
                    (folder / item.filename).read_bytes()).digest():
                raise ValueError("Extracted Windows handoff differs from its verified archive")


def main():
    env = os.environ
    repo, run_id, artifact_id = env["GITHUB_REPOSITORY"], env["GITHUB_RUN_ID"], env["VERIFIED_ARTIFACT_ID"]
    def api(endpoint):
        return subprocess.check_output(["gh", "api", endpoint])
    run = json.loads(api(f"repos/{repo}/actions/runs/{run_id}"))
    artifact = json.loads(api(f"repos/{repo}/actions/artifacts/{artifact_id}"))
    archive = api(f"repos/{repo}/actions/artifacts/{artifact_id}/zip")
    verify(Path(sys.argv[1]), env, run, artifact, archive)
    print("Verified same-run Windows signing handoff")


if __name__ == "__main__":
    main()

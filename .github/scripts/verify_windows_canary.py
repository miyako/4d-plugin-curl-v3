#!/usr/bin/env python3
"""Verify the central Windows signing result without publishing a release."""
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess

from release_materials import compare_windows_signature, digest, rebind_windows


SERVICE = ("miyako/4d-windows-signing/.github/workflows/sign-windows.yml"
           "@64b109de5473650452815bffe045dc2006abfaf4")
POLICY = "miyako/4d-windows-signing@refs/heads/main"
PUBLISHER = "CN=株式会社フォーディー・ジャパン, O=株式会社フォーディー・ジャパン, L=渋谷区, S=Tokyo-to, C=JP"
EKU = "1.3.6.1.4.1.311.97.463203905.194164305.189419576.777365369"
ROOT = "5367f20c7ade0e2bca790915056d086b720c33c1fa2a2661acf787e3292e1270"


def sha256(value):
    if not isinstance(value, str):
        raise ValueError("Missing artifact digest")
    value = value.removeprefix("sha256:").lower()
    if not re.fullmatch(r"[a-f0-9]{64}", value):
        raise ValueError("Invalid artifact digest")
    return value


def api(endpoint):
    return json.loads(subprocess.check_output(["gh", "api", endpoint], text=True))


def verify(root, native, env, run, artifact):
    repo = env["GITHUB_REPOSITORY"]
    run_id = env["GITHUB_RUN_ID"]
    attempt = env["GITHUB_RUN_ATTEMPT"]
    commit = env["GITHUB_SHA"]
    repo_id = env["GITHUB_REPOSITORY_ID"]
    workflow_ref = repo + "/.github/workflows/release.yml@refs/heads/main"
    if (repo != "miyako/4d-plugin-curl-v3" or repo_id != "353384057"
            or env["GITHUB_REPOSITORY_OWNER_ID"] != "1725068"
            or env["GITHUB_REF"] != "refs/heads/main" or env["GITHUB_EVENT_NAME"] != "workflow_dispatch"
            or env["GITHUB_WORKFLOW_REF"] != workflow_ref
            or not re.fullmatch(r"[a-f0-9]{40}", commit)):
        raise ValueError("Unexpected canary caller identity")
    if (str(run["id"]) != run_id or str(run["run_attempt"]) != attempt
            or run["event"] != "workflow_dispatch" or run["path"] != ".github/workflows/release.yml"
            or run["head_branch"] != "main" or run["head_sha"] != commit
            or str(run["repository"]["id"]) != repo_id):
        raise ValueError("Canary run metadata does not match caller")
    signed_id = env["SIGNED_ARTIFACT_ID"]
    if (not re.fullmatch(r"[1-9][0-9]*", signed_id)
            or str(artifact["id"]) != signed_id or artifact["expired"] is not False
            or artifact["name"] != f"windows-signed-{run_id}-{attempt}"
            or sha256(artifact["digest"]) != sha256(env["SIGNED_ARTIFACT_DIGEST"])
            or str(artifact["workflow_run"]["id"]) != run_id
            or artifact["workflow_run"]["head_sha"] != commit
            or str(artifact["workflow_run"]["repository_id"]) != repo_id):
        raise ValueError("Signed artifact metadata does not match this run")
    paths = list(root.rglob("*"))
    if any(p.is_symlink() for p in paths):
        raise ValueError("Signed artifact contains a symlink")
    actual = {p.relative_to(root).as_posix() for p in paths if p.is_file()}
    directories = {p.relative_to(root).as_posix() for p in paths if p.is_dir()}
    if (actual != {"evidence.json", "original/cURL.4DX", "signed/cURL.4DX"}
            or directories != {"original", "signed"}
            or any(not p.is_file() and not p.is_dir() for p in paths)):
        raise ValueError("Unexpected signed artifact inventory")
    evidence = json.loads((root / "evidence.json").read_text(encoding="utf-8"))
    source = evidence["source"]
    expected = {
        "repository": repo, "repository_id": repo_id, "owner_id": env["GITHUB_REPOSITORY_OWNER_ID"],
        "workflow_ref": workflow_ref, "service_workflow_ref": SERVICE, "ref": "refs/heads/main",
        "event": "workflow_dispatch", "commit": commit, "run_id": run_id, "run_attempt": attempt,
        "artifact_id": env["UNSIGNED_ARTIFACT_ID"], "policy_ref": POLICY,
    }
    if (not re.fullmatch(r"[1-9][0-9]*", env["UNSIGNED_ARTIFACT_ID"])
            or evidence["schema_version"] != 1
            or any(str(source.get(key)) != value for key, value in expected.items())
            or sha256(source["artifact_sha256"]) != sha256(env["UNSIGNED_ARTIFACT_DIGEST"])
            or not re.fullmatch(r"[a-f0-9]{40}", source["policy_sha"])):
        raise ValueError("Signing evidence does not match caller")
    original, signed = root / "original/cURL.4DX", root / "signed/cURL.4DX"
    files = evidence["files"]
    if not isinstance(files, list) or len(files) != 1 or files[0]["path"] != "cURL.4DX":
        raise ValueError("Unexpected signing evidence file inventory")
    file = files[0]
    original_sha, signed_sha = digest(original), digest(signed)
    build = json.loads((native / "native-trace/build-evidence.json").read_text())
    if (original_sha != digest(native / "test/Plugins/cURL.bundle/Contents/Windows64/cURL.4DX")
            or build["target"] != "windows-x86_64" or build["sourceCommit"] != commit
            or original_sha != build["binarySha256"]
            or original_sha != sha256(file["original_sha256"])
            or signed_sha != sha256(file["signed_sha256"]) or original_sha == signed_sha):
        raise ValueError("Signing result does not match measured native build")
    signature = file["signature"]
    if (signature["path"] != "cURL.4DX" or signature["valid"] is not True
            or signature["timestamped"] is not True or signature["subject"] != PUBLISHER
            or signature["profile_eku"] != EKU
            or sha256(signature["signer_root_sha256"]) != ROOT
            or sha256(signature["timestamp_root_sha256"]) != ROOT
            or not signature["timestamp_subject"]
            or not re.fullmatch(r"[a-fA-F0-9]{40,64}", signature["signer_thumbprint"])):
        raise ValueError("Signing profile or timestamp evidence is invalid")
    compare_windows_signature(original.read_bytes(), signed.read_bytes())
    return signature["signer_thumbprint"]


def main():
    env = os.environ
    repo, run_id = env["GITHUB_REPOSITORY"], env["GITHUB_RUN_ID"]
    run = api(f"repos/{repo}/actions/runs/{run_id}")
    artifact = api(f"repos/{repo}/actions/artifacts/{env['SIGNED_ARTIFACT_ID']}")
    archive = subprocess.check_output([
        "gh", "api", f"repos/{repo}/actions/artifacts/{env['SIGNED_ARTIFACT_ID']}/zip"])
    if hashlib.sha256(archive).hexdigest() != sha256(env["SIGNED_ARTIFACT_DIGEST"]):
        raise ValueError("Downloaded signing artifact digest does not match")
    thumbprint = verify(Path("signed-result"), Path("native-input"), env, run, artifact)
    rebind_windows(Path("signed-result/original/cURL.4DX"),
                   Path("signed-result/signed/cURL.4DX"),
                   Path("native-input/native-trace/build-evidence.json"),
                   Path("signed-result/evidence.json"), thumbprint,
                   Path(os.environ["RUNNER_TEMP"]) / "signed-windows-build-evidence.json")
    print(f"Verified canary evidence and PE binding; signer thumbprint: {thumbprint}")


if __name__ == "__main__":
    main()

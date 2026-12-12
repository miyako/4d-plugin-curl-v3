#!/usr/bin/env python3
"""Observe only the default caller subject, without using a federation credential."""
import base64
import json
import os
import urllib.parse
import urllib.request


AUDIENCE = "api://AzureADTokenExchange"


def subject(token, env):
    parts = token.split(".")
    if len(parts) != 3:
        raise ValueError("Invalid GitHub OIDC token structure")
    payload = json.loads(base64.urlsafe_b64decode(parts[1] + "=" * (-len(parts[1]) % 4)))
    if (payload.get("repository") != "miyako/4d-plugin-curl-v3"
            or str(payload.get("repository_id")) != "353384057"
            or payload.get("ref") != "refs/heads/main"
            or payload.get("event_name") != "workflow_dispatch"
            or payload.get("sha") != env["GITHUB_SHA"]
            or payload.get("aud") != AUDIENCE):
        raise ValueError("OIDC token context does not match this main-branch probe")
    result = payload.get("sub")
    if (not isinstance(result, str) or not result or len(result) > 1024
            or any(ord(char) < 32 or ord(char) == 127 for char in result)):
        raise ValueError("Invalid OIDC subject")
    return result


def main():
    env = os.environ
    if (env["GITHUB_REPOSITORY"] != "miyako/4d-plugin-curl-v3"
            or env["GITHUB_REF"] != "refs/heads/main"
            or env["GITHUB_EVENT_NAME"] != "workflow_dispatch"):
        raise ValueError("Probe is restricted to this repository's main branch")
    url = env["ACTIONS_ID_TOKEN_REQUEST_URL"]
    if urllib.parse.urlsplit(url).scheme != "https":
        raise ValueError("OIDC request endpoint must use HTTPS")
    delimiter = "&" if "?" in url else "?"
    url += delimiter + urllib.parse.urlencode({"audience": AUDIENCE})
    request = urllib.request.Request(
        url, headers={"Authorization": "Bearer " + env["ACTIONS_ID_TOKEN_REQUEST_TOKEN"]})
    with urllib.request.urlopen(request, timeout=30) as response:
        token = json.load(response)["value"]
    print("Observed main-branch caller subject:", subject(token, env))
    print("This standalone probe does not establish the reusable signing job's claims or token exchange.")


if __name__ == "__main__":
    main()

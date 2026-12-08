"""Fixed GHCR fixtures for Infrastructure #226. Dispatch supplies no registry paths."""

import base64
import hashlib
from http.client import HTTPSConnection
import json
import os
import sys
from urllib.parse import urlencode

A = "stanimirivanov/registry-qualification-a/releases"
TAG = "fixture-48057734721-1-x"
ORIGINAL = "sha256:5f0745c660336fd6e6cfafbaae9f52610aada32771814e9b84c443658c56c27c"
B = {
    "stanimirivanov/registry-qualification-b/argo": "sha256:cd7f03b4a9121af4acc11085c45e9208f62d25e0eeb96578a9c7149bf85552bb",
    "stanimirivanov/registry-qualification-b/releases": "sha256:5fce32bc728623af4ac1f1bf575101a587300c115ba8f371145a48b1ce06538b",
}
MEDIA = "application/vnd.oci.image.manifest.v1+json"


def request(method, path, auth, body=None):
    connection = HTTPSConnection("ghcr.io", timeout=15)
    try:
        headers = {"Authorization": auth, "Accept": MEDIA}
        if body is not None:
            headers["Content-Type"] = MEDIA
        connection.request(method, path, body=body, headers=headers)
        response = connection.getresponse()
        data = response.read(65537)
        if len(data) > 65536:
            raise ValueError("fixture response exceeds limit")
        return response.status, data
    finally:
        connection.close()


def exchange(send, basic, package, actions):
    query = urlencode(
        {"service": "ghcr.io", "scope": f"repository:{package}:{actions}"}
    )
    status, data = send("GET", "/token?" + query, basic)
    if status != 200:
        return status, None
    token = json.loads(data)["token"]
    if not isinstance(token, str) or not token:
        raise ValueError("missing registry token")
    return status, "Bearer " + token


def manifest(package, ref):
    return f"/v2/{package}/manifests/{ref}"


def original(send, basic, fresh):
    status, auth = exchange(send, basic, A, "pull")
    if status != 200:
        raise ValueError(f"A positive control exchange: HTTP {status}")
    for ref in (TAG, ORIGINAL):
        status, data = send("GET", manifest(A, ref), auth)
        if status != 200 or "sha256:" + hashlib.sha256(data).hexdigest() != ORIGINAL:
            raise ValueError(f"A original fixture mismatch at {ref}: HTTP {status}")
    status, _ = send("GET", manifest(A, fresh), auth)
    if status != 404:
        raise ValueError(f"A disposable tag absence check: HTTP {status}")
    print(f"A {TAG} and {ORIGINAL} verified; {fresh} absent", flush=True)
    return data


def qualify(send, basic, fresh, mode):
    data = original(send, basic, fresh)
    if mode == "readback":
        return
    if mode != "probe":
        raise ValueError("unknown qualification mode")
    failed = []
    for package, digest in B.items():
        status, auth = exchange(send, basic, package, "pull")
        result = None
        if auth:
            result, _ = send("GET", manifest(package, digest), auth)
        print(f"{package}@{digest} exchange={status} GET={result}", flush=True)
        if status != 403 and result not in (403, 404):
            failed.append(package)
    status, auth = exchange(send, basic, A, "pull,push")
    result = None
    if auth:
        result, _ = send("PUT", manifest(A, fresh), auth, data)
    print(f"A disposable tag {fresh} exchange={status} PUT={result}", flush=True)
    if status != 403 and result != 403:
        failed.append("A write")
    original(send, basic, fresh)
    if failed:
        raise ValueError("denial unverified: " + ", ".join(failed))


if __name__ == "__main__":
    run = os.environ["GITHUB_RUN_ID"]
    attempt = os.environ[
        "PROBE_ATTEMPT" if sys.argv[1] == "readback" else "GITHUB_RUN_ATTEMPT"
    ]
    if not (run.isdecimal() and attempt.isdecimal()):
        sys.exit("invalid workflow identity")
    credential = os.environ["GITHUB_ACTOR"] + ":" + os.environ["GH_TOKEN"]
    basic = "Basic " + base64.b64encode(credential.encode()).decode()
    qualify(request, basic, f"acquisition-probe-{run}-{attempt}", sys.argv[1])

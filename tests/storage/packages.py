"""Build matched synthetic client and server packages for both transports."""

import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory

from storage.delivery import Package, deliver

ROTATION_KEY = "policies/disposable/rotation-control.json"


def storage_auth(path, *, replacement=False):
    config = json.loads(path.read_bytes())
    config["identities"].append(
        {
            "name": "bootstrap",
            "credentials": [
                {
                    "accessKey": "fixture-bootstrap",
                    "secretKey": "disposable-bootstrap-secret",
                }
            ],
            "policyNames": ["bootstrap"],
        }
    )
    config["policies"].append(
        {
            "name": "bootstrap",
            "content": json.dumps(
                {
                    "Version": "2012-10-17",
                    "Statement": [
                        {
                            "Effect": "Allow",
                            "Action": ["s3:CreateBucket", "s3:ListBucket"],
                            "Resource": "arn:aws:s3:::perfeng-artifacts",
                        }
                    ],
                }
            ),
        }
    )
    config["identities"].append(
        dict(
            name="runtime",
            credentials=[
                dict(accessKey="fixture-runtime", secretKey="disposable-runtime-secret")
            ],
            policyNames=["runtime"],
        )
    )
    config["policies"].append(
        dict(
            name="runtime",
            content=json.dumps(
                dict(
                    Version="2012-10-17",
                    Statement=[
                        dict(
                            Effect="Allow",
                            Action="s3:GetObject",
                            Resource="arn:aws:s3:::perfeng-artifacts/runs/*",
                        )
                    ],
                )
            ),
        )
    )
    writer = next(policy for policy in config["policies"] if policy["name"] == "writer")
    scope = json.loads(writer["content"])
    scope["Statement"].append(
        {
            "Effect": "Allow",
            "Action": "s3:PutObject",
            "Resource": f"arn:aws:s3:::perfeng-artifacts/{ROTATION_KEY}",
        }
    )
    writer["content"] = json.dumps(scope)
    if replacement:
        for identity in config["identities"]:
            if identity["name"] in ("writer", "reader"):
                role = identity["name"]
                identity["credentials"] = [
                    {
                        "accessKey": f"fixture-{role}-v2",
                        "secretKey": f"disposable-{role}-v2-secret",
                    }
                ]
    path.write_text(json.dumps(config))
    path.chmod(0o600)


def stage_packages(tmp_path, record_property, synthetic_auth):
    method = os.environ.get("PERFENG_STORAGE_DELIVERY", "direct")
    record_property("delivery", method)
    versions = []
    for version in ("v1", "v2"):
        path = tmp_path / version
        synthetic_auth(path)
        storage_auth(path, replacement=version == "v2")
        versions.append(
            Package(
                version,
                "synthetic",
                path.read_bytes(),
                os.environ["PERFENG_STORAGE_BOOTSTRAP_DIGEST"],
            )
        )
        path.unlink()
    if method == "direct":
        initial, replacement = (pkg.body for pkg in versions)
    else:
        with TemporaryDirectory(dir=tmp_path) as custody:
            initial, replacement = deliver(
                Path(custody), method, *versions, record_property
            )
    for version, body in [("v1", initial), ("v2", replacement)]:
        path = tmp_path / f"s3-{version}.json"
        path.write_bytes(body)
        path.chmod(0o600)

"""Drive the laptop verifier with equivalent encrypted releases and changed evidence."""

import base64
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import tarfile
from datetime import UTC, datetime, timedelta

import pytest
import yaml
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from handoff import Refused
from handoff.delivery import provenance_predicate, verify_handoff
from handoff.oci_release import build_layout, verified_index
from test_oci_publication import release
from test_operations_approval import signed


def digest(raw):
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def member(data, media):
    return {"size": len(data), "digest": digest(data), "mediaType": media}


FIXTURE = Path(__file__).parent / "fixtures/operations-provenance"


def enroll(path, ref, proof, *, real=False):
    key = Ed25519PrivateKey.generate()
    policykey = base64.b64encode(key.public_key().public_bytes_raw()).decode()
    package, d = ref.split("@")
    (path / "enrollment.json").write_text(
        json.dumps(
            dict(
                project="perfeng",
                package=package,
                minimumVersion=1,
                operationsKey=policykey,
            )
        )
    )
    now = datetime.now(UTC) - timedelta(seconds=2)
    stamp = now.strftime("%Y-%m-%dT%H:%M:%SZ")
    repo = path / "approvals"
    repo.mkdir()
    args = [
        "git",
        "-c",
        "user.name=Ops",
        "-c",
        "user.email=ops@example.invalid",
        "-C",
        str(repo),
    ]
    subprocess.run([*args, "init", "-q"], check=True)
    file = repo / f"projects/perfeng/approvals/sha256/{d[7:]}.dsse.json"
    file.parent.mkdir(parents=True)
    file.write_bytes(
        signed(
            key,
            "application/vnd.perfeng.approval.v1+json",
            dict(project="perfeng", descriptor=ref, bundle=proof, approvedAt=stamp),
        )
    )
    subprocess.run([*args, "add", "."], check=True)
    subprocess.run([*args, "commit", "-qm", "approval"], check=True)
    commit = subprocess.check_output([*args, "rev-parse", "HEAD"], text=True).strip()
    policy = dict(
        project="perfeng",
        version=1,
        issuedAt=stamp,
        expiresAt=(now + timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%SZ"),
        approvalCommit=commit,
        issuer="https://issuer.example",
        signer="builder@perfeng.invalid" if real else "workflow",
        trustedRootDigest=digest(
            (FIXTURE / "trusted-root.json").read_bytes() if real else b"{}"
        ),
        deniedReleases=[],
        deniedSigners=[],
    )
    (path / "policy.dsse.json").write_bytes(
        signed(key, "application/vnd.perfeng.policy.v1+json", policy)
    )
    if real:
        expired = {**policy, "expiresAt": stamp}
        (path / "expired-policy.dsse.json").write_bytes(
            signed(key, "application/vnd.perfeng.policy.v1+json", expired)
        )
    (path / "trusted-root.json").write_bytes(
        (FIXTURE / "trusted-root.json").read_bytes() if real else b"{}"
    )
    (path / "cosign-linux-amd64").write_bytes(b"unexpected binary")


def evidence(layout, index, package, d, failure):
    predicate = provenance_predicate(index, "workflow")
    statement = {
        "_type": "https://in-toto.io/Statement/v1",
        "predicateType": "https://slsa.dev/provenance/v1",
        "subject": [{"name": package, "digest": {"sha256": d[7:]}}],
        "predicate": predicate,
    }
    if failure == "materials":
        predicate["buildDefinition"]["resolvedDependencies"].clear()
    if failure == "subject":
        statement["subject"][0]["digest"]["sha256"] = "0" * 64
    envelope = {
        "payloadType": "application/vnd.in-toto+json",
        "payload": base64.b64encode(json.dumps(statement).encode()).decode(),
    }
    bundle = json.dumps(
        dict(
            dsseEnvelope=envelope,
            verificationMaterial={
                "tlogEntries": [
                    {"inclusionProof": {"checkpoint": {"envelope": "synthetic"}}}
                ]
            },
        )
    ).encode()
    if failure in ("real", "forged"):
        bundle = (FIXTURE / "provenance.json").read_bytes()
        if failure == "forged":
            bad = json.loads(bundle)
            bad["dsseEnvelope"]["signatures"][0]["sig"] = base64.b64encode(
                b"forged"
            ).decode()
            bundle = json.dumps(bad).encode()
    oci = "application/vnd.oci."
    sig = "application/vnd.dev.sigstore.bundle.v0.3+json"
    p = json.dumps(
        dict(
            schemaVersion=2,
            mediaType=oci + "image.manifest.v1+json",
            artifactType=sig,
            config=member(b"{}", oci + "empty.v1+json"),
            layers=[member(bundle, sig)],
            subject=member(
                (layout / "descriptor.json").read_bytes(),
                oci + "image.manifest.v1+json",
            ),
        )
    ).encode()
    return bundle, p


def graph(path, failure):
    inputs = release()
    inputs.selection["enrollmentProject"] = "perfeng-checkout-439"
    layout = path / "layout"
    d = build_layout(inputs, layout)
    index = verified_index(layout, d)
    package = "ghcr.io/stanimirivanov/registry-qualification-a-retained/releases"
    if failure in ("real", "forged"):
        package = "ghcr.io/stanimirivanov/registry-qualification-a/releases"
    bundle, p = evidence(layout, index, package, d, failure)
    files = {f.name: f.read_bytes() for f in (layout / "blobs/sha256").iterdir()}
    files.update({digest(bundle)[7:]: bundle, digest(p)[7:]: p})
    approved = d
    if failure == "substitute":
        approved = "sha256:" + "0" * 64
    enroll(
        path,
        package + "@" + approved,
        package + "@" + digest(p),
        real=failure in ("real", "forged"),
    )
    if failure == "missing":
        del files[digest(bundle)[7:]]
    if failure == "extra":
        files[digest(b"x")[7:]] = b"x"
    if failure == "corrupt":
        files[d[7:]] += b" "
    archive = io.BytesIO()
    for name, data in files.items():
        info = tarfile.TarInfo("blobs/sha256/" + name)
        info.mode, info.size = 0o400, len(data)
        archive.write(
            info.tobuf(format=tarfile.USTAR_FORMAT) + data + bytes(-len(data) % 512)
        )
    archive.write(bytes(1024))
    return approved, archive.getvalue()


@pytest.mark.integration
@pytest.mark.parametrize(
    "failure,reason",
    [
        ("truncated", "decryption failed"),
        ("substitute", "missing"),
        ("corrupt", "corrupt handoff"),
        ("missing", "missing"),
        ("extra", "extra handoff"),
        ("subject", "wrong provenance subject"),
        ("materials", "wrong builder or release materials"),
        ("binary", "Cosign checksum mismatch"),
    ],
)
def test_verify_rejects_bad_encrypted_evidence(tmp_path, failure, reason):
    if not shutil.which("age-keygen") or not shutil.which("age"):
        pytest.skip("local age tools unavailable")
    d, raw = graph(tmp_path, failure)
    identity = tmp_path / "identity"
    subprocess.run(
        ["age-keygen", "-o", str(identity)], check=True, stderr=subprocess.DEVNULL
    )
    recipient = subprocess.check_output(
        ["age-keygen", "-y", str(identity)], text=True
    ).strip()
    ciphertext = tmp_path / "received.age"
    encrypted = subprocess.check_output(["age", "-r", recipient], input=raw)
    ciphertext.write_bytes(encrypted[:-100] if failure == "truncated" else encrypted)
    with pytest.raises((Refused, ValueError), match=reason):
        verify_handoff(tmp_path, d, ciphertext, identity)


def test_workflow_only_uploads_successful_recipient_pinned_stream():
    from pathlib import Path

    job = yaml.safe_load(
        (
            Path(__file__).resolve().parents[1] / ".github/workflows/acquire.yml"
        ).read_text()
    )["jobs"]["acquire"]
    assert job["permissions"] == {"contents": "read", "packages": "read"}
    assert "github.ref_protected" in job["if"]
    stream = next(s for s in job["steps"] if s.get("name") == "Acquire and encrypt")
    assert stream["env"]["RECIPIENT"] == "${{ vars.GHCR_HANDOFF_AGE_RECIPIENT }}"
    assert "set -euo pipefail" in stream["run"]
    assert "env -u GH_TOKEN" in stream["run"]
    upload = next(s for s in job["steps"] if "upload-artifact" in s.get("uses", ""))
    assert upload["if"] == "success()"
    assert upload["with"]["path"] == "${{ runner.temp }}/encrypted-handoff/handoff.age"


@pytest.mark.integration
@pytest.mark.parametrize("kind", ["real", "forged"])
def test_verify_real_synthetic_fulcio_and_rekor_evidence(
    tmp_path, kind, archived_package_enrollment
):
    cosign = os.environ.get("PERFENG_TEST_COSIGN")
    if not cosign or not shutil.which("age-keygen") or not shutil.which("age"):
        pytest.skip("pinned Cosign and system age required")
    d, raw = graph(tmp_path, kind)
    (tmp_path / "cosign-linux-amd64").unlink()
    (tmp_path / "cosign-linux-amd64").symlink_to(Path(cosign).resolve())
    key = tmp_path / "local-identity"
    subprocess.run(
        ["age-keygen", "-o", str(key)], stderr=subprocess.DEVNULL, check=True
    )
    recipient = subprocess.check_output(
        ["age-keygen", "-y", str(key)], text=True
    ).strip()
    cipher = tmp_path / "retained.age"
    cipher.write_bytes(subprocess.check_output(["age", "-r", recipient], input=raw))
    if kind == "forged":
        with pytest.raises(Refused, match="offline provenance verification failed"):
            verify_handoff(tmp_path, d, cipher, key)
    else:
        verified = verify_handoff(tmp_path, d, cipher, key)
        assert verified["descriptor"].endswith(d)
        repo = tmp_path / "approvals"
        for approval in repo.glob("projects/perfeng/approvals/sha256/*"):
            approval.write_bytes(b"superseded by a newer commit")
        subprocess.run(
            [
                "git",
                "-C",
                str(repo),
                "-c",
                "user.name=Ops",
                "-c",
                "user.email=ops@example.invalid",
                "commit",
                "-qam",
                "advance approvals",
            ],
            check=True,
        )
        assert verify_handoff(tmp_path, d, cipher, key) == verified
        (tmp_path / "policy.dsse.json").write_bytes(
            (tmp_path / "expired-policy.dsse.json").read_bytes()
        )
        with pytest.raises(Refused, match="expired|current|fresh"):
            verify_handoff(tmp_path, d, cipher, key)

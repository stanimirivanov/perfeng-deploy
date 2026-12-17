"""Exercise the acquisition workflow's encryption gate and exact Actions receipt."""

import base64
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import zipfile

import pytest
import yaml

from handoff.cli import main
from checkout_fixtures import graph


WORKFLOW = Path(__file__).resolve().parents[1] / ".github/workflows/acquire.yml"


def executable(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    path.chmod(stat.S_IRWXU)


@pytest.mark.parametrize(
    "failed",
    [
        "producer",
        "encryptor",
        "recipient",
        "success",
        "registry",
        "deadline",
        "bundle",
        "invalid",
        "transport",
        "unknown",
        "references",
    ],
)
def test_encryption_step_never_releases_partial_output(tmp_path, failed):
    if not shutil.which("age-keygen") or not shutil.which("age"):
        pytest.skip("age required")
    job = yaml.safe_load(WORKFLOW.read_text())["jobs"]["acquire"]
    source = next(
        s["run"] for s in job["steps"] if s.get("name") == "Acquire and encrypt"
    )
    # Match the enrolled X25519 recipient. Older age-keygen versions only
    # generate X25519; age 1.4 defaults to a hybrid recipient.
    help_text = subprocess.run(["age-keygen", "-h"], capture_output=True, check=True)
    classic = ["-pq=false"] if b"-pq" in help_text.stdout + help_text.stderr else []
    key = tmp_path / "key"
    subprocess.run(
        ["age-keygen", *classic, "-o", str(key)], stderr=subprocess.DEVNULL, check=True
    )
    recipient = subprocess.check_output(
        ["age-keygen", "-y", str(key)], text=True
    ).strip()
    # Install the synthetic enrolled recipient in the unchanged workflow shell.
    source = source.replace(
        "0b8727831f7a2fc00f71576a66cddfdb072843ea6e7728081eb2af66fbcf4770",
        hashlib.sha256(recipient.encode()).hexdigest(),
    )
    canary = "synthetic-only-stream-123"
    install_pipeline(tmp_path, failed, canary)
    ref = (
        "ghcr.io/stanimirivanov/registry-qualification-a-retained/releases@sha256:"
        + "1" * 64
    )
    result = subprocess.run(
        ["bash", "-c", source],
        cwd=tmp_path,
        env={
            "PATH": os.environ["PATH"],
            "DESCRIPTOR": ref,
            "BUNDLE": "private-response" if failed == "references" else ref,
            "RECIPIENT": recipient if failed != "recipient" else "age1" + "x" * 58,
            "RUNNER_TEMP": str(tmp_path),
            "GH_TOKEN": "synthetic",
        },
        capture_output=True,
        timeout=10,
    )
    assert (result.returncode == 0) == (failed == "success")
    check_diagnostic(result, failed, tmp_path)
    uploads = [s for s in job["steps"] if "upload-artifact" in s.get("uses", "")]
    assert len(uploads) == 1 and uploads[0]["if"] == "success()"
    assert (
        uploads[0]["with"]["path"] == "${{ runner.temp }}/encrypted-handoff/handoff.age"
    )
    assert sorted(p.name for p in (tmp_path / "encrypted-handoff").glob("*")) == (
        ["handoff.age"] if failed == "success" else []
    )
    ciphertext = tmp_path / "encrypted-handoff/handoff.age"
    assert ciphertext.exists() == (failed == "success")
    assert not (tmp_path / "encrypted-handoff/handoff.partial").exists()
    if failed == "success":
        assert (
            subprocess.check_output(["age", "-d", "-i", key, ciphertext]).strip()
            == canary.encode()
        )
        assert canary.encode() not in ciphertext.read_bytes()


def install_pipeline(tmp_path, failed, canary):
    status = {
        "producer": 1,
        "registry": 20,
        "deadline": 21,
        "bundle": 22,
        "invalid": 23,
        "transport": 24,
        "unknown": 79,
    }.get(failed, 0)
    executable(
        tmp_path / ".venv/bin/python",
        f"""#!/bin/sh
test "$1 $2 $3 $4 $5 $6" = "-I -B -m handoff acquire-stream --workflow-status" || exit 23
echo "{canary}"
echo "registry-refused private-response $GH_TOKEN $RUNNER_TEMP" >&2
exit {status}
""",
    )
    wrapper = (
        'test -z "$GH_TOKEN" || exit 9\necho "private-response $RUNNER_TEMP" >&2\n'
    )
    wrapper += (
        "echo partial; exit 7"
        if failed == "encryptor"
        else "exec " + shutil.which("age") + ' "$@"'
    )
    executable(tmp_path / "age-tool/age", "#!/bin/sh\n" + wrapper)


def check_diagnostic(result, failed, tmp_path):
    assert not result.stdout
    assert all(
        value not in result.stderr.decode()
        for value in ["synthetic", "private-response", str(tmp_path), "partial"]
    )
    if failed == "success":
        assert not result.stderr
        return
    code = {
        "registry": "registry-refused",
        "deadline": "deadline-exceeded",
        "bundle": "bundle-integrity",
        "recipient": "recipient-refused",
        "encryptor": "encryption-failed",
        "invalid": "invalid-input",
        "references": "invalid-input",
        "transport": "input-output",
    }.get(failed, "reader-failed")
    assert result.stderr.decode().splitlines() == ["acquisition refused [" + code + "]"]


def artifact(tmp_path, raw):
    key = tmp_path / "key"
    subprocess.run(
        ["age-keygen", "-o", str(key)], stderr=subprocess.DEVNULL, check=True
    )
    recipient = subprocess.check_output(
        ["age-keygen", "-y", str(key)], text=True
    ).strip()
    cipher = subprocess.check_output(["age", "-r", recipient], input=raw)
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as a:
        a.writestr("handoff.age", cipher)
    return buf.getvalue()


def install_gh(tmp_path, download, rev, failure):
    private = tmp_path / "synthetic"
    private.mkdir()
    (private / "artifact.zip").write_bytes(download)
    record = {
        "id": 123,
        "size_in_bytes": len(download),
        "expired": False,
        "workflow_run": {"id": 17},
        "digest": "sha256:" + hashlib.sha256(download).hexdigest(),
    }
    run = {
        "id": 17,
        "head_sha": rev,
        "path": ".github/workflows/acquire.yml",
        "head_branch": "main",
        "event": "workflow_dispatch",
        "status": "completed",
        "conclusion": "success",
    }
    if failure == "revision":
        run["head_sha"] = "0" * 40
    if failure == "oversize":
        (private / "artifact.zip").write_bytes(download + bytes(8 << 20))
    if failure == "short":
        record["size_in_bytes"] += 1
    if failure == "download":
        record["digest"] = "sha256:" + "0" * 64
    executable(
        tmp_path / "bin/gh",
        f"""#!{sys.executable}
import json,sys
from pathlib import Path
argv=sys.argv[1:]
log=Path({str(private / "calls")!r})
with log.open('a') as f: print(' '.join(argv),file=f)
if argv[0]=='run': sys.exit(0)
endpoint=next(x for x in argv if x.startswith("repos/"))
if endpoint.endswith("/main"): out={{"object":{{"sha":{rev!r}}}}}
elif endpoint.endswith("/dispatches"): out={{"workflow_run_id":17}}
elif "/attempts/" in endpoint: out={{**{run!r},"run_attempt":int(endpoint.split("/")[-1])}}
elif "artifacts?" in endpoint:
    n=2 if "handoff-2" in endpoint else 1
    out={{"total_count":1,"artifacts":[{{**{record!r},"name":f"handoff-{{n}}"}}]}}
elif endpoint.endswith("/123/zip"):
    sys.stdout.buffer.write(Path({str(private / "artifact.zip")!r}).read_bytes())
    sys.stdout.buffer.flush()
    Path({str(private / "response-finished")!r}).touch()
    sys.exit(0)
else: sys.exit(3)
print(json.dumps(out))
""",
    )


@pytest.mark.integration
@pytest.mark.parametrize(
    "failure,reason",
    [
        ("revision", "unexpected acquisition run"),
        ("download", "artifact checksum mismatch"),
        ("oversize", "workflow download exceeds declared size"),
        ("short", "incomplete workflow download"),
        ("verify", "Cosign checksum mismatch"),
    ],
)
def test_acquire_approved_exact_attempt_and_artifact(
    tmp_path, monkeypatch, capsys, failure, reason
):
    if not shutil.which("age-keygen") or not shutil.which("age"):
        pytest.skip("age required")
    rev = "c" * 40
    (tmp_path / "acquisition-revision").write_text(rev)
    d, raw = graph(tmp_path, "binary")
    install_gh(tmp_path, artifact(tmp_path, raw), rev, failure)
    monkeypatch.setenv("PATH", str(tmp_path / "bin") + ":" + os.environ["PATH"])
    out = tmp_path / "out"
    args = [
        "acquire-approved",
        str(tmp_path),
        d,
        str(out),
        "--identity",
        str(tmp_path / "key"),
    ]
    assert main(args) == 1
    assert reason in capsys.readouterr().err
    pending = json.loads((tmp_path / "out.pending.json").read_bytes())
    assert pending["run"] == 17 and pending["descriptor"].endswith(d)
    assert not out.exists()
    assert main(args + ["--resume-attempt", "2"]) == 1
    assert reason in capsys.readouterr().err
    calls = (tmp_path / "synthetic/calls").read_text()
    assert calls.count("/dispatches") == 1
    assert "/attempts/1" in calls and "/attempts/2" in calls
    assert ("/123/zip" in calls) == (failure != "revision")
    assert not list(tmp_path.rglob("download.zip"))
    if failure == "oversize":
        assert not (tmp_path / "synthetic/response-finished").exists()


@pytest.mark.integration
def test_retained_run_replays_without_git_or_approval_mirror(
    tmp_path, monkeypatch, capsys, archived_package_enrollment
):
    cosign = os.environ.get("PERFENG_TEST_COSIGN")
    if not cosign or not shutil.which("age-keygen") or not shutil.which("age"):
        pytest.skip("pinned Cosign and system age required")
    rev = "d" * 40
    (tmp_path / "acquisition-revision").write_text(rev)
    d, raw = graph(tmp_path, "real")
    (tmp_path / "cosign-linux-amd64").unlink()
    (tmp_path / "cosign-linux-amd64").symlink_to(Path(cosign).resolve())
    install_gh(tmp_path, artifact(tmp_path, raw), rev, None)
    monkeypatch.setenv("PATH", str(tmp_path / "bin") + ":" + os.environ["PATH"])
    out = tmp_path / "retained"
    key = str(tmp_path / "key")
    assert (
        main(["acquire-approved", str(tmp_path), d, str(out), "--identity", key]) == 0
    )
    receipt = json.loads(capsys.readouterr().out)
    assert (receipt["run"], receipt["attempt"], receipt["artifact"]) == (17, 1, 123)
    # On a cold client only enrolled trust, policy, verification tools and the retained release remain.
    shutil.rmtree(tmp_path / "approvals")
    local = tmp_path / "only-local"
    local.mkdir()
    (local / "age").symlink_to(shutil.which("age"))
    monkeypatch.setenv("PATH", str(local))
    verify = [
        "verify-handoff",
        str(tmp_path),
        d,
        str(out / "handoff.age"),
        "--identity",
        key,
    ]
    assert main(verify) == 0
    assert json.loads(capsys.readouterr().out)["descriptor"].endswith(d)
    check_proof_and_freshness(tmp_path, out, verify, capsys)


def check_proof_and_freshness(tmp_path, out, verify, capsys):
    proof = out / "approval-membership.json"
    previous = proof.read_bytes()
    membership = json.loads(previous)
    membership["objects"][2] = base64.b64encode(b"unrelated Git tree").decode()
    proof.write_text(json.dumps(membership))
    assert main(verify) == 1
    assert "membership" in capsys.readouterr().err
    proof.write_bytes(previous)
    (tmp_path / "policy.dsse.json").write_bytes(
        (tmp_path / "expired-policy.dsse.json").read_bytes()
    )
    assert main(verify) == 1
    assert "freshness" in capsys.readouterr().err

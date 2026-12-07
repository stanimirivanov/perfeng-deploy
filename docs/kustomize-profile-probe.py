"""Opt-in local qualification. See kustomize-profile-qualification.md."""

import hashlib
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tempfile

import yaml


BASE = "cc402d85af3ca76095241820e878fe09ebaa598b"
ROOT = Path(__file__).resolve().parents[1]
CHILDREN = Path("gitops/environments/checkout-439")
ENVIRONMENT = "perfeng-environment"
KUBECTL_SHA256 = "a2e984a18a0c063279d692533031c1eff93a262afcc0afdc517375432d060989"
PROBE = r"""
#include <arpa/inet.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

static int read_byte(const char *path, int byte) {
    FILE *f = fopen(path, "r");
    if (!f) return 0;
    int actual = fgetc(f);
    fclose(f);
    return actual == byte;
}

static int reach(const char *port, int protocol) {
    int fd = socket(AF_INET, protocol, 0);
    if (fd < 0) return 0;
    struct sockaddr_in address = {
        .sin_family = AF_INET,
        .sin_port = htons(atoi(port)),
        .sin_addr.s_addr = htonl(INADDR_LOOPBACK),
    };
    int sent = connect(fd, (struct sockaddr *)&address, sizeof(address)) == 0
               && send(fd, "x", 1, MSG_NOSIGNAL) == 1;
    close(fd);
    return sent;
}

int main(int argc, char **argv) {
    if (argc != 5) return 2;
    printf("%d %d %d %d\n", read_byte(argv[1], 'A'), read_byte(argv[2], 'B'),
           reach(argv[3], SOCK_STREAM), reach(argv[4], SOCK_DGRAM));
    return 0;
}
"""


def run(*args, **kwargs):
    return subprocess.run(args, check=True, capture_output=True, **kwargs).stdout


def git(repo, *args):
    return run("git", "-C", repo, *args, text=True).strip()


def snapshot(repo):
    git(repo, "add", "-A")
    git(
        repo,
        "-c",
        "user.name=Qualification",
        "-c",
        "user.email=local@example.invalid",
        "commit",
        "-qm",
        "Synthetic Kustomize input",
    )
    return git(repo, "rev-parse", "HEAD")


def confined(binary, tree, *args):
    # The CLI/ToolRunner supplies captured pipes and closes other descriptors.
    return [
        shutil.which("bwrap"),
        "--unshare-user",
        "--disable-userns",
        "--unshare-net",
        "--unshare-pid",
        "--unshare-ipc",
        "--unshare-uts",
        "--die-with-parent",
        "--new-session",
        "--cap-drop",
        "ALL",
        "--ro-bind",
        binary,
        "/tool",
        "--ro-bind",
        tree,
        "/input",
        "--ro-bind",
        "/dev/null",
        "/dev/null",
        "--chdir",
        "/input",
        "--clearenv",
        "--setenv",
        "LANG",
        "C.UTF-8",
        "--setenv",
        "KUBECONFIG",
        "/dev/null",
        "--",
        "/tool",
        *args,
    ]


def controls(stage):
    tree = stage / "authorized"
    tree.mkdir()
    allowed = tree / "allowed"
    denied = stage / "denied"
    allowed.write_bytes(b"A")
    denied.write_bytes(b"B")
    binary = stage / "probe"
    run(
        "cc",
        "-Wall",
        "-Wextra",
        "-Werror",
        "-static",
        "-x",
        "c",
        "-",
        "-o",
        binary,
        input=PROBE.encode(),
    )
    with socket.socket() as tcp, socket.socket(type=socket.SOCK_DGRAM) as udp:
        tcp.bind(("127.0.0.1", 0))
        udp.bind(("127.0.0.1", 0))
        tcp.listen()
        ports = [str(endpoint.getsockname()[1]) for endpoint in (tcp, udp)]
        normal = run(binary, allowed, denied, *ports, text=True, timeout=5).strip()
        assert normal == "1 1 1 1", normal
        tcp.settimeout(1)
        udp.settimeout(1)
        with tcp.accept()[0] as connection:
            connection.settimeout(1)
            assert connection.recv(1) == b"x"
        assert udp.recv(1) == b"x"
        isolated = run(
            *confined(binary, tree, "/input/allowed", denied, *ports),
            text=True,
            timeout=5,
        ).strip()
        assert isolated.split()[:3] == ["1", "0", "0"], isolated
        tcp.setblocking(False)
        udp.setblocking(False)
        for receive in (tcp.accept, lambda: udp.recv(1)):
            try:
                receive()
            except BlockingIOError:
                continue
            raise AssertionError("isolated child reached the parent listener")
    print(
        f"control read-selected/read-outside/TCP-send/UDP-send: plain={normal}, confined={isolated}"
    )


def worker(repo, revision, sources, output, kubectl, mode):
    from handoff import Refused, publish, verify

    original = subprocess.run
    captures = []

    def launch(args, **kwargs):
        if args[:2] != ["kubectl", "kustomize"]:
            return original(args, **kwargs)
        captures.append(None)
        index = len(captures) - 1
        args = (
            confined(kubectl, args[2], "kustomize", "/input")
            if mode == "confined"
            else [kubectl, *args[1:]]
        )
        result = original(args, **kwargs)
        captures[index] = hashlib.sha256(result.stdout).hexdigest()
        return result

    subprocess.run = launch
    try:
        try:
            digest = publish(
                Path(repo), revision, Path(sources), Path(output), os.environ
            )
        except Refused as refused:
            assert not Path(output).exists()
            return dict(refusal=str(refused), child_stdout=captures)
    finally:
        subprocess.run = original
    handoff = verify(Path(output), digest)
    assert handoff == json.loads((Path(output) / "handoff.json").read_bytes())
    return dict(digest=digest, child_stdout=captures)


def publish_once(stage, implementation, repo, revision, sources, kubectl, mode, label):
    output = stage / label
    report = run(
        sys.executable,
        Path(__file__).resolve(),
        "--worker",
        repo,
        revision,
        sources,
        output,
        kubectl,
        mode,
        cwd=stage,
        text=True,
        timeout=180,
        env={**os.environ, "PYTHONPATH": str(implementation / "src")},
    )
    return json.loads(report), output


def equal_bytes(left, right):
    retained = sorted(
        file.relative_to(left) for file in left.rglob("*") if file.is_file()
    )
    assert retained == sorted(
        file.relative_to(right) for file in right.rglob("*") if file.is_file()
    )
    for name in retained:
        assert (left / name).read_bytes() == (right / name).read_bytes(), name
    return len(retained)


def write_yaml(path, doc):
    path.write_text(yaml.safe_dump(doc, sort_keys=False))


def configure_case(deploy, environment, case):
    children = environment / CHILDREN
    overlay = environment / "qualification/overlay"
    nested = overlay / "nested"
    nested.mkdir(parents=True)
    (nested / "data.txt").write_text("selected file\n")
    (nested / "data.env").write_text("env-key=selected environment\n")
    write_yaml(
        nested / "local.yaml",
        {
            "apiVersion": "v1",
            "kind": "ConfigMap",
            "metadata": {"name": "case-local"},
            "data": {"original": "local"},
        },
    )
    write_yaml(
        nested / "patch.yaml",
        {
            "apiVersion": "v1",
            "kind": "ConfigMap",
            "metadata": {"name": "case-local"},
            "data": {"filePatch": "applied"},
        },
    )
    kustomization = {
        "apiVersion": "kustomize.config.k8s.io/v1beta1",
        "kind": "Kustomization",
        "resources": ["local.yaml"],
        "patches": [{"path": "patch.yaml"}],
        "generatorOptions": {"disableNameSuffixHash": True},
        "configMapGenerator": [
            {
                "name": "case-generated",
                "files": ["file-key=data.txt"],
                "envs": ["data.env"],
            }
        ],
    }
    write_yaml(overlay / "kustomization.yaml", {"resources": ["nested"]})
    application = yaml.safe_load((children / "console-application.yaml").read_text())
    application["metadata"]["name"] = "qualification"
    source = application["spec"]["source"]
    source["path"] = "qualification/overlay"
    options = {
        "namespace": "qualification-ns",
        "namePrefix": "qualified-",
        "patches": [
            {
                "target": {"kind": "ConfigMap", "name": "case-local"},
                "patch": "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: case-local}\n"
                "data: {overridePatch: applied}\n",
            }
        ],
    }
    source["kustomize"] = options
    apply_case(case, kustomization, options, overlay)
    write_yaml(nested / "kustomization.yaml", kustomization)
    source["targetRevision"] = snapshot(environment)
    child = children / "qualification.yaml"
    write_yaml(child, application)
    with (children / "kustomization.yaml").open("a") as root:
        root.write("- qualification.yaml\n")
    graph = snapshot(environment)
    selection_path = deploy / "release/selection.json"
    selection = json.loads(selection_path.read_bytes())
    selection["graphRevision"] = graph
    selection_path.write_text(json.dumps(selection))
    return snapshot(deploy)


def apply_case(case, nested, options, overlay):
    match case:
        case "positive":
            pass
        case "missing resource":
            nested["resources"] = ["missing.yaml"]
        case "recursive cycle":
            nested["resources"] = ["."]
        case "remote resource":
            nested["resources"] = ["http://127.0.0.1:9/synthetic/repo.git//path"]
        case "outside nested root file" | "outside nested root directory":
            sibling = overlay
            if case.endswith("directory"):
                sibling = overlay / "sibling"
                sibling.mkdir()
                write_yaml(
                    sibling / "kustomization.yaml", {"resources": ["sibling.yaml"]}
                )
            write_yaml(
                sibling / "sibling.yaml",
                {
                    "apiVersion": "v1",
                    "kind": "ConfigMap",
                    "metadata": {"name": "sibling"},
                },
            )
            nested["resources"].append(
                "../sibling" if case.endswith("directory") else "../sibling.yaml"
            )
        case "missing generator input":
            nested["configMapGenerator"][0]["files"] = ["key=missing.txt"]
        case "missing nested patch":
            nested["patches"] = [{"path": "missing.yaml"}]
        case "override patch file":
            options["patches"] = [{"path": "missing.yaml"}]
        case "nested built-in field":
            nested["labels"] = [{"pairs": {"qualification": "synthetic"}}]
        case "plugins":
            nested["generators"] = ["plugin.yaml"]
            write_yaml(
                overlay / "nested/plugin.yaml",
                {
                    "apiVersion": "qualification.example/v1",
                    "kind": "Plugin",
                    "metadata": {"name": "no-executable"},
                },
            )
        case "Helm":
            nested["helmCharts"] = [{"name": "synthetic"}]
        case "ambiguous prefix":
            write_yaml(
                overlay / "kustomization.yaml",
                {"resources": ["nested"], "namePrefix": "committed-"},
            )
        case _:
            raise ValueError(case)


def check_positive(output):
    payload = json.loads((output / "payload.json").read_text())
    rendered = {}
    for member in payload["members"]:
        manifest = json.loads((output / member["path"]).read_text())
        if manifest["metadata"].get("name", "").startswith("qualified-case-"):
            assert member["owner"] == "argo"
            assert member["stage"] == "workloads"
            assert manifest["metadata"]["namespace"] == "qualification-ns"
            rendered[manifest["metadata"]["name"]] = manifest["data"]
    assert rendered == {
        "qualified-case-local": {
            "original": "local",
            "filePatch": "applied",
            "overridePatch": "applied",
        },
        "qualified-case-generated": {
            "file-key": "selected file\n",
            "env-key": "selected environment",
        },
    }


def exercise(stage, baseline, candidate, sources, kubectl):
    original, left = publish_once(
        stage, baseline, ROOT, BASE, sources, kubectl, "plain", "base"
    )
    confined_current, middle = publish_once(
        stage, baseline, ROOT, BASE, sources, kubectl, "confined", "base-confined"
    )
    delegated, right = publish_once(
        stage, candidate, ROOT, BASE, sources, kubectl, "confined", "candidate"
    )
    assert original == confined_current == delegated and "digest" in original
    total = equal_bytes(left, middle)
    assert total == equal_bytes(left, right)
    print(
        f"pinned selection: {original['digest']}, {total} files, "
        f"{len(original['child_stdout'])} identical Kustomize stdout digests"
    )

    deploy = stage / "deploy"
    environment = stage / "sources" / ENVIRONMENT
    environment.parent.mkdir()
    (environment.parent / "perfeng-k8s").symlink_to(sources / "perfeng-k8s")
    run("git", "clone", "-q", "--local", "--no-hardlinks", ROOT, deploy)
    run(
        "git",
        "clone",
        "-q",
        "--local",
        "--no-hardlinks",
        sources / ENVIRONMENT,
        environment,
    )
    git(
        environment,
        "remote",
        "set-url",
        "origin",
        "https://github.com/stanimirivanov/perfeng-environment.git",
    )
    graph = json.loads(git(ROOT, "show", f"{BASE}:release/selection.json"))[
        "graphRevision"
    ]

    expectations = {
        "positive": ("publish", "publish"),
        "missing resource": ("refuse", "refuse"),
        "recursive cycle": ("refuse", "refuse"),
        "remote resource": ("refuse", "refuse"),
        "outside nested root file": ("refuse", "refuse"),
        "outside nested root directory": ("refuse", "publish"),
        "missing generator input": ("refuse", "refuse"),
        "missing nested patch": ("refuse", "refuse"),
        "override patch file": ("refuse", "refuse"),
        "nested built-in field": ("refuse", "publish"),
        "plugins": ("refuse", "refuse"),
        "Helm": ("refuse", "refuse"),
        "ambiguous prefix": ("refuse", "refuse"),
    }
    for i, (case, expected) in enumerate(expectations.items()):
        git(deploy, "checkout", "-q", "--detach", BASE)
        git(environment, "checkout", "-q", "--detach", graph)
        revision = configure_case(deploy, environment, case)
        reports = [
            publish_once(
                stage,
                implementation,
                deploy,
                revision,
                environment.parent,
                kubectl,
                mode,
                f"case-{i}-{mode}",
            )
            for implementation, mode in ((baseline, "plain"), (candidate, "confined"))
        ]
        for (report, output), outcome in zip(reports, expected, strict=True):
            assert ("digest" in report) == (outcome == "publish"), (
                case,
                outcome,
                report,
            )
            assert output.exists() == (outcome == "publish")
        if case == "positive":
            check_positive(reports[0][1])
            assert reports[0][0] == reports[1][0]
            equal_bytes(reports[0][1], reports[1][1])
        if case == "nested built-in field":
            assert "unsupported Kustomize source fields" in reports[0][0]["refusal"]
            manifests = [
                json.loads(p.read_bytes()) for p in reports[1][1].rglob("*.json")
            ]
            assert any(
                doc.get("metadata", {}).get("labels", {}).get("qualification")
                == "synthetic"
                for doc in manifests
                if isinstance(doc, dict)
            )
        print(
            f"{case}: {' / '.join(report.get('refusal', 'published') for report, _ in reports)}"
        )


def main():
    if sys.argv[1] == "--worker":
        print(json.dumps(worker(*sys.argv[2:])))
        return
    sources, kubectl = map(lambda value: Path(value).resolve(strict=True), sys.argv[1:])
    assert hashlib.sha256(kubectl.read_bytes()).hexdigest() == KUBECTL_SHA256
    with tempfile.TemporaryDirectory(
        prefix="perfeng-kustomize-qualification-"
    ) as directory:
        stage = Path(directory)
        controls(stage)
        baseline = stage / "current"
        baseline.mkdir()
        archive = run("git", "-C", ROOT, "archive", BASE)
        run("tar", "-x", "-C", baseline, input=archive)
        candidate = stage / "delegate"
        shutil.copytree(baseline, candidate, symlinks=True)
        git(candidate, "apply", ROOT / "docs/kustomize-profile-pilot.patch")
        exercise(stage, baseline, candidate, sources, kubectl)


if __name__ == "__main__":
    main()

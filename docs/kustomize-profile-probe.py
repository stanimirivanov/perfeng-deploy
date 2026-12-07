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
    int byte = fgetc(stdin);
    int input = byte == 'I' ? 1 : (byte == EOF && feof(stdin) ? 0 : -1);
    printf("%d %d %d %d %d\n", read_byte(argv[1], 'A'), read_byte(argv[2], 'B'),
           reach(argv[3], SOCK_STREAM), reach(argv[4], SOCK_DGRAM), input);
    return 0;
}
"""


def run(*args, **kwargs):
    kwargs.setdefault("timeout", 30)
    if "input" not in kwargs:
        kwargs.setdefault("stdin", subprocess.DEVNULL)
    return subprocess.run(args, check=True, capture_output=True, **kwargs).stdout


def fixture_environment():
    return {
        "PATH": os.environ.get("PATH", os.defpath),
        "LANG": "C.UTF-8",
        "GIT_ATTR_NOSYSTEM": "1",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_NO_REPLACE_OBJECTS": "1",
        "GIT_TERMINAL_PROMPT": "0",
    }


def git(repo, *args, text=True):
    result = run(
        "git",
        "-C",
        repo,
        "-c",
        "core.attributesFile=/dev/null",
        "-c",
        "core.hooksPath=/dev/null",
        "-c",
        "commit.gpgSign=false",
        "-c",
        "protocol.allow=never",
        "-c",
        "protocol.file.allow=always",
        *args,
        text=text,
        env=fixture_environment(),
    )
    return result.strip() if text else result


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


def run_confined(run_process, binary, tree, *args, **kwargs):
    assert kwargs.pop("input", None) is None
    command = [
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
    return run_process(command, stdin=subprocess.DEVNULL, **kwargs)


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
        env=fixture_environment(),
    )
    with socket.socket() as tcp, socket.socket(type=socket.SOCK_DGRAM) as udp:
        tcp.bind(("127.0.0.1", 0))
        udp.bind(("127.0.0.1", 0))
        tcp.listen()
        ports = [str(endpoint.getsockname()[1]) for endpoint in (tcp, udp)]
        normal = run(
            binary, allowed, denied, *ports, input="I", text=True, timeout=5
        ).strip()
        assert normal == "1 1 1 1 1", normal
        tcp.settimeout(1)
        udp.settimeout(1)
        with tcp.accept()[0] as connection:
            connection.settimeout(1)
            assert connection.recv(1) == b"x"
        assert udp.recv(1) == b"x"
        isolated = run_confined(
            subprocess.run,
            binary,
            tree,
            "/input/allowed",
            denied,
            *ports,
            check=True,
            capture_output=True,
            text=True,
            timeout=5,
            env=fixture_environment(),
        ).stdout.strip()
        selected, outside, tcp_send, _, stdin_canary = isolated.split()
        assert (selected, outside, tcp_send, stdin_canary) == ("1", "0", "0", "0"), (
            isolated
        )
        tcp.setblocking(False)
        udp.setblocking(False)
        for receive in (tcp.accept, lambda: udp.recv(1)):
            try:
                receive()
            except BlockingIOError:
                continue
            raise AssertionError("isolated child reached the parent listener")
    print(
        "control read-selected/read-outside/TCP-send/UDP-send/read-stdin: "
        f"plain={normal}, confined={isolated}"
    )


def worker(repo, revision, sources, output, kubectl, mode):
    from handoff import Refused, publish, verify

    original = subprocess.run
    captures = []
    fixture_renderer = None

    def launch(args, **kwargs):
        nonlocal fixture_renderer
        if args[:2] != ["kubectl", "kustomize"]:
            return original(args, **kwargs)
        # A refusal can occur after unrelated Applications already rendered.
        # Match the qualification Application by its synthetic extracted member.
        targeted = (Path(args[2]) / "nested/local.yaml").is_file()
        if targeted:
            assert fixture_renderer is None
        try:
            if mode == "confined":
                result = run_confined(
                    original, kubectl, args[2], "kustomize", "/input", **kwargs
                )
            else:
                result = original([kubectl, *args[1:]], **kwargs)
        except subprocess.CalledProcessError as error:
            if targeted:
                fixture_renderer = {
                    "exit": error.returncode,
                    "diagnostic": error.stderr.decode(errors="replace").strip(),
                }
            raise
        if targeted:
            fixture_renderer = {"exit": result.returncode}
        captures.append(hashlib.sha256(result.stdout).hexdigest())
        return result

    subprocess.run = launch
    try:
        try:
            digest = publish(
                Path(repo), revision, Path(sources), Path(output), os.environ
            )
        except Refused as refused:
            assert not Path(output).exists()
            return dict(
                refusal=str(refused),
                child_stdout=captures,
                fixture_renderer=fixture_renderer,
            )
    finally:
        subprocess.run = original
    handoff = verify(Path(output), digest)
    assert handoff == json.loads((Path(output) / "handoff.json").read_bytes())
    return dict(digest=digest, child_stdout=captures, fixture_renderer=fixture_renderer)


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
        env={
            **fixture_environment(),
            "PYTHONPATH": str(implementation / "src"),
            "PYTHONNOUSERSITE": "1",
            "PYTHONDONTWRITEBYTECODE": "1",
        },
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


def configure_case(deploy, environment, case, outside):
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
    apply_case(case, kustomization, options, overlay, outside)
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


def apply_case(case, nested, options, overlay, outside):
    match case:
        case "positive":
            pass
        case "missing resource":
            nested["resources"] = ["missing.yaml"]
        case "self-reference":
            nested["resources"] = ["."]
        case "remote resource":
            nested["resources"] = ["http://127.0.0.1:0/synthetic/repo.git//path"]
        case "absolute scratch resource":
            nested["resources"].append(str(outside))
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


def retained_manifests(output):
    payload = json.loads((output / "payload.json").read_text())
    return [
        (member, json.loads((output / member["path"]).read_text()))
        for member in payload["members"]
    ]


def check_positive(output):
    rendered = {}
    for member, manifest in retained_manifests(output):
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


def check_outcome(report, output, expected):
    observed = report["fixture_renderer"]
    if expected is None:
        assert "digest" in report and output.is_dir(), report
        assert observed == {"exit": 0}, report
        return "published after targeted kubectl"

    assert "digest" not in report and not output.exists(), report
    assert report["refusal"].startswith("Application qualification revision "), report
    if isinstance(expected, str):
        assert report["refusal"].endswith(
            f" source qualification/overlay: {expected}"
        ), report
        assert observed is None, report
        return f"Deploy refused before targeted kubectl ({expected})"

    assert report["refusal"].endswith(
        " source qualification/overlay: kubectl failed; verify the pinned input and render tool"
    ), report
    assert observed is not None and observed["exit"] == 1, report
    assert all(part in observed["diagnostic"] for part in expected), report
    return f"targeted kubectl refused ({', '.join(expected)})"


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
    assert original["fixture_renderer"] is None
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
    git(
        stage,
        "clone",
        "-q",
        "--local",
        "--no-hardlinks",
        "--no-checkout",
        "--template=",
        ROOT,
        deploy,
    )
    git(
        stage,
        "clone",
        "-q",
        "--local",
        "--no-hardlinks",
        "--no-checkout",
        "--template=",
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
    outside = stage / "outside.yaml"
    write_yaml(
        outside,
        {
            "apiVersion": "v1",
            "kind": "ConfigMap",
            "metadata": {"name": "outside-scratch-canary"},
        },
    )

    missing_input = "missing local Kustomize input; check the pinned source"
    invalid_path = "source path must be relative to the selected Git tree"
    unsupported_field = (
        "unsupported Kustomize source fields; review its render semantics"
    )
    ambiguous_prefix = "ambiguous namePrefix override; verify Argo merge semantics"
    patch_load = "failed to get the patch file from path(missing.yaml)"
    expectations = {
        "positive": (None, None),
        "missing resource": (
            missing_input,
            (
                "accumulating resources from 'missing.yaml'",
                "/input/nested/missing.yaml",
            ),
        ),
        "self-reference": (
            invalid_path,
            ("accumulating resources from '.'", "cycle detected"),
        ),
        "remote resource": (
            "select a pinned local Kustomize input",
            ("dial tcp 127.0.0.1:0:", "no 'git' program on path"),
        ),
        "absolute scratch resource": (
            invalid_path,
            (str(outside), "evalsymlink failure", "cannot be absolute"),
        ),
        "outside nested root file": (
            invalid_path,
            (
                "security; file '/input/sibling.yaml' is not in or below '/input/nested'",
            ),
        ),
        "outside nested root directory": (invalid_path, None),
        "missing generator input": (
            missing_input,
            ("file sources: [key=missing.txt]", "/input/nested/missing.txt"),
        ),
        "missing nested patch": (
            missing_input,
            (patch_load, "/input/nested/missing.yaml"),
        ),
        "override patch file": (missing_input, (patch_load, "/input/missing.yaml")),
        "nested built-in field": (unsupported_field, None),
        "plugins": (unsupported_field, ("external plugins disabled",)),
        "Helm": (unsupported_field, ("must specify --enable-helm",)),
        "ambiguous prefix": (ambiguous_prefix, ambiguous_prefix),
    }
    for i, (case, expected) in enumerate(expectations.items()):
        git(deploy, "checkout", "-q", "--detach", BASE)
        git(environment, "checkout", "-q", "--detach", graph)
        revision = configure_case(deploy, environment, case, outside)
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
        observed = [
            check_outcome(report, output, outcome)
            for (report, output), outcome in zip(reports, expected, strict=True)
        ]
        if case == "positive":
            check_positive(reports[0][1])
            assert reports[0][0] == reports[1][0]
            equal_bytes(reports[0][1], reports[1][1])
        if case == "nested built-in field":
            assert any(
                manifest["metadata"].get("name") == "qualified-case-local"
                and manifest["metadata"].get("labels", {}).get("qualification")
                == "synthetic"
                for _, manifest in retained_manifests(reports[1][1])
            )
        if case == "outside nested root directory":
            assert any(
                manifest["metadata"].get("name") == "qualified-sibling"
                and manifest["metadata"].get("namespace") == "qualification-ns"
                and (member["owner"], member["stage"]) == ("argo", "workloads")
                for member, manifest in retained_manifests(reports[1][1])
            )
        print(f"{case}: {' / '.join(observed)}")


def main():
    if sys.flags.optimize:
        raise SystemExit("Run the qualification without Python optimization (-O).")
    if sys.argv[1] == "--worker":
        print(json.dumps(worker(*sys.argv[2:])))
        return
    sources, kubectl = map(lambda value: Path(value).resolve(strict=True), sys.argv[1:])
    assert hashlib.sha256(kubectl.read_bytes()).hexdigest() == KUBECTL_SHA256
    print(run("bwrap", "--version", text=True).strip())
    with tempfile.TemporaryDirectory(
        prefix="perfeng-kustomize-qualification-"
    ) as directory:
        stage = Path(directory)
        controls(stage)
        baseline = stage / "current"
        baseline.mkdir()
        archive = git(ROOT, "archive", BASE, text=False)
        run("tar", "-x", "-C", baseline, input=archive, env=fixture_environment())
        candidate = stage / "delegate"
        shutil.copytree(baseline, candidate, symlinks=True)
        git(candidate, "apply", ROOT / "docs/kustomize-profile-pilot.patch")
        exercise(stage, baseline, candidate, sources, kubectl)


if __name__ == "__main__":
    main()

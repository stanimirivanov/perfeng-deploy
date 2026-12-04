"""Render the installer's selected Argo graph from local, pinned Git objects."""

import io
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path, PurePosixPath

import yaml


class Refusal(ValueError):
    pass


def run(args, *, cwd=None, input_text=None):
    """Never include source content, subprocess output or credentials in failures."""
    try:
        return subprocess.run(
            args,
            cwd=cwd,
            input=input_text,
            capture_output=True,
            text=True,
            check=True,
            timeout=90,
            env={
                **os.environ,
                "KUBECONFIG": os.devnull,
                "GIT_NO_REPLACE_OBJECTS": "1",
                "GIT_TERMINAL_PROMPT": "0",
            },
        ).stdout
    except (OSError, subprocess.SubprocessError) as exc:
        raise Refusal(
            f"{Path(args[0]).name} failed; verify the pinned input and render tool"
        ) from exc


def commit(repo, revision):
    if not isinstance(revision, str) or not re.fullmatch(r"[a-f0-9]{40}", revision):
        raise Refusal("select a full immutable Git commit")
    if run(["git", "-C", repo, "cat-file", "-t", revision]).strip() != "commit":
        raise Refusal("selected Git object must be a commit")


def source_repo(sources, url):
    match = re.fullmatch(r"https://github\.com/stanimirivanov/([a-z0-9-]+)\.git", url)
    if not match:
        raise Refusal("unsupported Git repository; use a reviewed source checkout")
    repo = sources / match[1]
    origin = run(["git", "-C", repo, "remote", "get-url", "origin"]).strip()
    if origin.removesuffix(".git") != url.removesuffix(".git"):
        raise Refusal(f"{match[1]} checkout has an unexpected origin")
    return repo


def plain_path(value):
    path = PurePosixPath(value)
    if path.is_absolute() or ".." in path.parts or not path.parts:
        raise Refusal("source path must be relative to the selected Git tree")
    return path


def unpack_source(repo, revision, path, dest):
    commit(repo, revision)
    tree = f"{revision}:{plain_path(path)}"
    try:
        archive = subprocess.run(
            ["git", "-C", repo, "archive", "--format=tar", tree],
            capture_output=True,
            check=True,
            timeout=90,
            env={**os.environ, "GIT_NO_REPLACE_OBJECTS": "1"},
        ).stdout
        with tarfile.open(fileobj=io.BytesIO(archive)) as entries:
            for entry in entries:
                target = dest / plain_path(entry.name)
                if entry.isdir():
                    target.mkdir(parents=True, exist_ok=True)
                elif entry.isfile():
                    target.parent.mkdir(parents=True, exist_ok=True)
                    with target.open("xb") as file:
                        shutil.copyfileobj(entries.extractfile(entry), file)
                else:
                    raise Refusal("source contains an unsupported link or special file")
    except (subprocess.SubprocessError, tarfile.TarError) as exc:
        raise Refusal(
            "cannot extract pinned chart or overlay; verify the source path"
        ) from exc


def only(mapping, allowed, label):
    if not isinstance(mapping, dict) or set(mapping) - set(allowed):
        raise Refusal(f"unsupported {label}; review its render semantics")


def check_kustomization(directory, seen):
    """The offline profile accepts only local resources and generator inputs."""
    if directory in seen:
        raise Refusal("cyclic Kustomize resource directory")
    config = yaml.safe_load((directory / "kustomization.yaml").read_text())
    only(
        config,
        {
            "apiVersion",
            "kind",
            "resources",
            "namespace",
            "patches",
            "generatorOptions",
            "configMapGenerator",
            "secretGenerator",
            "images",
            "replicas",
            "namePrefix",
            "nameSuffix",
        },
        "Kustomize source fields",
    )

    def local(value):
        if not isinstance(value, str) or ":" in value or "//" in value or "?" in value:
            raise Refusal("select a pinned local Kustomize input")
        path = directory / plain_path(value)
        if not path.exists():
            raise Refusal("missing local Kustomize input; check the pinned source")
        return path

    for resource in config.get("resources", []):
        path = local(resource)
        if path.is_dir():
            check_kustomization(path, seen | {directory})
    for patch in config.get("patches", []):
        if "path" in patch:
            local(patch["path"])
    for kind in ("configMapGenerator", "secretGenerator"):
        for generator in config.get(kind, []):
            for file in generator.get("files", []):
                local(file.split("=", 1)[-1])
            for file in generator.get("envs", []):
                local(file)
    return config


def render_source(source, sources, namespace, name, target, scratch):
    only(
        source,
        {"repoURL", "targetRevision", "path", "helm", "kustomize"},
        "Application source options",
    )
    repo = source_repo(sources, source["repoURL"])
    with tempfile.TemporaryDirectory(dir=scratch) as temporary:
        directory = Path(temporary)
        unpack_source(repo, source["targetRevision"], source["path"], directory)
        if (directory / "Chart.yaml").is_file():
            if "kustomize" in source:
                raise Refusal("ambiguous chart and Kustomize options")
            helm = source.get("helm", {})
            only(
                helm,
                {"releaseName", "valuesObject", "valueFiles", "values", "parameters"},
                "Helm options",
            )
            cmd = [
                "helm",
                "template",
                helm.get("releaseName", name),
                str(directory),
                "--namespace",
                namespace,
                "--kube-version",
                target["kubeVersion"],
                "--include-crds",
            ]
            for api in target.get("apiVersions", []):
                cmd.extend(["--api-versions", api])
            for file in helm.get("valueFiles", []):
                cmd.extend(["-f", str(directory / plain_path(file))])
            if "valuesObject" in helm or "values" in helm:
                cmd.extend(["-f", "-"])
            for p in helm.get("parameters", []):
                only(p, {"name", "value", "forceString"}, "Helm parameter")
                cmd.extend(
                    [
                        "--set-string" if p.get("forceString") else "--set",
                        p["name"] + "=" + p["value"],
                    ]
                )
            values = (
                json.dumps(helm["valuesObject"])
                if "valuesObject" in helm
                else helm.get("values")
            )
            rendered = run(cmd, input_text=values)
        else:
            if "helm" in source:
                raise Refusal("selected chart has no Chart.yaml")
            kfile = directory / "kustomization.yaml"
            if not kfile.is_file():
                raise Refusal(
                    "unsupported source layout; provide a reviewed Kustomize or Helm render"
                )
            opts = source.get("kustomize", {})
            only(
                opts,
                {
                    "patches",
                    "namespace",
                    "namePrefix",
                    "nameSuffix",
                    "images",
                    "replicas",
                },
                "Kustomize options",
            )
            config = check_kustomization(directory, set())
            if opts:
                for key, value in opts.items():
                    if key == "patches":
                        config.setdefault(key, []).extend(value)
                    elif key in config and key in {
                        "replicas",
                        "images",
                        "namePrefix",
                        "nameSuffix",
                    }:
                        raise Refusal(
                            f"ambiguous {key} override; verify Argo merge semantics"
                        )
                    else:
                        config[key] = value
                kfile.write_text(yaml.safe_dump(config))
                check_kustomization(directory, set())
            rendered = run(["kubectl", "kustomize", str(directory)])
        return [r for r in yaml.safe_load_all(rendered) if r is not None]


def graph(selection, sources, scratch):
    records, visited, applications = [], set(), []
    target = selection["target"]
    only(target, {"kubeVersion", "apiVersions"}, "target settings")

    def visit(app, root=False):
        meta, spec = app["metadata"], app["spec"]
        name = meta["name"]
        identity = (meta.get("namespace", "argocd"), name)
        if identity in visited:
            raise Refusal(f"duplicate or cyclic Application {name}")
        visited.add(identity)
        sync = spec.get("syncPolicy", {})
        automated = sync.get("automated")
        if automated is not None and (
            not isinstance(automated, dict) or automated.get("enabled") is not False
        ):
            raise Refusal("selected Application must use manual sync at its delivery gate")
        dest = spec["destination"]
        if dest.get("server") != "https://kubernetes.default.svc" or not dest.get(
            "namespace"
        ):
            raise Refusal(f"Application {name} has an unresolved target destination")
        if "source" in spec and "sources" in spec:
            raise Refusal(f"Application {name} has ambiguous source selection")
        selected = spec["sources"] if "sources" in spec else [spec["source"]]
        if not selected:
            raise Refusal(f"Application {name} has no selected sources")
        stage = (
            "root"
            if root
            else "foundations"
            if name in selection["foundationApplications"]
            else "workloads"
        )
        # Argo uses the last resource when multiple sources emit the same identity.
        resources = {}
        for source in selected:
            rev = source.get("targetRevision", "unresolved")
            applications.append(
                dict(
                    name=name,
                    revision=rev,
                    source=source.get("path"),
                    repository=source.get("repoURL"),
                    namespace=dest["namespace"],
                    stage=stage,
                )
            )
            try:
                for obj in render_source(
                    source, sources, dest["namespace"], name, target, scratch
                ):
                    m = obj["metadata"]
                    key = (
                        obj["apiVersion"].split("/")[0]
                        if "/" in obj["apiVersion"]
                        else "",
                        obj["kind"],
                        m.get("namespace", dest["namespace"]),
                        m["name"],
                    )
                    resources[key] = (rev, obj)
            except (ValueError, KeyError, TypeError, yaml.YAMLError) as exc:
                detail = (
                    str(exc)
                    if isinstance(exc, Refusal)
                    else "malformed source or resource"
                )
                raise Refusal(
                    f"Application {name} revision {rev} source {source.get('path', '?')}: {detail}"
                ) from exc
        for rev, obj in resources.values():
            if (obj["apiVersion"], obj["kind"]) == (
                "argoproj.io/v1alpha1",
                "Application",
            ):
                visit(obj)
            else:
                records.append((name, rev, stage, dest["namespace"], obj))

    visit(selection["root"], root=True)
    return records, applications


# This adapter executes only the reviewed offline native preparation renderer.
# Native Jobs are created separately from the Application graph by the named installer.
ENV_URL = "https://github.com/stanimirivanov/perfeng-environment.git"
NATIVE_REV = "cd4f3927e0a19895d8e1149321bf557e7d13c533"
STEPS = (
    "configmaps",
    "bucket",
    "database-roles",
    "keycloak-database",
    "migration",
    "schema-qualification",
    "runtime-grants",
    "execution-registry",
)


def native_checkout(revision, sources, scratch):
    if revision != NATIVE_REV:
        raise Refusal(
            "review the native preparation renderer before selecting a new revision"
        )
    repo = source_repo(sources, ENV_URL)
    commit(repo, revision)
    root = Path(scratch) / "preparation"
    run(["git", "clone", "--quiet", "--local", "--no-checkout", str(repo), str(root)])
    run(["git", "-C", root, "remote", "set-url", "origin", ENV_URL])
    run(["git", "-C", root, "checkout", "--quiet", "--detach", revision])
    return root


def installer_root(selected, checkout):
    # The reviewed installer defines all publishable fields and their values.
    # A new release may select a different immutable graph at the same locator.
    canonical = yaml.safe_load(run([
        sys.executable, "scripts/gitops.py", "render-checkout-root",
        "--named-checkout", "--revision", NATIVE_REV,
    ], cwd=checkout))
    try:
        revision = selected["spec"]["source"]["targetRevision"]
    except (KeyError, TypeError):
        raise Refusal("invalid installer root source") from None
    if not isinstance(revision, str) or not re.fullmatch(r"[a-f0-9]{40}", revision):
        raise Refusal("installer root must select a full immutable revision")
    canonical["spec"]["source"]["targetRevision"] = revision
    # JSON comparison distinguishes malformed numeric flags from booleans.
    if json.dumps(selected, sort_keys=True) != json.dumps(canonical, sort_keys=True):
        raise Refusal("installer root differs from its reviewed manual Application")
    return canonical


def preparation(revision, root):
    records = []
    for step in STEPS:
        output = run(
            [
                sys.executable,
                "scripts/gitops.py",
                "render-checkout-preparation",
                "--named-checkout",
                "--revision",
                revision,
                "--step",
                step,
            ],
            cwd=root,
        )
        stage = "preparation-inputs" if step == "configmaps" else "preparation"
        for obj in yaml.safe_load_all(output):
            records.append(
                (
                    "named-preparation",
                    revision,
                    stage,
                    obj["metadata"]["namespace"],
                    obj,
                )
            )
    return records


def runtime_jobs(records):
    """Expand the selected Control Plane package's mounted native Job templates."""
    maps = {
        (obj["metadata"].get("namespace", ns), obj["metadata"]["name"]): (rev, obj)
        for _, rev, _, ns, obj in records
        if obj["kind"] == "ConfigMap"
    }
    for app, _, stage, ns, obj in records:
        if obj["kind"] != "Deployment" or obj["metadata"]["name"] != "control-plane":
            continue
        pod = obj["spec"]["template"]["spec"]
        env = [
            e
            for container in pod["containers"]
            for e in container.get("env", [])
            if e["name"] == "PERFENG_KUBERNETES_NAMESPACE"
        ]
        volumes = [v for v in pod["volumes"] if v["name"] == "registry"]
        if len(env) != 1 or not env[0].get("value") or len(volumes) != 1:
            raise Refusal(
                f"{app}: review runtime registry contract and execution namespace"
            )
        volume = volumes[0]["configMap"]
        rev, cm = maps[(obj["metadata"].get("namespace", ns), volume["name"])]
        for item in volume["items"]:
            if not item["path"].startswith("jobs/"):
                continue
            job = yaml.safe_load(cm["data"][item["key"]])
            if (job["apiVersion"], job["kind"]) != ("batch/v1", "Job"):
                raise Refusal(
                    f"{app} revision {rev}: review unsupported runtime template"
                )
            job["metadata"]["generateName"] = (
                "registry-" + Path(item["path"]).stem + "-"
            )
            yield app, rev, "run", env[0]["value"], job

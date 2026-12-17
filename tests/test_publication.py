"""Release qualification through the command that actually publishes the handoff."""

from collections import Counter
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
import pytest
from pathlib import Path

import yaml

from handoff.canonical_json import encode

pytestmark = pytest.mark.integration

ROOT = Path(__file__).resolve().parents[1]
ENV = "perfeng-environment"
BASE = json.loads((ROOT / "release/selection.json").read_bytes())["graphRevision"]
CHART = "8a61a8e02733dc90214bc94eca9de36f7862a3ae"
CHILDREN = Path("gitops/environments/checkout-439")


def git(path, *args):
    return subprocess.check_output(
        ["git", "-C", path, *args], text=True, stderr=subprocess.PIPE
    ).strip()


def clone(source, target, revision):
    subprocess.run(
        [
            "git",
            "clone",
            "-q",
            "--local",
            "--no-hardlinks",
            "--no-checkout",
            source,
            target,
        ],
        check=True,
    )
    git(target, "checkout", "-q", "--detach", revision)


def snapshot(repo):
    git(repo, "add", "-A")
    git(
        repo,
        "-c",
        "user.name=Release Test",
        "-c",
        "user.email=test@example.invalid",
        "commit",
        "-qm",
        "Synthetic release candidate",
    )
    return git(repo, "rev-parse", "HEAD")


# Run the CLI with a strict subprocess allowlist throughout publication.
OFFLINE_PUBLISH = """
import runpy
import subprocess

run = subprocess.run

def guarded(args, *positional, **kwargs):
    if args[0] not in {"git", "helm", "kubectl", "check-preparation-pod"} or args[:2] == ["git", "clone"]:
        raise AssertionError(f"unapproved publication tool: {args[0]}")
    return run(args, *positional, **kwargs)

subprocess.run = guarded
runpy.run_module("handoff", run_name="__main__", alter_sys=True)
"""


def content_sha(value):
    return hashlib.sha256(encode(value)).hexdigest()


def manifest_without_provenance(manifest):
    meta = manifest["metadata"]
    assert meta["labels"].pop("app.kubernetes.io/managed-by") == "perfeng-deploy"
    meta.pop("annotations", None)
    return manifest


def handoff_without_publication_identity(handoff, revision, payload):
    release = handoff["release"]
    assert release.pop("deployRevision") == revision
    assert release.pop("payloadDigest") == payload
    for row in handoff["requirements"] + handoff["controllerReadiness"]:
        for origin in [*row["consumers"], row.get("producer", {})]:
            if origin.get("application") == "named-preparation":
                assert origin.pop("revision") == revision
    return handoff


class Publication(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        caches = Path(os.environ["PERFENG_SOURCES"]).resolve()
        self.cache = self.root / "sources"
        self.cache.mkdir()
        self.env = self.cache / ENV
        clone(caches / ENV, self.env, BASE)
        git(
            self.env,
            "remote",
            "set-url",
            "origin",
            "https://github.com/stanimirivanov/perfeng-environment.git",
        )
        (self.cache / "perfeng-k8s").symlink_to(caches / "perfeng-k8s")
        self.deploy = self.root / "deploy"
        clone(ROOT, self.deploy, "HEAD")
        self.base = git(self.deploy, "rev-parse", "HEAD")

    def publish(self, revision, dirname, *args, fail=None):
        output = self.root / dirname
        result = subprocess.run(
            [
                sys.executable,
                "-c",
                OFFLINE_PUBLISH,
                "--release",
                revision,
                "--sources",
                self.cache,
                "--output",
                output,
                *args,
            ],
            cwd=self.deploy,
            check=False,
            capture_output=True,
            text=True,
        )
        if fail is not None:
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(fail, result.stderr)
            self.assertFalse(output.exists())
            return result.stdout + result.stderr
        self.assertEqual(result.returncode, 0, result.stderr)
        expected = (
            "sha256:"
            + hashlib.sha256((output / "descriptor.json").read_bytes()).hexdigest()
        )
        self.assertEqual(result.stdout.strip(), expected)
        return json.loads((output / "handoff.json").read_text())

    def select_root(self, rev):
        path = self.deploy / "release/selection.json"
        s = json.loads(path.read_text())
        s["graphRevision"] = rev
        path.write_text(json.dumps(s))
        return snapshot(self.deploy)

    def test_public_images_pull_anonymously_and_control_plane_keeps_registry_secret(
        self,
    ):
        baseline = self.publish(self.base, "baseline")
        names = {row["name"] for row in baseline["requirements"]}
        self.assertNotIn("perfeng-checkout-439-console-registry", names)
        self.assertNotIn("perfeng-execution-registry", names)
        self.assertIn("perfeng-control-plane-registry", names)

    def test_foundation_image_requires_a_reviewed_immutable_pin(self):
        path = self.deploy / "release/selection.json"
        selected = json.loads(path.read_bytes())
        for label, image in (
            ("absent", None),
            ("mutable", "chrislusf/seaweedfs:4.58"),
            ("unreviewed", "chrislusf/seaweedfs:4.58@sha256:" + "a" * 64),
            (
                "affected",
                "chrislusf/seaweedfs:4.45@sha256:fc9f76fa993ad69966ffeb2f65d0318fcae39c6f8e20cf68ef7b3a5cb97769e5",
            ),
        ):
            selected.pop("seaweedfsImage", None)
            if image:
                selected["seaweedfsImage"] = image
            path.write_text(json.dumps(selected))
            self.publish(snapshot(self.deploy), label, fail="reviewed SeaweedFS")

    def test_NEW_01_published_server_key_tracks_selected_chart(self):
        baseline = self.publish(self.base, "baseline")

        def required(bundle, name):
            [row] = [r for r in bundle["requirements"] if r["name"] == name]
            return row

        self.assertIn(
            "PERFENG_DATABASE_URL",
            required(baseline, "perfeng-control-plane-runtime")["keys"],
        )
        server = required(baseline, "perfeng-s3-server-auth-v3")
        self.assertEqual(server["keys"], ["s3.json"])
        self.assertEqual(server["namespace"], "perf-platform")
        self.assertEqual(server["stage"], "foundations")
        self.assertEqual(
            required(baseline, "perfeng-s3-auth")["keys"], ["access-key", "secret-key"]
        )
        self.assertIn(
            "secret-key", required(baseline, "perfeng-s3-uploader-auth")["keys"]
        )
        git(self.env, "checkout", "-q", "--detach", CHART)
        path = self.env / "charts/seaweedfs/templates/statefulset.yaml"
        text = path.read_text()
        self.assertIn("key: s3.json", text)
        path.write_text(text.replace("key: s3.json", "key: reviewed-server.json"))
        chart_rev = snapshot(self.env)
        git(self.env, "checkout", "-q", "--detach", BASE)
        child = self.env / CHILDREN / "seaweedfs-application.yaml"
        child.write_text(child.read_text().replace(CHART, chart_rev))
        candidate = self.select_root(snapshot(self.env))
        changed = self.publish(candidate, "changed")
        self.assertEqual(
            required(changed, server["name"])["keys"], ["reviewed-server.json"]
        )
        diff = self.offline("compare", "baseline", "changed")
        self.assertIn(
            server["name"],
            [r["after"]["name"] for r in json.loads(diff.stdout)["changed"]],
        )
        policy = self.deploy / "release/delivery.json"
        data = json.loads(policy.read_text())
        data["inputs"] = [
            row for row in data["inputs"] if row["name"] != server["name"]
        ]
        policy.write_text(json.dumps(data))
        self.publish(snapshot(self.deploy), "refused", fail=server["name"])

    def test_root_discovers_new_child_and_refuses_incomplete_render(self):
        directory = self.env / "gitops/new-child"
        directory.mkdir()
        (directory / "kustomization.yaml").write_text("resources: [pod.yaml]\n")
        pod = {
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": {"name": "extra"},
            "spec": {
                "containers": [
                    {
                        "name": "test",
                        "image": "example.invalid/test",
                        "envFrom": [{"secretRef": {"name": "new-child-input"}}],
                    }
                ]
            },
        }
        (directory / "pod.yaml").write_text(yaml.safe_dump(pod))
        source_revision = snapshot(self.env)
        app = yaml.safe_load(
            (self.env / CHILDREN / "console-application.yaml").read_text()
        )
        app["metadata"]["name"] = "new-child"
        src = app["spec"]["source"]
        src.pop("kustomize")
        src.update(path="gitops/new-child", targetRevision=source_revision)
        app_path = self.env / CHILDREN / "extra.yaml"
        app_path.write_text(yaml.safe_dump(app))
        with (self.env / CHILDREN / "kustomization.yaml").open("a") as f:
            f.write("- extra.yaml\n")
        base = self.select_root(snapshot(self.env))
        self.publish(base, "unclassified", fail="new-child-input")
        src["path"] = "gitops/broken-child"
        app_path.write_text(yaml.safe_dump(app))
        error = self.publish(
            self.select_root(snapshot(self.env)), "partial", fail="new-child"
        )
        self.assertIn(source_revision, error)
        self.assertIn("gitops/broken-child", error)

    def test_publication_requires_explicit_runtime_policy_and_refuses_root_overrides(
        self,
    ):
        path = self.deploy / "release/selection.json"
        original = json.loads(path.read_text())
        sentinel = "PRIVATE-ROOT-VALUE-MUST-NOT-BE-PUBLISHED"
        selection = {
            **original,
            "root": {"metadata": {"annotations": {"token": sentinel}}},
        }
        path.write_text(json.dumps(selection))
        diagnostic = self.publish(
            snapshot(self.deploy), "override", fail="unsupported selection"
        )
        self.assertNotIn(sentinel, diagnostic)
        original.pop("runtimeTemplates")
        path.write_text(json.dumps(original))
        self.publish(
            snapshot(self.deploy), "policy", fail="expected object for runtimeTemplates"
        )

    def test_migration_refuses_server_image_outside_selected_release(self):
        path = self.env / CHILDREN / "control-plane-application.yaml"
        app = yaml.safe_load(path.read_text())
        values = app["spec"]["sources"][0]["helm"]["valuesObject"]
        repository, _, _ = values["image"].partition("@")
        values["image"] = repository + "@sha256:" + "a" * 64
        path.write_text(yaml.safe_dump(app))
        self.publish(
            self.select_root(snapshot(self.env)),
            "mismatch",
            fail="preparation step migration: rendered Control Plane server image differs from the selected release",
        )

    def test_migration_refuses_conflicting_explicit_job_image(self):
        path = self.deploy / "release/preparation/migration.yaml"
        job = yaml.safe_load(path.read_text())
        job["spec"]["template"]["spec"]["containers"][0]["image"] = (
            "ghcr.io/stanimirivanov/perfeng-control-plane@sha256:" + "d" * 64
        )
        path.write_text(yaml.safe_dump(job))
        self.publish(
            snapshot(self.deploy),
            "conflict",
            fail="preparation step migration: migration image differs from the selected Control Plane release",
        )

    def test_migration_refuses_matching_foreign_image_in_effective_deployment(self):
        self.publish(self.base, "baseline")
        baseline = self.root / "baseline"
        members = json.loads((baseline / "payload.json").read_bytes())["members"]
        manifests = [
            json.loads((baseline / row["path"]).read_bytes()) for row in members
        ]
        [server] = [
            obj
            for obj in manifests
            if obj["kind"] == "Deployment"
            and obj["metadata"]["name"] == "control-plane"
        ]
        image = "ghcr.io/another-owner/perfeng-control-plane@sha256:" + "e" * 64
        server["spec"]["template"]["spec"]["containers"][0]["image"] = image
        overlay = self.env / "override"
        overlay.mkdir()
        (overlay / "deployment.yaml").write_text(yaml.safe_dump(server))
        (overlay / "kustomization.yaml").write_text("resources: [deployment.yaml]\n")
        source_revision = snapshot(self.env)
        child = self.env / CHILDREN / "control-plane-application.yaml"
        app = yaml.safe_load(child.read_text())
        app["spec"]["sources"].append(
            {
                "repoURL": "https://github.com/stanimirivanov/perfeng-environment.git",
                "targetRevision": source_revision,
                "path": "override",
            }
        )
        child.write_text(yaml.safe_dump(app))
        path = self.env / "deployments/checkout-439.json"
        release = json.loads(path.read_bytes())
        release["controlPlane"]["image"] = image
        path.write_text(json.dumps(release))
        policy = self.deploy / "release/delivery.json"
        delivery = json.loads(policy.read_bytes())
        [contract] = [
            row
            for row in delivery["contracts"]
            if row["application"] == app["metadata"]["name"]
        ]
        contract["revision"] = source_revision
        policy.write_text(json.dumps(delivery))
        self.publish(
            self.select_root(snapshot(self.env)),
            "foreign",
            fail="preparation step migration: unexpected Control Plane image repository",
        )

    def test_migration_tracks_reselected_control_plane_image_and_provenance(self):
        path = self.env / "deployments/checkout-439.json"
        release = json.loads(path.read_bytes())
        image = "ghcr.io/stanimirivanov/perfeng-control-plane@sha256:" + "b" * 64
        revision = "c" * 40
        release["controlPlane"].update(image=image, sourceRevision=revision)
        path.write_text(json.dumps(release))

        child = self.env / CHILDREN / "control-plane-application.yaml"
        app = yaml.safe_load(child.read_text())
        app["spec"]["sources"][0]["helm"]["valuesObject"]["image"] = image
        child.write_text(yaml.safe_dump(app))
        self.publish(self.select_root(snapshot(self.env)), "reselected")
        output = self.root / "reselected"
        self.assertEqual(
            self.offline("verify", "reselected").stdout,
            (output / "handoff.json").read_bytes(),
        )
        members = json.loads((output / "payload.json").read_bytes())["members"]
        manifests = [
            json.loads((output / member["path"]).read_bytes()) for member in members
        ]
        [job] = [
            obj
            for obj in manifests
            if obj["metadata"].get("generateName") == "perfeng-checkout-439-migration-"
        ]
        [server] = [
            obj
            for obj in manifests
            if obj["kind"] == "Deployment"
            and obj["metadata"]["name"] == "control-plane"
        ]
        self.assertEqual(
            job["metadata"]["annotations"]["perfeng.io/source-revision"], revision
        )
        for obj, name in [(job, "migrate"), (server, "control-plane")]:
            containers = obj["spec"]["template"]["spec"]["containers"]
            self.assertEqual(
                [c["image"] for c in containers if c["name"] == name], [image]
            )

    def test_publication_refuses_omitted_or_changed_pinned_preparation_input(self):
        path = self.deploy / "release/preparation/inputs.json"
        original = json.loads(path.read_text())
        omitted = dict(original)
        omitted.pop("keycloak-database.sh")
        path.write_text(json.dumps(omitted))
        diagnostic = self.publish(
            snapshot(self.deploy), "omitted", fail="preparation step keycloak-database"
        )
        self.assertIn("pinned input keycloak-database.sh", diagnostic)

        pin = original["database-roles.sh"]
        sentinel = "SYNTHETIC-PRIVATE-INPUT"
        (self.env / pin["path"]).write_text(sentinel)
        pin["targetRevision"] = snapshot(self.env)
        path.write_text(json.dumps(original))
        diagnostic = self.publish(
            snapshot(self.deploy), "changed", fail="preparation step database-roles"
        )
        self.assertIn("pinned input digest mismatch", diagnostic)
        self.assertNotIn(sentinel, diagnostic)

    def offline(self, mode, *bundles):
        args = []
        # Run installed package files alone, outside the Git checkout.
        tool = self.root / "verifier"
        if not tool.exists():
            shutil.copytree(ROOT / "handoff", tool / "handoff")
        for name in bundles:
            path = self.root / name
            identity = hashlib.sha256(
                (path / "descriptor.json").read_bytes()
            ).hexdigest()
            args.extend([str(path), "sha256:" + identity])
        return subprocess.run(
            [sys.executable, "-m", "handoff", mode, *args],
            cwd=tool,
            env={**os.environ, "PATH": "", "PERFENG_SOURCES": ""},
            capture_output=True,
            check=True,
        )

    def test_retained_bundle_and_offline_verification(self):
        self.publish(self.base, "candidate")
        path = self.root / "candidate"
        index = json.loads((path / "payload.json").read_text())
        groups = {}
        for record in index["members"]:
            obj = json.loads((path / record["path"]).read_text())
            groups.setdefault(record["owner"], []).append(obj["kind"])
        self.assertEqual(groups["argo"].count("Application"), 7)
        self.assertEqual(groups["installer"].count("Job"), 7)
        self.assertNotIn("Job", groups["argo"])
        self.assertEqual(
            self.offline("verify", "candidate").stdout,
            (path / "handoff.json").read_bytes(),
        )
        descriptor = (path / "descriptor.json").read_bytes()
        expected = "sha256:" + hashlib.sha256(descriptor).hexdigest()
        for filename in [
            "descriptor.json",
            "delivery.json",
            "root.json",
            "payload.json",
            index["members"][0]["path"],
            "handoff.json",
        ]:
            with self.subTest(filename=filename):
                file = path / filename
                original = file.read_bytes()
                file.write_bytes(original + b" ")
                result = subprocess.run(
                    [sys.executable, "-m", "handoff", "verify", path, expected],
                    cwd=self.root / "verifier",
                    check=False,
                    capture_output=True,
                )
                self.assertNotEqual(result.returncode, 0)
                self.assertFalse(result.stdout)
                file.write_bytes(original)
        # Rebinding the handoff hash cannot disguise a handoff that disagrees with the manifests.
        bad = b'{"requirements": []}'
        (path / "handoff.json").write_bytes(bad)
        doc = json.loads(descriptor)
        doc["handoff"] = "sha256:" + hashlib.sha256(bad).hexdigest()
        (path / "descriptor.json").write_text(json.dumps(doc))
        with self.assertRaises(subprocess.CalledProcessError) as failure:
            self.offline("verify", "candidate")
        self.assertIn(b"differs", failure.exception.stderr)

    def test_private_secret_is_refused_before_publication(self):
        manifest = self.env / CHILDREN / "fixture-secret.yaml"
        manifest.write_text(
            "apiVersion: v1\nkind: Secret\nmetadata: {name: private-input}\n"
            "stringData: {opaque: NEVER-PUBLISH-THIS}\n"
        )
        with (self.env / CHILDREN / "kustomization.yaml").open("a") as f:
            f.write("- fixture-secret.yaml\n")
        diagnostic = self.publish(
            self.select_root(snapshot(self.env)), "secret", fail="Secret data"
        )
        self.assertNotIn("NEVER-PUBLISH-THIS", diagnostic)

    def test_child_cannot_activate_before_its_delivery_gate(self):
        child = self.env / CHILDREN / "seaweedfs-application.yaml"
        manifest = yaml.safe_load(child.read_text())
        manifest["spec"]["syncPolicy"]["automated"] = {}
        child.write_text(yaml.safe_dump(manifest))
        self.publish(
            self.select_root(snapshot(self.env)), "automated", fail="manual sync"
        )

    def test_two_clean_workspaces_publish_identical_reviewed_releases(self):
        handoff = self.publish(self.base, "one")
        other = self.root / "clean"
        clone(ROOT, other, self.base)
        other_sources = self.root / "clean-sources"
        other_sources.mkdir()
        for repo in (ENV, "perfeng-k8s"):
            target = other_sources / repo
            origin = git(self.cache / repo, "remote", "get-url", "origin")
            git(
                other_sources,
                "clone",
                "-q",
                "--local",
                "--no-hardlinks",
                "--bare",
                self.cache / repo,
                target,
            )
            git(target, "remote", "set-url", "origin", origin)
        self.deploy, self.cache = other, other_sources
        self.publish(self.base, "two")

        one, two = self.root / "one", self.root / "two"
        files = {path.relative_to(one) for path in one.rglob("*") if path.is_file()}
        self.assertEqual(
            files, {path.relative_to(two) for path in two.rglob("*") if path.is_file()}
        )
        for file in sorted(files):
            self.assertEqual((one / file).read_bytes(), (two / file).read_bytes(), file)
        self.assertEqual(
            self.offline("verify", "two").stdout, (one / "handoff.json").read_bytes()
        )

        assert_reviewed_release(one, self.base, handoff)


def assert_reviewed_release(directory, revision, handoff):
    expected = json.loads(
        (ROOT / "tests/fixtures/checkout-439-publication.json").read_bytes()
    )
    assert revision != expected["deployBaseline"]
    root = json.loads((directory / "root.json").read_bytes())
    assert content_sha(manifest_without_provenance(root)) == expected["rootSHA256"]
    index = json.loads((directory / "payload.json").read_bytes())
    argo = [row for row in index["members"] if row["owner"] == "argo"]
    assert content_sha(argo) == expected["argoMembersSHA256"]
    installer = [row for row in index["members"] if row["owner"] == "installer"]
    for row, reviewed in zip(installer, expected["preparation"], strict=True):
        obj = json.loads((directory / row["path"]).read_bytes())
        meta = obj["metadata"]
        assert row["application"] == "named-preparation"
        assert row["revision"] == revision
        assert meta["namespace"] == row["namespace"]
        annotations = meta.get("annotations", {})
        if reviewed["name"] == "perfeng-checkout-439-migration-":
            assert annotations == {
                "perfeng.io/source-revision": "1d031b227fd3828f910406e42e50c7986a0023b5"
            }
        else:
            assert annotations == {}
        assert {
            "kind": obj["kind"],
            "name": meta.get("name", meta.get("generateName")),
            "stage": row["stage"],
            "namespace": row["namespace"],
            "sha256": content_sha(manifest_without_provenance(obj)),
        } == reviewed
    payload = json.loads((directory / "descriptor.json").read_bytes())["payload"]
    rows = handoff["requirements"] + handoff["controllerReadiness"]
    assert Counter(row["stage"] for row in rows) == {
        "foundations": 3,
        "preparation": 5,
        "workloads": 12,
        "run": 1,
    }
    assert {row["source"] for row in rows} == {"external", "generated"}
    normalized = handoff_without_publication_identity(handoff, revision, payload)
    assert content_sha(normalized) == expected["handoffSHA256"]

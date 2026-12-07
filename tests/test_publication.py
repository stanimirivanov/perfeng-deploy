"""Release qualification through the command that actually publishes the handoff."""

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

pytestmark = pytest.mark.integration

ROOT = Path(__file__).resolve().parents[1]
ENV = "perfeng-environment"
BASE = "cd4f3927e0a19895d8e1149321bf557e7d13c533"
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
                "-m",
                "handoff",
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
        s["root"]["spec"]["source"]["targetRevision"] = rev
        path.write_text(json.dumps(s))
        return snapshot(self.deploy)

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

    def test_root_only_publishes_reviewed_identity_and_manual_policy(self):
        path = self.deploy / "release/selection.json"
        original = path.read_text()
        sentinel = "PRIVATE-ROOT-VALUE-MUST-NOT-BE-PUBLISHED"
        for key in ("annotations", "valuesObject", "automated", "project"):
            with self.subTest(key=key):
                selection = json.loads(original)
                root = selection["root"]
                if key == "annotations":
                    root["metadata"][key] = {"example.invalid/token": sentinel}
                elif key == "valuesObject":
                    root["spec"]["source"]["helm"] = {key: {"token": sentinel}}
                elif key == "project":
                    root["spec"][key] = sentinel
                else:
                    root["spec"]["syncPolicy"][key] = {}
                path.write_text(json.dumps(selection))
                diagnostic = self.publish(
                    snapshot(self.deploy), key, fail="installer root"
                )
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

    def test_two_clean_workspaces_publish_identical_handoffs_and_installer_roots(self):
        self.publish(self.base, "one")
        other = self.root / "clean"
        clone(ROOT, other, self.base)
        self.deploy = other
        self.publish(self.base, "two")
        for file in (
            "descriptor.json",
            "handoff.json",
            "payload.json",
            "delivery.json",
            "root.json",
        ):
            self.assertEqual(
                (self.root / "one" / file).read_bytes(),
                (self.root / "two" / file).read_bytes(),
            )
        root = json.loads((self.root / "one/root.json").read_text())
        expected = subprocess.check_output(
            [
                sys.executable,
                "scripts/gitops.py",
                "render-checkout-root",
                "--named-checkout",
                "--revision",
                BASE,
            ],
            cwd=self.env,
            text=True,
        )
        self.assertEqual(root, yaml.safe_load(expected))

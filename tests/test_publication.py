"""Release qualification through the command that actually publishes the handoff."""

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

import yaml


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
        ["git", "clone", "-q", "--local", "--no-checkout", source, target], check=True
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
            capture_output=True,
            text=True,
        )
        if fail is not None:
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(fail, result.stderr)
            self.assertFalse(output.exists())
            return result.stdout + result.stderr
        self.assertEqual(result.returncode, 0, result.stderr)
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

        self.assertIn("PERFENG_DATABASE_URL", required(baseline, "perfeng-control-plane-runtime")["keys"])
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
        changed = self.publish(candidate, "changed", "--previous", self.base)
        self.assertEqual(
            required(changed, server["name"])["keys"], ["reviewed-server.json"]
        )
        self.assertIn(server["name"], (self.root / "changed/changes.json").read_text())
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
                diagnostic = self.publish(snapshot(self.deploy), key, fail="installer root")
                self.assertNotIn(sentinel, diagnostic)

    def test_previous_comparison_uses_the_previous_publisher(self):
        # A historical publisher reported this responsibility. The new one does not.
        historical = self.deploy / "handoff/__main__.py"
        historical.write_text(
            "import json, sys\nfrom pathlib import Path\n"
            "args = dict(zip(sys.argv[1::2], sys.argv[2::2]))\n"
            "out = Path(args['--output'])\nout.mkdir()\n"
            "old = {'release': {'deployRevision': args['--release']}, "
            "'requirements': [{'namespace': 'old', 'kind': 'Secret', "
            "'name': 'retired-input'}]}\n"
            "(out / 'handoff.json').write_text(json.dumps(old))\n"
        )
        old = snapshot(self.deploy)
        git(self.deploy, "checkout", "-q", "--detach", self.base)
        self.publish(self.base, "comparison", "--previous", old)
        changes = json.loads((self.root / "comparison/changes.json").read_text())
        self.assertEqual([r["name"] for r in changes["removed"]], ["retired-input"])

    def test_child_cannot_activate_before_its_delivery_gate(self):
        child = self.env / CHILDREN / "seaweedfs-application.yaml"
        manifest = yaml.safe_load(child.read_text())
        manifest["spec"]["syncPolicy"]["automated"] = {}
        child.write_text(yaml.safe_dump(manifest))
        self.publish(self.select_root(snapshot(self.env)), "automated", fail="manual sync")

    def test_two_clean_workspaces_publish_identical_handoffs_and_installer_roots(self):
        self.publish(self.base, "one")
        other = self.root / "clean"
        clone(ROOT, other, self.base)
        self.deploy = other
        self.publish(self.base, "two")
        for file in ("handoff.json", "root.json"):
            self.assertEqual(
                (self.root / "one" / file).read_bytes(),
                (self.root / "two" / file).read_bytes(),
            )
        root = json.loads((self.root / "one/root.json").read_text())
        expected = subprocess.check_output(
            [sys.executable, "scripts/gitops.py", "render-checkout-root",
             "--named-checkout", "--revision", BASE], cwd=self.env, text=True
        )
        self.assertEqual(root, yaml.safe_load(expected))

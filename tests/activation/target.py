"""Recording Argo and Kubernetes target."""

from copy import deepcopy
from pathlib import Path
import json
import subprocess


from handoff.cli import main

CREATOR = "system:serviceaccount:argocd:checkout-root-creator"


class Destination:
    """Record dispatch and expose the persisted state through named reads."""

    def __init__(self, path, resources, observe):
        self.path = path
        self.resources = resources
        self.observe = observe
        self.guards = {}
        self.root = None
        self.actor = {"username": CREATOR, "uid": "writer-uid"}
        self.creator = {
            "apiVersion": "v1",
            "kind": "ServiceAccount",
            "metadata": {
                "namespace": "argocd",
                "name": "checkout-root-creator",
                "uid": "writer-uid",
            },
        }
        self.writer_server = {
            "server": "https://127.0.0.1:6443",
            "certificate-authority-data": "Y2E=",
        }
        self.reader_server = deepcopy(self.writer_server)
        self.effect = True
        self.submissions = []

    def run(self, args, **kwargs):
        if args[0] != "kubectl":
            return self.observe(args, **kwargs)
        verb = args[6]
        if verb == "create":
            self.submit(args, kwargs["input"])
        if verb == "config":
            document = (
                self.writer_server
                if args[2] == str(self.path / "writer")
                else self.reader_server
            )
        elif verb == "auth":
            document = {"status": {"userInfo": self.actor}}
        elif args[7] == "serviceaccounts":
            document = self.creator
        elif args[7].startswith("validatingadmission"):
            document = self.guards[("bindings." in args[7], args[8])]
        elif self.root and args[8] == self.root["metadata"]["name"]:
            document = self.root
        else:
            args[2] = str(self.path / "kubeconfig")
            return self.observe(args, **kwargs)
        return subprocess.CompletedProcess(
            args, 0, stdout=json.dumps(document).encode()
        )

    def submit(self, args, body):
        request = json.loads(body)
        self.submissions.append(request)
        assert (
            args[2] == str(self.path / "writer")
            or "creator-token" in Path(args[2]).read_text()
        )
        assert args[7:11] == [
            "--raw",
            "/apis/argoproj.io/v1alpha1/namespaces/argocd/applications",
            "-f",
            "-",
        ]
        if self.effect:
            self.root = deepcopy(request)
            self.root["metadata"]["uid"] = "original-uid"
        raise subprocess.TimeoutExpired("kubectl", 12)

    def save_project(self, project):
        self.resources[project["metadata"]["name"]] = json.dumps(project).encode()

    def install_hold(self, policies):
        for index, item in enumerate(deepcopy(policies)):
            binding = index % 2 == 1
            item["metadata"].update(
                uid=f"guard-{index}", resourceVersion="5", generation=1
            )
            if not binding:
                item["status"] = {"observedGeneration": 1, "typeChecking": {}}
                item["spec"]["matchConstraints"]["matchPolicy"] = "Equivalent"
            self.guards[(binding, item["metadata"]["name"])] = item


def refused(command, capsys, reason):
    assert main(command) == 1
    result = capsys.readouterr()
    assert reason in result.err and not result.out

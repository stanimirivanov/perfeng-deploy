"""Round-trip and independently rebind adversarial OCI layouts for verification."""

from copy import deepcopy
import gzip
import hashlib
import io
import json
from pathlib import Path
import tarfile

import pytest

from handoff import Refused
from handoff.oci_release import build_layout, verify_layout
from test_oci_publication import release

ARGO = "ghcr.io/stanimirivanov/registry-qualification-a-retained/argo"
RELEASES = "ghcr.io/stanimirivanov/registry-qualification-a-retained/releases"


def check(directory, digest):
    return verify_layout(
        directory,
        digest,
        argo_repo=ARGO,
        release_repo=RELEASES,
        enrollment_project="workload",
    )


def test_missing_selected_descriptor_refused(tmp_path: Path):
    with pytest.raises(Refused, match="descriptor"):
        check(tmp_path, "sha256:" + "0" * 64)


def raw(obj):
    return json.dumps(obj, sort_keys=True, indent=2).encode() + b"\n"


def ident(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


class Fixture:
    """Rewrite arbitrary edges and then repair OCI digest/size bindings."""

    def __init__(self, path):
        self.path = path
        inputs = release()
        app, workload = inputs.graph
        second = deepcopy(app.manifest)
        second["metadata"]["name"] = "sibling"
        config = deepcopy(workload.manifest)
        config["metadata"]["name"] = "sibling-sentinel"
        inputs.graph.extend(
            [
                app._replace(manifest=second),
                workload._replace(application="sibling", manifest=config),
            ]
        )
        inputs.applications.append(dict(inputs.applications[-1], name="sibling"))
        self.digest = build_layout(inputs, path)
        self.d = json.loads((path / "descriptor.json").read_bytes())
        self.config = json.loads(self.get(self.d["config"]))
        self.argo = {
            k: json.loads(self.get({"digest": self.config[k].split("@")[1]}))
            for k in ("workload", "enrollment")
        }
        self.layers = {
            k: self.unpack(v) for k, v in {**self.argo, "installer": self.d}.items()
        }
        self.index = json.loads(self.layers["installer"]["payload.json"])

    def get(self, desc):
        return (self.path / "blobs/sha256" / desc["digest"][7:]).read_bytes()

    def put(self, data, template):
        digest = ident(data)
        (self.path / "blobs/sha256" / digest[7:]).write_bytes(data)
        return dict(template, digest=digest, size=len(data))

    def unpack(self, manifest):
        with tarfile.open(
            fileobj=io.BytesIO(self.get(manifest["layers"][0])), mode="r:gz"
        ) as archive:
            return {
                member.name: archive.extractfile(member).read() for member in archive
            }

    def update_layer(self, name, manifest):
        output = io.BytesIO()
        with tarfile.open(fileobj=output, mode="w") as archive:
            for path, data in self.layers[name].items():
                entry = tarfile.TarInfo(path)
                entry.size = len(data)
                archive.addfile(entry, io.BytesIO(data))
        manifest["layers"][0] = self.put(
            gzip.compress(output.getvalue(), mtime=0), manifest["layers"][0]
        )

    def bind(self, alteration):
        # Workload bytes remain those of the original W except when testing
        # unindexed content. All parent digests are computed independently.
        w = self.workload_revision(alteration)
        self.update_children(w, alteration)
        e_manifest = self.argo["enrollment"]
        self.update_layer("enrollment", e_manifest)
        e = self.put(raw(e_manifest), {})["digest"]
        self.config["enrollment"] = ARGO + "@" + e
        root = json.loads(self.layers["installer"]["root.json"])
        root["spec"]["source"]["targetRevision"] = e
        self.layers["installer"].update(
            {"root.json": raw(root), "payload.json": raw(self.index)}
        )
        self.d["config"] = self.put(raw(self.config), self.d["config"])
        self.update_layer("installer", self.d)
        descriptor = raw(self.d)
        (self.path / "descriptor.json").write_bytes(descriptor)
        index = json.loads((self.path / "index.json").read_bytes())
        ref = self.put(descriptor, index["manifests"][0])
        index["manifests"] = [
            ref,
            *[
                self.put(
                    self.get({"digest": self.config[k].split("@")[1]}),
                    {"mediaType": ref["mediaType"]},
                )
                for k in ("workload", "enrollment")
            ],
        ]
        (self.path / "index.json").write_bytes(raw(index))
        return ref["digest"]

    def workload_revision(self, alteration):
        w = self.config["workload"].split("@")[1]
        if alteration == "unindexed":
            self.layers["workload"]["apps/service/extra.json"] = b"{}"
            manifest = self.argo["workload"]
            self.update_layer("workload", manifest)
            w = self.put(raw(manifest), {})["digest"]
            self.config["workload"] = ARGO + "@" + w
        return w

    def update_children(self, w, alteration):
        for path, original in self.layers["enrollment"].items():
            app = json.loads(original)
            if app["kind"] == "Application":
                source = app["spec"]["source"]
                source["targetRevision"] = w
                if app["metadata"]["name"] == "service":
                    if alteration == "digest":
                        alternate = dict(
                            self.argo["workload"],
                            annotations={"fixture": "second approved manifest"},
                        )
                        source["targetRevision"] = self.put(raw(alternate), {})[
                            "digest"
                        ]
                    else:
                        mutate_child(alteration, app)
            data = raw(app)
            self.layers["enrollment"][path] = data
            next(row for row in self.index["members"] if row["path"] == path)[
                "digest"
            ] = ident(data)


def mutate_child(alteration, app):
    spec = app["spec"]
    if alteration == "sibling":
        spec["source"]["path"] = "apps/sibling"
    elif alteration == "project":
        spec["project"] = "default"
    elif alteration == "destination":
        spec["destination"]["namespace"] = "other"
    elif alteration == "automation":
        spec["syncPolicy"] = {"automated": {}}
    elif alteration == "hook":
        app["metadata"]["annotations"] = {"argocd.argoproj.io/hook": "Sync"}
    elif alteration == "secret":
        app.update(kind="Secret", stringData={"key": "synthetic"})


def test_two_children_reproduce_complete_inventory(tmp_path):
    layout = Fixture(tmp_path / "layout")
    assert check(layout.path, layout.digest)["requirements"] == []


@pytest.mark.parametrize(
    "alteration,reason",
    [
        ("sibling", "source mismatch"),
        ("digest", "source mismatch"),
        ("project", "source mismatch"),
        ("destination", "destination mismatch"),
        ("automation", "automatic sync"),
        ("unindexed", "unindexed manifest"),
        ("hook", "unclassified hook"),
        ("secret", "private Secret content"),
    ],
)
def test_content_binding_survives_recomputed_oci_digests(tmp_path, alteration, reason):
    layout = Fixture(tmp_path / "layout")
    selected = layout.bind(alteration)
    with pytest.raises(Refused, match=reason):
        check(layout.path, selected)


@pytest.mark.parametrize(
    "alteration,reason",
    [
        ("descriptor", "descriptor digest"),
        ("blob", "blob digest"),
        ("missing", "OCI blob"),
        ("symlink", "invalid OCI blob"),
        ("layout", "invalid OCI layout"),
        ("index", "layout index"),
        ("index-size", "layout index"),
    ],
)
def test_local_bytes_and_index_are_checked(tmp_path, alteration, reason):
    layout = Fixture(tmp_path / "layout")
    d = layout.path / "descriptor.json"
    cfg = layout.path / "blobs/sha256" / layout.d["config"]["digest"][7:]
    index = layout.path / "index.json"
    if alteration == "descriptor":
        d.write_bytes(d.read_bytes() + b" ")
    elif alteration == "blob":
        cfg.write_bytes(cfg.read_bytes() + b" ")
    elif alteration == "missing":
        cfg.unlink()
    elif alteration == "symlink":
        cfg.rename(tmp_path / "copy")
        cfg.symlink_to(tmp_path / "copy")
    elif alteration == "layout":
        (layout.path / "oci-layout").write_text("{}")
    elif alteration == "index":
        index.write_text('{"schemaVersion":2,"manifests":[]}')
    else:
        obj = json.loads(index.read_bytes())
        obj["manifests"][0]["size"] += 1
        index.write_bytes(raw(obj))
    with pytest.raises(Refused, match=reason):
        check(layout.path, layout.digest)

"""Create deterministic, unprivileged tar layers and their OCI descriptors."""

import gzip
import io
import tarfile
from pathlib import Path
from typing import Any

from handoff._oci import LAYER, MANIFEST
from handoff.canonical_json import encode
from ._content import digest

Doc = dict[str, Any]


def compressed_layer(files: dict[str, bytes]) -> bytes:
    output = io.BytesIO()
    with (
        gzip.GzipFile(
            fileobj=output, mode="wb", filename="", mtime=0, compresslevel=9
        ) as stream,
        tarfile.open(fileobj=stream, mode="w|", format=tarfile.USTAR_FORMAT) as archive,
    ):
        for path, data in sorted(files.items()):
            member = tarfile.TarInfo(path)
            member.size = len(data)
            member.mode = 0o644
            archive.addfile(member, io.BytesIO(data))
    return output.getvalue()


class Layout:
    def __init__(self, path: Path):
        self.manifests: list[Doc] = []
        self.path = path
        self.blobs = path / "blobs/sha256"
        self.blobs.mkdir(parents=True)
        (path / "oci-layout").write_bytes(encode({"imageLayoutVersion": "1.0.0"}))

    def blob(self, media: str, raw: bytes) -> Doc:
        address = digest(raw)
        (self.blobs / address[7:]).write_bytes(raw)
        return {"size": len(raw), "digest": address, "mediaType": media}

    def manifest(self, config: Doc, files: dict[str, bytes]) -> Doc:
        layer = self.blob(LAYER, compressed_layer(files))
        data = encode(
            {
                "schemaVersion": 2,
                "mediaType": MANIFEST,
                "config": config,
                "layers": [layer],
            }
        )
        desc = self.blob(MANIFEST, data)
        self.manifests.append(desc)
        return desc

    def finish(self, descriptor: Doc) -> str:
        address = str(descriptor["digest"])
        (self.path / "descriptor.json").write_bytes(
            (self.blobs / address[7:]).read_bytes()
        )
        (self.path / "index.json").write_bytes(
            encode(
                {"schemaVersion": 2, "manifests": [descriptor, *self.manifests[:-1]]}
            )
        )
        return address

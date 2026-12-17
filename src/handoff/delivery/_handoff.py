"""Verify the exact acquired tar closure after successful age decryption."""

import hashlib
import re
import shutil
import subprocess  # noqa: S404 -- enrolled local age binary, no shell
import tarfile
import tempfile
from pathlib import Path
from typing import BinaryIO

from handoff._oci import (
    CONFIG,
    EMPTY,
    BUNDLE,
    LAYER,
    MANIFEST,
    installed_packages,
    reference,
)
from handoff._oci_manifests import ObjectDigest, argo_children, parse_manifest
from handoff._validation import require
from handoff.canonical_json import encode
from handoff.errors import Refused
from handoff.oci_release import verified_index
from handoff.trust import Candidate, resolve_approval
from ._offline_verifier import OfflineVerifier
from ._provenance import attest

_ARCHIVE = 512 << 20
_LAYER = 128 << 20
_METADATA = 4 << 20
_ZERO = bytes(512)


def _unpack_one(stream: BinaryIO, block: bytes, blobs: Path) -> None:
    try:
        info = tarfile.TarInfo.frombuf(block, "ascii", "strict")
    except (tarfile.TarError, UnicodeError) as exc:
        raise Refused("invalid handoff header") from exc
    require(
        re.fullmatch(r"blobs/sha256/[0-9a-f]{64}", info.name), "invalid handoff member"
    )
    require(0 <= info.size <= _LAYER, "invalid handoff size")
    expected = tarfile.TarInfo(info.name)
    expected.size, expected.mode = info.size, 0o400
    require(
        block == expected.tobuf(format=tarfile.USTAR_FORMAT),
        "unexpected handoff header",
    )
    path = blobs / info.name.split("/")[-1]
    require(not path.exists(), "duplicate handoff member")
    raw = stream.read(info.size)
    require(
        len(raw) == info.size and hashlib.sha256(raw).hexdigest() == path.name,
        "corrupt handoff member",
    )
    require(
        stream.read(-info.size % 512) == bytes(-info.size % 512),
        "invalid handoff padding",
    )
    path.write_bytes(raw)


def unpack(file: Path, blobs: Path) -> None:
    require(file.stat().st_size <= _ARCHIVE, "oversize decrypted handoff")
    blobs.mkdir(parents=True)
    with file.open("rb") as stream:
        count = 0
        while (block := stream.read(512)) != _ZERO:
            require(len(block) == 512 and count < 128, "invalid handoff archive")
            _unpack_one(stream, block, blobs)
            count += 1
        require(stream.read(513) == _ZERO, "invalid handoff trailer")


class Graph:
    def __init__(self, path: Path) -> None:
        self.blobs = path / "blobs/sha256"
        self.expected: set[str] = set()

    def file(self, digest: str, limit: int, size: int | None = None) -> Path:
        member = self.blobs / digest[7:]
        require(member.is_file(), "approved member missing")
        actual = member.stat().st_size
        require(actual <= limit and size in (None, actual), "wrong member size")
        self.expected.add(member.name)
        return member

    def parts(
        self, digest: str, config: str, layer: str, subject: ObjectDigest | None = None
    ) -> tuple[Path, Path]:
        raw = self.file(digest, _METADATA).read_bytes()
        parsed = parse_manifest(raw, config, layer, subject)
        c = self.file(parsed.config.digest, _METADATA, parsed.config.size)
        if config == EMPTY:
            require(c.read_bytes() == b"{}", "invalid empty config")
        return c, self.file(parsed.layer.digest, _LAYER, parsed.layer.size)


def graph(layout: Path, approval: Candidate, *, public: bool = False) -> Path:
    releases, argo = installed_packages(public=public)
    d = reference(approval.descriptor, releases)
    p = reference(approval.bundle, releases)
    checked = Graph(layout)
    config, _ = checked.parts(d, CONFIG, LAYER)
    children = argo_children(config.read_bytes(), argo)
    for child in children:
        checked.parts(child, EMPTY, LAYER)
    raw = checked.file(d, _METADATA).read_bytes()
    _, bundle = checked.parts(p, EMPTY, BUNDLE, ObjectDigest(d, len(raw)))
    require(
        checked.expected == {f.name for f in checked.blobs.iterdir()},
        "extra handoff member",
    )
    (layout / "descriptor.json").write_bytes(raw)
    (layout / "oci-layout").write_bytes(encode({"imageLayoutVersion": "1.0.0"}))
    descriptors = [
        {
            "digest": address,
            "mediaType": MANIFEST,
            "size": checked.file(address, _METADATA).stat().st_size,
        }
        for address in dict.fromkeys((d, *children))
    ]
    (layout / "index.json").write_bytes(
        encode({"schemaVersion": 2, "manifests": descriptors})
    )
    return bundle


def verify_copy(
    enrollment: Path,
    candidate: Candidate,
    ciphertext: Path,
    identity: Path,
    *,
    container: OfflineVerifier | None = None,
) -> None:
    """Verify one retained ciphertext against an independently selected candidate."""
    age = shutil.which("age")
    if age is None:
        raise Refused("install the enrolled age decryptor")
    digest = candidate.descriptor.rsplit("@", 1)[1]
    require(
        ciphertext.is_file() and ciphertext.stat().st_size <= _ARCHIVE + (1 << 20),
        "invalid ciphertext",
    )
    with tempfile.TemporaryDirectory() as temp:
        directory = Path(temp)
        archive = directory / "handoff.tar"
        try:
            with archive.open("xb") as output, ciphertext.open("rb") as src:
                subprocess.run(  # noqa: S603 -- operator-controlled local age, fixed arguments
                    [
                        age,
                        "--decrypt",
                        "--identity",
                        str(identity.resolve()),
                    ],
                    stdin=src,
                    stdout=output,
                    stderr=subprocess.DEVNULL,
                    env={"HOME": temp},
                    cwd=directory,
                    check=True,
                    timeout=300,
                )
        except (OSError, subprocess.SubprocessError) as exc:
            raise Refused("handoff decryption failed") from exc
        layout = directory / "layout"
        unpack(archive, layout / "blobs/sha256")
        bundle = graph(layout, candidate)
        index = verified_index(layout, digest)
        attest(container or enrollment, layout, bundle, candidate, index)


def verify_handoff(
    enrollment: Path, digest: str, ciphertext: Path, identity: Path
) -> dict[str, str]:
    """Recover privately under current Operations approval and recheck policy before use."""
    retained = (
        ciphertext.parent
        if (ciphertext.parent / "approval-membership.json").exists()
        else None
    )
    approval = resolve_approval(enrollment, digest, retained=retained)
    verify_copy(enrollment, approval, ciphertext, identity)
    require(
        resolve_approval(enrollment, digest, retained=retained) == approval,
        "policy changed during verification",
    )
    return {"descriptor": approval.descriptor, "bundle": approval.bundle}

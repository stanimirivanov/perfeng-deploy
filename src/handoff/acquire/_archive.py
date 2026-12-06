"""Construct a size-bounded tar while verifying each package-scoped object."""

import hashlib
import io
import tarfile
from collections.abc import Callable
from dataclasses import dataclass
from typing import Protocol
from ._manifests import ObjectDigest, ManifestParts, parse_manifest, argo_children
from handoff.registry import Registry, Response
from handoff._oci import header, reference
from handoff._validation import require
from handoff._oci import MANIFEST, EMPTY, CONFIG, LAYER, BUNDLE

CHUNK = 65536


class Output(Protocol):
    def write(self, data: bytes) -> int: ...
    def flush(self) -> None: ...


@dataclass(frozen=True, slots=True)
class Limits:
    """Byte and object ceilings for a complete acquisition."""

    metadata: int = 4 << 20
    layer: int = 128 << 20
    archive: int = 512 << 20
    transfer: int = 512 << 20
    objects: int = 128


@dataclass(frozen=True, slots=True)
class Member:
    package: str
    kind: str
    digest: str
    size: int | None
    media: str


class Archive:
    def __init__(self, registry: Registry, output: Output, limits: Limits) -> None:
        self.registry = registry
        self.output = output
        self.limits = limits
        self.seen: dict[str, tuple[int, str]] = {}
        self.used = 0
        self.received = 0

    def write(self, data: bytes) -> None:
        require(self.used + len(data) <= self.limits.archive, "archive limit exceeded")
        require(self.output.write(data) == len(data), "short output write")
        self.used += len(data)

    def start_member(self, digest: str, size: int) -> None:
        require(len(self.seen) < self.limits.objects, "object count exceeded")
        require(
            self.used + 512 + size + (-size % 512) + 1024 <= self.limits.archive,
            "archive limit exceeded",
        )
        info = tarfile.TarInfo("blobs/sha256/" + digest[7:])
        info.size = size
        info.mode = 0o400
        self.write(info.tobuf(format=tarfile.USTAR_FORMAT))

    def checked_size(
        self, member: Member, response: Response, limit: int
    ) -> int | None:
        size = member.size
        prior = self.seen.get(member.digest)
        if prior:
            require(
                prior[1] == member.media and size in (None, prior[0]),
                "conflicting descriptor",
            )
        length = header(response, "Content-Length")
        if length is not None:
            require(
                length.isascii()
                and length.isdecimal()
                and len(length) <= 16
                and header(response, "Transfer-Encoding") is None,
                "invalid response length",
            )
            require(size is None or size == int(length), "object size mismatch")
            size = int(length)
        require(size is None or size <= limit, "object limit exceeded")
        require(
            size is None or self.received + size <= self.limits.transfer,
            "transfer limit exceeded",
        )
        return size

    def transfer(
        self,
        member: Member,
        response: Response,
        size: int | None,
        limit: int,
        sink: Callable[[bytes], object],
    ) -> int:
        hasher = hashlib.sha256()
        count = 0
        while block := response.read(
            min(CHUNK, (limit if size is None else size) - count + 1)
        ):
            self.registry.deadline.remaining()
            count += len(block)
            self.received += len(block)
            require(self.received <= self.limits.transfer, "transfer limit exceeded")
            require(
                count <= limit and (size is None or count <= size),
                "object limit or size mismatch",
            )
            hasher.update(block)
            sink(block)
        require(
            (size is None or count == size)
            and "sha256:" + hasher.hexdigest() == member.digest,
            "object integrity mismatch",
        )
        return count

    def finish_member(self, member: Member, count: int) -> None:
        self.write(bytes(-count % 512))
        self.seen[member.digest] = (count, member.media)

    def fetch_metadata(self, member: Member) -> bytes:
        with self.registry.fetch(
            member.package, member.kind, member.digest
        ) as response:
            limit = self.limits.metadata
            size = self.checked_size(member, response, limit)
            with io.BytesIO() as buffer:
                count = self.transfer(member, response, size, limit, buffer.write)
                data = buffer.getvalue()
        if member.digest not in self.seen:
            self.start_member(member.digest, count)
            self.write(data)
            self.finish_member(member, count)
        return data

    def stream_blob(self, member: Member) -> None:
        with self.registry.fetch(
            member.package, member.kind, member.digest
        ) as response:
            size = self.checked_size(member, response, self.limits.layer)
            if size is None:
                raise ValueError("blob descriptor requires its size")
            if member.digest in self.seen:
                self.transfer(member, response, size, self.limits.layer, lambda _: None)
                return
            self.start_member(member.digest, size)
            count = self.transfer(member, response, size, self.limits.layer, self.write)
            self.finish_member(member, count)

    def manifest(
        self,
        package: str,
        digest: str,
        config_type: str,
        layer_type: str,
        *,
        subject: ObjectDigest | None = None,
    ) -> ManifestParts:
        raw = self.fetch_metadata(Member(package, "manifests", digest, None, MANIFEST))
        return parse_manifest(raw, config_type, layer_type, subject)

    def config(self, package: str, desc: ObjectDigest, media: str) -> bytes:
        raw = self.fetch_metadata(Member(package, "blobs", *desc, media))
        if media == EMPTY:
            require(raw == b"{}", "invalid OCI empty config")
        return raw


def acquire(
    registry: Registry,
    output: Output,
    descriptor_ref: str,
    bundle_ref: str,
    limits: Limits = Limits(),
) -> None:
    """Stream a closed graph to encryption. Discard all output on any failure.

    Bytes can reach the sink before verification. Accept only after successful
    return, a complete tar trailer, and successful finalization by the encryptor.
    """
    packages = registry.packages
    d = reference(descriptor_ref, packages.releases)
    p = reference(bundle_ref, packages.releases)
    archive = Archive(registry, output, limits)
    size, config, installer = archive.manifest(packages.releases, d, CONFIG, LAYER)
    _, empty, provenance = archive.manifest(
        packages.releases, p, EMPTY, BUNDLE, subject=ObjectDigest(d, size)
    )
    w, e = argo_children(
        archive.config(packages.releases, config, CONFIG), packages.argo
    )
    archive.config(packages.releases, empty, EMPTY)
    archive.stream_blob(Member(packages.releases, "blobs", *installer, LAYER))
    archive.stream_blob(Member(packages.releases, "blobs", *provenance, BUNDLE))
    for digest in (w, e):
        _, config, layer = archive.manifest(packages.argo, digest, EMPTY, LAYER)
        archive.config(packages.argo, config, EMPTY)
        archive.stream_blob(Member(packages.argo, "blobs", *layer, LAYER))
    archive.write(bytes(1024))
    output.flush()
    registry.deadline.remaining()

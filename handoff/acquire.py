"""Stream the M1 qualification graph to the encryption process."""

import argparse
import hashlib
import http.client
import io
import os
import signal
import stat
import sys
import tarfile
from dataclasses import dataclass

from .registry import (
    ARGO,
    MANIFEST,
    RELEASES,
    SHA256,
    Refused,
    Registry,
    header,
    parse_json,
    reference,
    require,
)

EMPTY = "application/vnd.oci.empty.v1+json"
CONFIG = "application/vnd.perfeng.release.config.v2+json"
LAYER = "application/vnd.oci.image.layer.v1.tar+gzip"
BUNDLE = "application/vnd.dev.sigstore.bundle.v0.3+json"
CHUNK = 64 * 1024


@dataclass(frozen=True)
class Limits:
    metadata: int = 4 << 20
    layer: int = 128 << 20
    archive: int = 512 << 20
    transfer: int = 512 << 20
    objects: int = 128


DEFAULT_LIMITS = Limits()


def descriptor(item, media):
    require(
        isinstance(item, dict)
        and set(item) <= {"digest", "mediaType", "size", "annotations"}
        and item.get("mediaType") == media,
        "unsupported OCI descriptor",
    )
    digest, size = item.get("digest"), item.get("size")
    require(
        isinstance(digest, str)
        and SHA256.fullmatch(digest)
        and type(size) is int
        and size >= 0,
        "invalid OCI descriptor",
    )
    return digest, size


class Archive:
    def __init__(self, registry, output, limits):
        self.registry = registry
        self.output = output
        self.limits = limits
        self.seen = {}
        self.used = 0
        self.received = 0

    def write(self, data):
        require(self.used + len(data) <= self.limits.archive, "archive limit exceeded")
        require(self.output.write(data) == len(data), "short output write")
        self.used += len(data)

    def start_member(self, digest, size):
        require(len(self.seen) < self.limits.objects, "object count exceeded")
        require(
            self.used + 512 + size + (-size % 512) + 1024 <= self.limits.archive,
            "archive limit exceeded",
        )
        info = tarfile.TarInfo("blobs/sha256/" + digest[7:])
        info.size = size
        info.mode = 0o400
        self.write(info.tobuf(format=tarfile.USTAR_FORMAT))

    def object(self, package, kind, digest, size, media, *, metadata=False):
        # Even a shared digest must be reachable through each referenced package.
        limit = self.limits.metadata if metadata else self.limits.layer
        if size is not None:
            require(size <= limit, "object limit exceeded")
        prior = self.seen.get(digest)
        if prior:
            prior_size, prior_media = prior
            require(
                prior_media == media and size in (None, prior_size),
                "conflicting descriptor",
            )
        require(
            size is None or self.received + size <= self.limits.transfer,
            "transfer limit exceeded",
        )
        buffered = io.BytesIO() if metadata else None
        hasher = hashlib.sha256()
        with self.registry.fetch(package, kind, digest) as response:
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
            if not metadata and not prior:
                self.start_member(digest, size)
            count = 0
            while True:
                block = response.read(
                    min(CHUNK, (limit if size is None else size) - count + 1)
                )
                if not block:
                    break
                count += len(block)
                self.received += len(block)
                require(
                    self.received <= self.limits.transfer, "transfer limit exceeded"
                )
                require(
                    count <= limit and (size is None or count <= size),
                    "object limit or size mismatch",
                )
                hasher.update(block)
                if metadata:
                    buffered.write(block)
                elif not prior:
                    self.write(block)
            require(
                (size is None or count == size)
                and "sha256:" + hasher.hexdigest() == digest,
                "object integrity mismatch",
            )
        if not prior:
            if metadata:
                self.start_member(digest, count)
                self.write(buffered.getvalue())
            self.write(bytes(-count % 512))
            self.seen[digest] = (count, media)
        if metadata:
            return buffered.getvalue()

    def manifest(self, package, digest, config_type, layer_type, *, subject=None):
        raw = self.object(package, "manifests", digest, None, MANIFEST, metadata=True)
        doc = parse_json(raw)
        allowed = {
            "schemaVersion",
            "mediaType",
            "config",
            "layers",
            "annotations",
            "artifactType",
        }
        if subject is not None:
            allowed.add("subject")
            require(
                descriptor(doc.get("subject"), MANIFEST) == subject
                and doc.get("artifactType") == BUNDLE,
                "provenance subject or type mismatch",
            )
        require(
            set(doc) <= allowed
            and type(doc.get("schemaVersion")) is int
            and doc["schemaVersion"] == 2
            and doc.get("mediaType") == MANIFEST,
            "unsupported OCI manifest",
        )
        if "artifactType" in doc:
            require(
                doc["artifactType"] == (BUNDLE if subject else config_type),
                "unexpected artifact type",
            )
        require(
            isinstance(doc.get("layers"), list) and len(doc["layers"]) == 1,
            "expected one layer",
        )
        config = descriptor(doc.get("config"), config_type)
        layer = descriptor(doc["layers"][0], layer_type)
        return len(raw), config, layer

    def config(self, package, desc, media):
        raw = self.object(package, "blobs", *desc, media, metadata=True)
        if media == EMPTY:
            require(raw == b"{}", "invalid OCI empty config")
        return raw


def acquire(registry, output, descriptor_ref, bundle_ref, limits=DEFAULT_LIMITS):
    d = reference(descriptor_ref, RELEASES)
    p = reference(bundle_ref, RELEASES)
    archive = Archive(registry, output, limits)
    size, config, installer = archive.manifest(RELEASES, d, CONFIG, LAYER)
    _, empty, provenance = archive.manifest(
        RELEASES, p, EMPTY, BUNDLE, subject=(d, size)
    )
    settings = parse_json(archive.config(RELEASES, config, CONFIG))
    require(
        set(settings) == {"format", "targetCapabilities", "workload", "enrollment"}
        and settings["format"] == "perfeng.release.v2"
        and isinstance(settings["targetCapabilities"], list)
        and all(isinstance(cap, str) and cap for cap in settings["targetCapabilities"]),
        "unsupported release config",
    )
    w = reference(settings["workload"], ARGO)
    e = reference(settings["enrollment"], ARGO)
    archive.config(RELEASES, empty, EMPTY)
    archive.object(RELEASES, "blobs", *installer, LAYER)
    archive.object(RELEASES, "blobs", *provenance, BUNDLE)
    for digest in (w, e):
        _, config, layer = archive.manifest(ARGO, digest, EMPTY, LAYER)
        archive.config(ARGO, config, EMPTY)
        archive.object(ARGO, "blobs", *layer, LAYER)
    archive.write(bytes(1024))
    output.flush()


def command(argv):
    # Fixed option shape also keeps argparse from echoing untrusted input.
    parser = argparse.ArgumentParser(
        prog="python -m handoff acquire-stream", allow_abbrev=False
    )
    parser.add_argument("--descriptor", required=True)
    parser.add_argument("--bundle", required=True)
    if argv not in (["--help"], ["-h"]):
        require(
            len(argv) == 4
            and set(argv[::2]) == {"--descriptor", "--bundle"}
            and all(v.startswith("ghcr.io/") for v in argv[1::2]),
            "invalid acquisition arguments",
        )
    opts = parser.parse_args(argv)
    require(
        stat.S_ISFIFO(os.fstat(sys.stdout.fileno()).st_mode),
        "pipe output to the encryptor",
    )

    def timeout(*_):
        raise Refused("acquisition deadline exceeded")

    signal.signal(signal.SIGALRM, timeout)
    signal.alarm(300)
    try:
        acquire(
            Registry(os.environ.get("GITHUB_ACTOR"), os.environ.get("GH_TOKEN")),
            sys.stdout.buffer,
            opts.descriptor,
            opts.bundle,
        )
    except Refused:
        raise
    except (OSError, ValueError, UnicodeError, http.client.HTTPException):
        raise Refused("acquisition transport or stream failure") from None
    finally:
        signal.alarm(0)

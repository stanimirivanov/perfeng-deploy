"""Read bounded OCI layout blobs and regular JSON files without extracting paths."""

from __future__ import annotations

import gzip
import hashlib
import io
import stat
import tarfile
import zlib
from pathlib import Path

from handoff._oci import SHA256
from handoff._oci_manifests import ObjectDigest
from handoff._validation import BundleRefusal


METADATA_LIMIT = 4 << 20
LAYER_LIMIT = 128 << 20
FILE_LIMIT = 16 << 20


def check(ok: object, message: str) -> None:
    if not ok:
        raise BundleRefusal(message)


def sha(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def read_file(path: Path, limit: int, label: str) -> bytes:
    try:
        info = path.lstat()
        check(stat.S_ISREG(info.st_mode) and info.st_size <= limit, f"invalid {label}")
        with path.open("rb") as stream:
            raw = stream.read(limit + 1)
        check(len(raw) == info.st_size, f"invalid {label}")
        return raw
    except OSError as exc:
        raise BundleRefusal(f"missing or unreadable {label}") from exc


def blob(directory: Path, digest: str, limit: int) -> bytes:
    check(SHA256.fullmatch(digest), "invalid blob digest")
    parents = directory / "blobs" / "sha256"
    check(
        not parents.is_symlink() and not parents.parent.is_symlink(),
        "invalid blob store",
    )
    data = read_file(parents / digest[7:], limit, "OCI blob")
    check(sha(data) == digest, "OCI blob digest mismatch")
    return data


def member(directory: Path, desc: ObjectDigest, limit: int) -> bytes:
    check(desc.size <= limit, "OCI member exceeds size limit")
    data = blob(directory, desc.digest, limit)
    check(len(data) == desc.size, "OCI member size mismatch")
    return data


def unpack(layer: bytes) -> dict[str, bytes]:
    """Accept ordinary relative JSON files and a complete tar trailer."""
    try:
        with gzip.GzipFile(fileobj=io.BytesIO(layer)) as compressed:
            raw = compressed.read(LAYER_LIMIT + 1)
        check(len(raw) <= LAYER_LIMIT, "expanded layer exceeds size limit")
        with tarfile.open(fileobj=io.BytesIO(raw), mode="r:") as archive:
            files: dict[str, bytes] = {}
            for entry in archive:
                check_file(entry, files)
                body = archive.extractfile(entry)
                assert body is not None  # noqa: S101 -- only regular files passed check_file
                files[entry.name] = body.read()
            trailer = memoryview(raw)[archive.offset :]
            check(len(trailer) >= 1024 and not any(trailer), "invalid tar trailer")
        return files
    except (OSError, EOFError, tarfile.TarError, zlib.error, ValueError) as exc:
        if isinstance(exc, BundleRefusal):
            raise
        raise BundleRefusal("invalid OCI layer") from exc


def check_file(entry: tarfile.TarInfo, files: dict[str, bytes]) -> None:
    check(
        entry.type == tarfile.REGTYPE
        and not entry.pax_headers
        and entry.name.endswith(".json")
        and not set(entry.name.split("/")) & {"", ".", ".."}
        and "\\" not in entry.name
        and entry.name not in files
        and len(files) < 10000
        and 0 <= entry.size <= FILE_LIMIT,
        "invalid archive member",
    )

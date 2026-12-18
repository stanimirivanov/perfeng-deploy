"""Ephemeral offline TUF repository. Never used by the installed verifier."""

from datetime import UTC, datetime, timedelta
from pathlib import PurePosixPath

from securesystemslib.signer import CryptoSigner
from tuf.api import exceptions
from tuf.api.metadata import (
    MetaFile,
    Metadata,
    Root,
    Snapshot,
    TargetFile,
    Targets,
    Timestamp,
)
from tuf.ngclient import FetcherInterface, Updater

from .history import D, NOW


def path(digest):
    return f"projects/perfeng/approvals/sha256/{digest[7:]}.dsse.json"


def envelope(role, key):
    metadata = Metadata(role)
    metadata.sign(key)
    return metadata.to_bytes()


class Repository(FetcherInterface):
    def __init__(self):
        self.clock = datetime.now(UTC).replace(microsecond=0)
        self.long = self.clock + timedelta(days=30)
        root = Root(expires=self.long)
        self.keys = {role: CryptoSigner.generate_ed25519() for role in root.roles}
        for role, key in self.keys.items():
            root.add_key(key.public_key, role)
        self.bootstrap = envelope(root, self.keys["root"])
        self.files = {}
        self.requests = []

    def _fetch(self, url):
        name = PurePosixPath(url).name
        self.requests.append(name)
        if name not in self.files:
            raise exceptions.DownloadHTTPError("absent", 404)
        yield self.files[name]

    def publish(
        self, policy, approval, *, cap=True, timestamp_only=False, wrong_role=None
    ):
        version = policy["version"]
        expires = datetime.fromisoformat(policy["expiresAt"])
        if cap:
            expires = min(
                expires, datetime.fromisoformat(policy["issuedAt"]) + timedelta(days=1)
            )
        # Translate the fixed DSSE scenario to the public Updater's wall clock.
        deadline = self.clock + (expires - NOW)
        selected = {}
        if (
            D not in policy["deniedReleases"]
            and policy["signer"] not in policy["deniedSigners"]
        ):
            selected[path(D)] = TargetFile.from_data(path(D), approval)
        targets = Targets(
            version, expires=self.long if timestamp_only else deadline, targets=selected
        )
        keys = self.keys.copy()
        if wrong_role:
            keys[wrong_role] = CryptoSigner.generate_ed25519()
        data = envelope(targets, keys["targets"])
        self.files[f"{version}.targets.json"] = data
        snapshot = Snapshot(
            version,
            expires=self.long,
            meta={"targets.json": MetaFile.from_data(version, data, ["sha256"])},
        )
        data = envelope(snapshot, keys["snapshot"])
        self.files[f"{version}.snapshot.json"] = data
        timestamp = Timestamp(
            version,
            expires=deadline,
            snapshot_meta=MetaFile.from_data(version, data, ["sha256"]),
        )
        self.files["timestamp.json"] = envelope(timestamp, keys["timestamp"])

    def read(self, cache, digest, raw):
        cache.mkdir(exist_ok=True)
        client = Updater(
            str(cache),
            "https://offline.invalid/",
            fetcher=self,
            bootstrap=self.bootstrap,
        )
        client.refresh()
        target = client.get_targetinfo(path(digest))
        if target is None:
            return None
        target.verify_length_and_hashes(raw)
        return raw

    def renew_timestamp(self):
        previous = Metadata.from_bytes(self.files["timestamp.json"]).signed
        renewed = Timestamp(
            previous.version + 1,
            expires=self.clock + timedelta(days=1),
            snapshot_meta=previous.snapshot_meta,
        )
        self.files["timestamp.json"] = envelope(renewed, self.keys["timestamp"])

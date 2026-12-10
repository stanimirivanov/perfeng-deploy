"""Pack the fixed, content-addressed ConfigMap fixture for Operations qualification."""

import hashlib
import json
from pathlib import Path

from handoff.models import Record, ReleaseInputs
from handoff.oci_release import build_layout

REVISION = "cf701902739661e490c2efe1b491f17b0e0cd1a5"
SHA256 = "8640e3fd2a399295da15cbe072e0a259548fab41d4b5efc34c7ade0eba915a4f"
REPOSITORY = "https://github.com/stanimirivanov/perfeng-deploy.git"


def _fixture(path: Path) -> ReleaseInputs:
    raw = path.read_bytes()
    if hashlib.sha256(raw).hexdigest() != SHA256:
        raise ValueError("qualification source digest mismatch")
    source = json.loads(raw)
    return ReleaseInputs(
        source["root"],
        source["selection"],
        source["deliveries"],
        REVISION,
        [Record(revision=REVISION, **row) for row in source["graph"]],
        [],
        [
            dict(
                row,
                repository=REPOSITORY,
                revision=REVISION,
                source="qualification/input.json",
            )
            for row in source["applications"]
        ],
    )


def build_candidate(fixture: Path, output: Path) -> str:
    """Build the synthetic OCI layout from the reviewed checkout fixture."""
    return build_layout(_fixture(fixture), output)

"""Pack the fixed, content-addressed ConfigMap fixture for Operations qualification."""

import hashlib
import json
import sys
from pathlib import Path

from handoff.models import Record, ReleaseInputs
from handoff.oci_release import build_layout

REVISION = "cf701902739661e490c2efe1b491f17b0e0cd1a5"
SHA256 = "8640e3fd2a399295da15cbe072e0a259548fab41d4b5efc34c7ade0eba915a4f"
REPOSITORY = "https://github.com/stanimirivanov/perfeng-deploy.git"


def fixture() -> ReleaseInputs:
    """Load exactly the reviewed source bytes shipped in this checkout."""
    raw = Path(__file__).with_name("input.json").read_bytes()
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


if __name__ == "__main__":
    sys.stdout.write(build_layout(fixture(), Path(sys.argv[1])) + "\n")

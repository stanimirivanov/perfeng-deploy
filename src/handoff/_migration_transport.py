"""Forward one native migration CREATE without client redirects or retries."""

import os
import re
import subprocess  # noqa: S404 -- bounded local Kubernetes proxy

from ._root_preview import Target
from ._stage_metadata import target_proxy
from .errors import Refused


def submit_create(writer: Target, path: str, body: bytes) -> str:
    """Send approved bytes unchanged through the existing private kubectl transport."""
    # kubectl proxy uses a reverse proxy instead of the raw command's retrying
    # REST client. Curl neither follows redirects nor retries a submission.
    post_only = r"^(.?|..|...|.....+|[^P]...|.[^O]..|..[^S].|...[^T])$"
    try:
        with target_proxy(writer, "^" + re.escape(path) + "$", post_only) as socket:
            result = subprocess.run(  # noqa: S603 -- exact route and binary request
                [
                    "/usr/bin/curl",
                    "--disable",
                    "--silent",
                    "--noproxy",
                    "*",
                    "--max-time",
                    "8",
                    "--unix-socket",
                    str(socket),
                    "--header",
                    "Content-Type: application/json",
                    "--data-binary",
                    "@-",
                    "--output",
                    os.devnull,
                    "--write-out",
                    "%{http_code}",
                    "http://localhost" + path,
                ],
                input=body,
                capture_output=True,
                timeout=10,
                check=True,
                env={"PATH": os.defpath},
            )
    except (OSError, subprocess.SubprocessError, Refused):
        return "unacknowledged"
    return "acknowledged" if result.stdout == b"201" else "unacknowledged"

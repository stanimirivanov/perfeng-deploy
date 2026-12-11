"""Forward one migration request without client redirects or retries."""

import os
import re
import subprocess  # noqa: S404 -- bounded local Kubernetes proxy

from ._root_preview import Target
from ._stage_metadata import LIMIT, target_proxy
from .errors import Refused


def submit_create(writer: Target, path: str, body: bytes) -> str:
    """Send approved bytes unchanged through the existing private kubectl transport."""
    code, _ = write(writer, path, body, method="POST")
    return "acknowledged" if code == b"201" else "unacknowledged"


def write(
    writer: Target, path: str, body: bytes, *, method: str
) -> tuple[bytes, bytes]:
    """Bind one method and path, and return the status and response body."""
    # kubectl proxy uses a reverse proxy instead of the raw command's retrying
    # REST client. Curl neither follows redirects nor retries a submission.
    reject_methods = {
        "POST": r"^(.?|..|...|.....+|[^P]...|.[^O]..|..[^S].|...[^T])$",
        "PUT": r"^(.?|..|....+|[^P]..|.[^U].|..[^T])$",
    }[method]
    try:
        with target_proxy(
            writer, "^" + re.escape(path) + "$", reject_methods
        ) as socket:
            result = subprocess.run(  # noqa: S603 -- exact route and binary request
                [
                    "/usr/bin/curl",
                    "--disable",
                    "--silent",
                    "--noproxy",
                    "*",
                    "--max-time",
                    "8",
                    "--max-filesize",
                    str(LIMIT),
                    "--unix-socket",
                    str(socket),
                    "--request",
                    method,
                    "--header",
                    "Content-Type: application/json",
                    "--data-binary",
                    "@-",
                    "--write-out",
                    "\n%{http_code}",
                    "http://localhost" + path,
                ],
                input=body,
                capture_output=True,
                timeout=10,
                check=True,
                env={"PATH": os.defpath},
            )
    except (OSError, subprocess.SubprocessError, Refused):
        return b"", b""
    response, _, code = result.stdout.rpartition(b"\n")
    return code, response

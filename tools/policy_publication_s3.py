"""Bound the disposable policy route and use curl's AWS Signature Version 4."""

from configparser import ConfigParser, Error
from dataclasses import dataclass, field
from email.parser import BytesHeaderParser
import os
from pathlib import Path
import re
import subprocess  # noqa: S404 -- fixed aws-sigv4 curl adapter
from tempfile import TemporaryDirectory
from xml.etree import ElementTree  # noqa: S405 -- bounded S3 errors without declarations

from handoff.errors import Refused


RESPONSE_LIMIT = 1048576


RECEIPT_FIELDS = {
    "etag": r'"[0-9a-fA-F]{32}(?:-[1-9][0-9]*)?"',
    "x-amz-request-id": r"[A-Za-z0-9][A-Za-z0-9._+/=-]{0,255}",
    "x-amz-version-id": r"[A-Za-z0-9][A-Za-z0-9._+/=-]{0,1023}",
}


@dataclass(frozen=True)
class Credential:
    """One explicit AWS shared-credentials profile with no ambient fallbacks."""

    access_key: str = field(repr=False)
    secret: str = field(repr=False)

    @classmethod
    def read(cls, path: Path) -> "Credential":
        """Load a single private disposable profile and never echo file contents."""
        with path.open("rb") as stream:
            if os.fstat(stream.fileno()).st_mode & 0o077:
                raise Refused("protect the Storage profile with mode 0600")
            raw = stream.read(4097)
        parser = ConfigParser(interpolation=None)
        try:
            parser.read_string(raw.decode("ascii"))
            profile = parser["default"]
            access_key = profile["aws_access_key_id"]
            secret = profile["aws_secret_access_key"]
        except (Error, KeyError, UnicodeError) as exc:
            raise Refused("supply one private AWS credentials profile") from exc
        if (
            len(raw) > 4096
            or parser.sections() != ["default"]
            or parser.defaults()
            or set(profile) != {"aws_access_key_id", "aws_secret_access_key"}
            or not all(
                re.fullmatch(r"[A-Za-z0-9+/=_-]{1,256}", token)
                for token in (access_key, secret)
            )
        ):
            raise Refused("supply one private AWS credentials profile")
        return cls(access_key, secret)


@dataclass(frozen=True)
class Response:
    """One HTTP response with bounded body and protocol fields."""

    status: int
    content: bytes
    ranges: list[str]
    lengths: list[str]
    receipt_headers: dict[str, str]

    @classmethod
    def parse(cls, raw: bytes) -> "Response":
        """Recognize a single correctly framed origin response."""
        header, marker, body = raw.partition(b"\r\n\r\n")
        status, _, fields = header.partition(b"\r\n")
        matched = re.fullmatch(rb"HTTP/1\.[01] ([1-5][0-9]{2})(?: [^\r\n]*)?", status)
        if not marker or not matched or len(header) > 65536:
            raise Refused("malformed policy storage response")
        parsed = BytesHeaderParser().parsebytes(fields)
        return cls(
            int(matched[1]),
            body,
            parsed.get_all("Content-Range", []),
            parsed.get_all("Content-Length", []),
            {
                name: values[0]
                for name, pattern in RECEIPT_FIELDS.items()
                if len(values := parsed.get_all(name, [])) == 1
                and re.fullmatch(pattern, values[0])
            },
        )

    def absent(self) -> bool:
        """Require a definite native S3 NoSuchKey, including when a 404 is masked."""
        if self.status != 404 or len(self.content) > 4096 or b"<!" in self.content:
            return False
        try:
            error = ElementTree.fromstring(self.content)  # noqa: S314 -- bounded; declarations rejected
        except ElementTree.ParseError:
            return False
        return error.tag == "Error" and [
            code.text for code in error.findall("Code")
        ] == ["NoSuchKey"]


@dataclass(frozen=True)
class Request:
    """One fixed S3 route and immutable certificate snapshot."""

    endpoint: str
    path: str
    ca: bytes = field(repr=False)

    def send(
        self,
        method: str,
        credential: Credential,
        headers: dict[str, str],
        *,
        body: bytes | None = None,
    ) -> Response:
        """Send a single direct, bounded request with the standard S3 signer."""
        with TemporaryDirectory() as work:
            scratch = Path(work)
            ca = scratch / "ca.pem"
            ca.write_bytes(self.ca)
            argv = [
                "curl",
                "--disable",
                "--silent",
                "--show-error",
                "--include",
                "--retry",
                "0",
                "--proto",
                "=https",
                "--http1.1",
                "--globoff",
                "--noproxy",
                "*",
                "--connect-timeout",
                "3",
                "--max-time",
                "10",
                "--max-filesize",
                str(RESPONSE_LIMIT),
                "--cacert",
                str(ca),
                "--aws-sigv4",
                "aws:amz:us-east-1:s3",
                "--config",
                "-",
                "--request",
                method,
            ]
            for name, value in headers.items():
                argv.extend(("--header", f"{name}: {value}"))
            if body is not None:
                source = scratch / "policy"
                source.write_bytes(body)
                argv.extend(("--header", "Expect:", "--data-binary", "@" + str(source)))
            # The S3 credential goes to curl on stdin, never through argv or diagnostics.
            config = f'user = "{credential.access_key}:{credential.secret}"\n'.encode(
                "ascii"
            )
            result = run_request(argv, self.endpoint + self.path, work, config)
        if result.returncode:
            raise Refused("policy storage transport unavailable")
        return Response.parse(result.stdout)


def run_request(
    argv: list[str], url: str, work: str, config: bytes
) -> subprocess.CompletedProcess[bytes]:
    """Run curl with only the environment required by its bounded request."""
    try:
        return subprocess.run(  # noqa: S603 -- arguments constructed by Request
            [*argv, url],
            input=config,
            capture_output=True,
            timeout=12,
            check=False,
            env={"PATH": os.environ.get("PATH", os.defpath), "LANG": "C", "HOME": work},
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise Refused("policy storage transport unavailable") from exc

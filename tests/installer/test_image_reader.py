"""A new private reader must authenticate and verify the selected manifest bytes."""

from installer.reader import PACKAGE, BODY, DIGEST
import json
import pytest
from acquisition_wire import Response
from handoff.registry import Registry
from handoff.errors import Refused


@pytest.mark.parametrize(
    "fault",
    [
        "ok",
        "denied",
        "digest",
        "anonymous",
        "scope",
        "offline",
        "oversize",
        "wrong-package",
    ],
)
def test_scoped_manifest(fault):
    requests = []

    def get(url, headers):
        requests.append(url)
        if fault == "offline":
            raise OSError("private")
        if "/token?" in url:
            assert headers["Authorization"].startswith("Basic ")
            assert (
                "scope=repository%3Astanimirivanov%2Fperfeng-control-plane%3Apull"
                in url
            )
            return Response(
                403 if fault == "denied" else 200,
                json.dumps({"token": "test"}).encode(),
            )
        assert url == f"https://ghcr.io/v2/{PACKAGE}/manifests/{DIGEST}"
        if "Authorization" not in headers and fault != "anonymous":
            package = "other" if fault == "scope" else PACKAGE
            return Response(
                401,
                headers=[
                    (
                        "WWW-Authenticate",
                        f'Bearer realm="https://ghcr.io/token",service="ghcr.io",scope="repository:{package}:pull"',
                    )
                ],
            )
        return Response(
            200, {"digest": b"wrong", "oversize": b"x" * 5000000}.get(fault, BODY)
        )

    image = "ghcr.io/" + PACKAGE + "@" + DIGEST
    if fault == "wrong-package":
        image = image.replace(PACKAGE, "other")
    if fault == "ok":
        for _ in range(2):
            Registry.verify_control_plane(image, "reader", "private", get)
        assert len(requests) == 6
    else:
        with pytest.raises(Refused) as refused:
            Registry.verify_control_plane(image, "reader", "private", get)
        assert "private" not in str(refused.value)
        if fault == "wrong-package":
            assert not requests

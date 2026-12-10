"""Argo account, HTTPS and permission checks for the disposable rehearsals."""

from base64 import b64decode
from contextlib import closing, contextmanager
import http.client
import json
import ssl

from checkout_fixtures import CHECKOUT_ARGO_PATCHES
from handoff.canonical_json import encode

from .support import argo_port_forward

ROLES = ("checkout-installer", "checkout-v1")


def argo_secret(target, secret, field):
    return b64decode(
        target.run(
            "-n",
            "argocd",
            "get",
            "secret",
            secret,
            "-o",
            f"jsonpath={{.data.{field}}}",
        ).stdout,
        validate=True,
    )


@contextmanager
def argo_accounts(target, tmp, token_id):
    for file, cm in (
        ("argocd-accounts.json", "argocd-cm"),
        ("argocd-rbac.json", "argocd-rbac-cm"),
    ):
        target.run(
            "-n",
            "argocd",
            "patch",
            "cm",
            cm,
            "--type=merge",
            "--patch-file",
            CHECKOUT_ARGO_PATCHES / file,
        )
    with argo_port_forward(target) as port:
        cert = tmp / "argo.crt"
        cert.write_bytes(argo_secret(target, "argocd-secret", r"tls\.crt"))
        tls = ssl.create_default_context(cafile=str(cert))

        def api(method, route, *, token=None, body=None):
            with closing(
                http.client.HTTPSConnection("localhost", port, context=tls, timeout=12)
            ) as client:
                headers = {"Content-Type": "application/json"}
                if token:
                    headers["Authorization"] = "Bearer " + token
                client.request(
                    method, route, body=encode(body) if body else None, headers=headers
                )
                response = client.getresponse()
                content = response.read()
                return response.status, json.loads(content) if content else {}

        password = argo_secret(
            target, "argocd-initial-admin-secret", "password"
        ).decode()
        status, session = api(
            "POST", "/api/v1/session", body={"username": "admin", "password": password}
        )
        assert status == 200, "Argo admin login failed"
        with account_tokens(api, session["token"], token_id) as tokens:
            yield api, tokens, cert, port


@contextmanager
def account_tokens(api, admin, token_id):
    tokens = {}
    try:
        for role in ROLES:
            status, response = api(
                "POST",
                f"/api/v1/account/{role}/token",
                token=admin,
                body={"id": token_id, "expiresIn": 600},
            )
            assert status == 200, f"could not issue disposable Argo token for {role}"
            tokens[role] = response["token"]
        yield tokens
    finally:
        failures = []
        for role in tokens:
            status, _ = api(
                "DELETE", f"/api/v1/account/{role}/token/{token_id}", token=admin
            )
            if status != 200:
                failures.append(role)
        assert not failures, (
            f"could not revoke disposable Argo tokens for {', '.join(failures)}"
        )


def require_sync_denial(api, name, token, *, manifests=None):
    route = f"/api/v1/applications/{name}"
    status, observed = api("GET", route, token=token)
    assert status == 200 and observed["metadata"]["name"] == name, (
        f"Argo identity could not observe {name} (HTTP {status})"
    )
    body = {"name": name, "dryRun": True}
    if manifests is not None:
        body["manifests"] = manifests
    status, error = api("POST", f"{route}/sync", token=token, body=body)
    assert status == 403 and error.get("code") == 7, (
        f"Argo did not report PermissionDenied for dry-run sync of {name} (HTTP {status})"
    )
    return status

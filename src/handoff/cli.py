"""Command adapter for offline publication, verification, comparison and OCI acquisition."""

from __future__ import annotations

import argparse
import http.client
import os
import stat
import sys
from pathlib import Path
from collections.abc import Callable, Sequence
from typing import NoReturn
import yaml
from .errors import Refused
from . import publish
from ._publish import publish_oci
from ._oci import installed_packages, REGISTRY
from .oci_release import verify_layout
from .acquire import acquire as acquire_release
from .release import compare, verify
from .canonical_json import encode
from .registry import Registry
from ._pipe import output_pipe
from .errors import Code, catalog


__all__ = ["main"]

RegistryFactory = Callable[[str | None, str | None], Registry]


class Parser(argparse.ArgumentParser):
    def error(self, message: str) -> NoReturn:
        # Argparse diagnostics can echo arbitrary values from untrusted input.
        raise Refused(
            "invalid acquisition arguments"
            if "acquire-stream" in self.prog
            else "invalid command arguments"
        )


def approval_arguments(approval: argparse.ArgumentParser) -> None:
    approval.add_argument("enrollment", type=Path)
    approval.add_argument("descriptor")
    approval.add_argument("bundle")
    for flag in ("primary", "recovery", "identity", "approval-checkout"):
        approval.add_argument("--" + flag, required=True, type=Path)


def inspection_arguments(commands: argparse._SubParsersAction[Parser]) -> None:
    for name in ("verify", "compare", "preview-root"):
        sub = commands.add_parser(name)
        sub.add_argument("directory", type=Path)
        sub.add_argument("digest")
        if name == "preview-root":
            sub.add_argument("--registration", required=True, type=Path)
            sub.add_argument(
                "--hold-project-uid",
                help="render pre-activation admission for the enrolled AppProject UID",
            )
            sub.add_argument(
                "--checkout-enrollment",
                type=Path,
                help="verify anonymous installer output under current Operations approval",
            )
            sub.add_argument(
                "--create-writer-uid",
                help="render a proposed root-create authorization against the installed hold",
            )
        if name == "compare":
            sub.add_argument("new_directory", type=Path)
            sub.add_argument("new_digest")
    create_arguments(commands)
    sync_arguments(commands)
    roles = commands.add_parser(
        "database-roles", aliases=["keycloak-database"], allow_abbrev=False
    )
    roles.add_argument("directory", type=Path)
    roles.add_argument("digest")
    for flag in ("registration", "checkout-enrollment", "evidence"):
        roles.add_argument("--" + flag, required=True, type=Path)
    roles.add_argument("--attempt", required=True)
    roles.add_argument("--recover-uid")
    roles.add_argument("--check-guards", action="store_true")
    roles.add_argument(
        "--submit", action="store_true", help="held outside disposable qualification"
    )
    migration_arguments(commands)
    policy_arguments(commands)
    stage_arguments(commands)


def stage_arguments(commands: argparse._SubParsersAction[Parser]) -> None:
    stage = commands.add_parser("verify-stage", allow_abbrev=False)
    stage.add_argument("directory", type=Path)
    stage.add_argument("digest")
    stage.add_argument("--stage", required=True)
    stage.add_argument("--registration", type=Path)
    stage.add_argument("--checkout-enrollment", required=True, type=Path)
    observe = stage.add_mutually_exclusive_group(required=True)
    observe.add_argument("--evidence", type=Path)
    observe.add_argument(
        "--reader-roles",
        action="store_true",
        help="preview unbound namespaced RBAC roles",
    )


def create_arguments(commands: argparse._SubParsersAction[Parser]) -> None:
    create = commands.add_parser("create-root")
    create.add_argument("directory", type=Path)
    create.add_argument("digest")
    for flag in (
        "registration",
        "checkout-enrollment",
        "authorization",
        "writer-kubeconfig",
    ):
        create.add_argument("--" + flag, required=True, type=Path)


def sync_arguments(commands: argparse._SubParsersAction[Parser]) -> None:
    for name in ("preview-root-sync", "sync-root"):
        sync = commands.add_parser(name, allow_abbrev=False)
        sync.add_argument("directory", type=Path)
        sync.add_argument("digest")
        for flag in (
            "registration",
            "checkout-enrollment",
            "evidence",
            "create-authorization",
        ):
            sync.add_argument("--" + flag, required=True, type=Path)
        if name == "preview-root-sync":
            sync.add_argument("--writer-uid", required=True)
        else:
            for flag in ("authorization", "writer-kubeconfig"):
                sync.add_argument("--" + flag, required=True, type=Path)


def migration_arguments(commands: argparse._SubParsersAction[Parser]) -> None:
    migration = commands.add_parser("migration", allow_abbrev=False)
    migration.add_argument("directory", type=Path)
    migration.add_argument("digest")
    for flag in ("registration", "checkout-enrollment", "evidence"):
        migration.add_argument("--" + flag, required=True, type=Path)
    for flag in ("attempt", "writer-uid", "ledger-digest"):
        migration.add_argument("--" + flag, required=True)
    mode = migration.add_mutually_exclusive_group()
    mode.add_argument(
        "--submit",
        type=Path,
        metavar="WRITER_KUBECONFIG",
        help="held pending migration qualification",
    )
    mode.add_argument("--recover", type=Path, metavar="DATABASE_OBSERVATION")
    migration.add_argument("--authorization", type=Path)


def policy_arguments(commands: argparse._SubParsersAction[Parser]) -> None:
    policy = commands.add_parser("policy-publication", allow_abbrev=False)
    policy.add_argument("directory", type=Path)
    policy.add_argument("digest")
    for flag in (
        "registration",
        "checkout-enrollment",
        "evidence",
        "ca",
        "reader",
        "attempt",
    ):
        policy.add_argument("--" + flag, required=True, type=Path)
    policy.add_argument("--endpoint", required=True)
    mode = policy.add_mutually_exclusive_group(required=True)
    mode.add_argument("--submit", type=Path, metavar="STORAGE_WRITER")
    mode.add_argument("--resume", action="store_true")
    mode.add_argument("--observe", action="store_true")


def parser() -> Parser:
    root = Parser(prog="python -m handoff", allow_abbrev=False, description=__doc__)
    root.add_argument("--debug", action="store_true")
    commands = root.add_subparsers(dest="command", required=True)
    pub = commands.add_parser("publish")
    pub.add_argument("--format", choices=("directory", "oci"), default="directory")
    pub.add_argument("--release", required=True)
    pub.add_argument("--sources", required=True, type=Path)
    pub.add_argument("--output", required=True, type=Path)
    inspection_arguments(commands)
    for name in ("resolve-approval", "verify-handoff", "acquire-approved"):
        local = commands.add_parser(name)
        local.add_argument("enrollment", type=Path)
        local.add_argument("digest")
        if name != "resolve-approval":
            local.add_argument(
                "ciphertext" if name == "verify-handoff" else "output", type=Path
            )
            if name == "verify-handoff":
                local.add_argument("--identity", required=True, type=Path)
            else:
                mode = local.add_mutually_exclusive_group(required=True)
                mode.add_argument("--identity", type=Path)
                mode.add_argument("--anonymous", action="store_true")
        if name == "acquire-approved":
            local.add_argument("--resume-attempt", type=int)
    approval_arguments(commands.add_parser("prepare-approval"))
    predicate = commands.add_parser("provenance-predicate")
    predicate.add_argument("directory", type=Path)
    predicate.add_argument("digest")
    predicate.add_argument("--builder", required=True)
    for name in ("acquire-stream", "check-staged"):
        stream = commands.add_parser(name, allow_abbrev=False)
        stream.add_argument("--descriptor", required=True, action=Once)
        stream.add_argument("--bundle", required=True, action=Once)
    return root


class Once(argparse.Action):
    def __call__(
        self,
        parser: argparse.ArgumentParser,
        namespace: argparse.Namespace,
        values: object,
        option_string: str | None = None,
    ) -> None:
        if getattr(namespace, self.dest, None) is not None:
            parser.error("duplicate argument")
        setattr(namespace, self.dest, values)


def verify_candidate(directory: Path, expected: str) -> dict[str, object]:
    if (directory / "oci-layout").exists():
        releases, argo = installed_packages()
        return verify_layout(
            directory,
            expected,
            argo_repo=f"{REGISTRY}/{argo}",
            release_repo=f"{REGISTRY}/{releases}",
        )
    return verify(directory, expected)


def approved_delivery(options: argparse.Namespace) -> object:
    if options.command == "prepare-approval":
        from .delivery import RecoveryCopies, prepare_approval

        copies = RecoveryCopies(options.primary, options.recovery, options.identity)
        return prepare_approval(
            options.enrollment,
            options.descriptor,
            options.bundle,
            copies,
            options.approval_checkout,
        )
    if options.command == "resolve-approval":
        from .trust import resolve_approval

        approval = resolve_approval(options.enrollment, options.digest)
        return {"descriptor": approval.descriptor, "bundle": approval.bundle}
    if options.command == "acquire-approved":
        from .delivery import acquire_approved

        return acquire_approved(
            options.enrollment,
            options.digest,
            options.output,
            options.identity,
            resume_attempt=options.resume_attempt,
        )
    if options.command == "verify-handoff":
        from .delivery import verify_handoff

        return verify_handoff(
            options.enrollment, options.digest, options.ciphertext, options.identity
        )
    from .delivery import provenance_predicate
    from .oci_release import verified_index

    return provenance_predicate(
        verified_index(options.directory, options.digest), options.builder
    )


def checkout_root(options: argparse.Namespace) -> object:
    from ._root_create import CreateReview, create_root, render_transition
    from ._root_preview import Target, preview

    target = Target.from_registration(options.registration)
    if options.command == "preview-root" and options.create_writer_uid is None:
        return preview(
            options.directory,
            options.digest,
            target,
            options.checkout_enrollment,
            options.hold_project_uid,
        )
    if options.checkout_enrollment is None:
        raise Refused("checkout enrollment required for root-create review")
    review = CreateReview(
        options.directory, options.digest, options.checkout_enrollment, target
    )
    if options.command == "create-root":
        return create_root(review, options.authorization, options.writer_kubeconfig)
    if options.hold_project_uid is None:
        raise Refused("supply the Infrastructure-enrolled AppProject UID")
    return render_transition(
        review, options.hold_project_uid, options.create_writer_uid
    )


def checkout_sync(options: argparse.Namespace) -> object:
    from ._root_create import CreateReview, read_policy
    from ._root_preview import Target
    from ._root_sync import SyncReview, preview_sync, sync_root

    create = CreateReview(
        options.directory,
        options.digest,
        options.checkout_enrollment,
        Target.from_registration(options.registration),
    )
    review = SyncReview(
        create, read_policy(options.create_authorization), options.evidence
    )
    if options.command == "preview-root-sync":
        return preview_sync(review, options.writer_uid)
    return sync_root(review, options.authorization, options.writer_kubeconfig)


def checkout_database_roles(options: argparse.Namespace) -> object:
    if options.submit:
        raise Refused(
            f"{options.command} submission is held outside disposable qualification"
        )
    try:
        from ._database_roles import DatabaseJob
        from ._root_preview import Target
        from ._stage_verifier import StageReview
    except ModuleNotFoundError as exc:
        if exc.name not in {"cryptography", "jsonschema", "jwt"}:
            raise
        raise Refused(
            "install the locked publisher extra to review database roles"
        ) from exc
    review = StageReview(
        options.directory,
        options.digest,
        options.checkout_enrollment,
        Target.from_registration(options.registration),
    )
    return DatabaseJob(options.command).review(
        review,
        options.evidence,
        options.attempt,
        options.recover_uid,
        check_guards=options.check_guards,
    )


def checkout_migration(options: argparse.Namespace) -> object:
    try:
        from ._migration import MigrationAction, MigrationAttempt, migration
        from ._root_preview import Target
        from ._stage_verifier import StageReview
    except ModuleNotFoundError as exc:
        if exc.name not in {"cryptography", "jsonschema", "jwt"}:
            raise
        raise Refused("install the locked publisher extra for migration") from exc

    review = StageReview(
        options.directory,
        options.digest,
        options.checkout_enrollment,
        Target.from_registration(options.registration),
    )
    attempt = MigrationAttempt(
        options.attempt, options.writer_uid, options.ledger_digest
    )
    action = MigrationAction(options.authorization, options.submit, options.recover)
    return migration(review, attempt, options.evidence, action)


def checkout_stage(options: argparse.Namespace) -> None:
    try:
        from ._root_preview import Target
        from ._stage_verifier import StageReview, reader_roles, verify_stage
    except ModuleNotFoundError as exc:
        if exc.name not in {"cryptography", "jsonschema", "jwt"}:
            raise
        raise Refused(
            "install the locked publisher extra to verify stage inputs"
        ) from exc

    if options.reader_roles:
        roles = reader_roles(
            options.directory,
            options.digest,
            options.checkout_enrollment,
            options.stage,
        )
        sys.stdout.buffer.write(encode(roles))
        return
    if options.registration is None:
        raise Refused("stage observation requires the target registration")
    review = StageReview(
        options.directory,
        options.digest,
        options.checkout_enrollment,
        Target.from_registration(options.registration),
    )
    verdict = verify_stage(review, options.stage, options.evidence)
    sys.stdout.buffer.write(encode(verdict))
    if not verdict["eligible"]:
        raise Refused("stage inputs blocked; follow the per-row remediation")


def checkout_policy(_options: argparse.Namespace) -> object:
    raise Refused("policy publication held pending Storage review")


TARGET_COMMANDS = {
    "policy-publication": checkout_policy,
    "preview-root": checkout_root,
    "create-root": checkout_root,
    "preview-root-sync": checkout_sync,
    "sync-root": checkout_sync,
    "migration": checkout_migration,
    "database-roles": checkout_database_roles,
    "keycloak-database": checkout_database_roles,
}


def run(options: argparse.Namespace, registry_factory: RegistryFactory) -> None:
    if options.command == "acquire-stream":
        fd = sys.stdout.fileno()
        if not stat.S_ISFIFO(os.fstat(fd).st_mode):
            raise Refused("pipe output to the encryptor")
        registry = registry_factory(
            os.environ.get("GITHUB_ACTOR"), os.environ.get("GH_TOKEN")
        )
        with output_pipe(fd, registry.deadline) as output:
            acquire_release(
                registry,
                output,
                options.descriptor,
                options.bundle,
            )
    elif options.command == "check-staged":
        staged = Registry.for_staging(
            os.environ.get("GITHUB_ACTOR"), os.environ.get("GH_TOKEN")
        )
        with open(os.devnull, "wb") as sink:
            acquire_release(staged, sink, options.descriptor, options.bundle)
    elif options.command == "publish":
        checkout = Path(__file__).resolve().parents[2]
        repo = (
            checkout
            if (checkout / "release" / "selection.json").exists()
            else Path.cwd()
        )
        publisher = publish_oci if options.format == "oci" else publish
        identity = publisher(
            repo, options.release, options.sources, options.output, os.environ
        )
        sys.stdout.write(identity + "\n")
    elif options.command in {
        "resolve-approval",
        "verify-handoff",
        "provenance-predicate",
        "acquire-approved",
        "prepare-approval",
    }:
        sys.stdout.buffer.write(encode(approved_delivery(options)))
    elif options.command in TARGET_COMMANDS:
        sys.stdout.buffer.write(encode(TARGET_COMMANDS[options.command](options)))
    elif options.command == "verify-stage":
        checkout_stage(options)
    elif options.command == "verify":
        sys.stdout.buffer.write(
            encode(verify_candidate(options.directory, options.digest))
        )
    else:
        sys.stdout.buffer.write(
            encode(
                compare(
                    options.directory,
                    options.digest,
                    options.new_directory,
                    options.new_digest,
                )
            )
        )


def main(argv: Sequence[str], *, registry_factory: RegistryFactory = Registry) -> int:
    """Return a process status and report only safe diagnostics at the CLI boundary."""
    args = list(argv)
    offset = int(args[:1] == ["--debug"])
    if args[offset : offset + 1] and args[offset] in {
        "--release",
        "--sources",
        "--output",
    }:
        args.insert(offset, "publish")
    try:
        if (
            args[offset : offset + 1] == ["acquire-stream"]
            and len(args[offset + 1 :]) > 1
            and {"-h", "--help"}.intersection(args[offset + 1 :])
        ):
            raise Refused("invalid acquisition arguments")
        run(parser().parse_args(args), registry_factory)
    except Refused as exc:
        return report(exc, args)
    except (OSError, http.client.HTTPException, yaml.YAMLError) as exc:
        error = Refused("invalid source, path or transport failure", code=Code.IO)
        error.__cause__ = exc
        return report(error, args)
    return 0


def report(error: Refused, args: list[str]) -> int:
    sys.stderr.write(f"handoff refused: {error}\n")
    if "--debug" in args:
        cause = type(error.__cause__).__name__ if error.__cause__ else "validation"
        sys.stderr.write(f"{error.code} ({cause}): {catalog()[error.code]}\n")
    return 1

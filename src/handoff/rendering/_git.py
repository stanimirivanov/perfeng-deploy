"""Local immutable Git reads and bounded, credential-isolated child processes."""

from __future__ import annotations

import hashlib
import io
import os
import re
import shutil
import subprocess  # noqa: S404 -- sole render process adapter
import tarfile
from collections.abc import Sequence, Mapping
from pathlib import Path, PurePosixPath
from handoff._validation import SourceRefusal as Refusal, required_text

type Args = Sequence[str | Path]


class Tools:
    """Only PATH is inherited; render children cannot see job credentials."""

    def __init__(self, environment: Mapping[str, str]) -> None:
        self.env = {
            "PATH": environment.get("PATH", os.defpath),
            "LANG": "C.UTF-8",
            "KUBECONFIG": os.devnull,
            "GIT_NO_REPLACE_OBJECTS": "1",
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": os.devnull,
            "GIT_TERMINAL_PROMPT": "0",
            "PYTHONDONTWRITEBYTECODE": "1",
        }

    def bytes(
        self, args: Args, *, cwd: Path | None = None, data: bytes | None = None
    ) -> bytes:
        try:
            return subprocess.run(  # noqa: S603 -- fixed executable and structured argv
                args,
                cwd=cwd,
                input=data,
                capture_output=True,
                check=True,
                timeout=90,
                env=self.env,
            ).stdout
        except (OSError, subprocess.SubprocessError) as exc:
            raise Refusal(
                f"{Path(args[0]).name} failed; verify the pinned input and render tool"
            ) from exc

    def run(
        self, args: Args, *, cwd: Path | None = None, input_text: str | None = None
    ) -> str:
        return self.bytes(
            args, cwd=cwd, data=input_text.encode() if input_text is not None else None
        ).decode()


class Sources:
    def __init__(self, root: Path, repositories: list[str], tools: Tools) -> None:
        self.root, self.repositories, self.tools = root, repositories, tools
        self.checked: dict[str, Path] = {}

    def repository(self, url: str) -> Path:
        if url not in self.repositories or not re.fullmatch(
            r"https://github\.com/[a-zA-Z0-9-]+/[a-zA-Z0-9-]+\.git", url
        ):
            raise Refusal("unsupported Git repository; use a reviewed source checkout")
        if url not in self.checked:
            repo = self.root / Path(url).stem
            origin = self.tools.run(
                ["git", "-C", repo, "remote", "get-url", "origin"]
            ).strip()
            if origin.removesuffix(".git") != url.removesuffix(".git"):
                raise Refusal(f"{repo.name} checkout has an unexpected origin")
            self.checked[url] = repo
        return self.checked[url]

    def file_at(self, url: str, revision: str, path: str) -> bytes:
        repo = self.repository(url)
        commit(self.tools, repo, revision)
        return self.tools.bytes(
            ["git", "-C", repo, "cat-file", "blob", f"{revision}:{plain_path(path)}"]
        )

    def blob(self, source: dict[str, str]) -> bytes:
        expected = required_text(source.get("sha256"), "input SHA-256")
        data = self.file_at(
            required_text(source.get("repoURL"), "repository URL"),
            required_text(source.get("targetRevision"), "target revision"),
            required_text(source.get("path"), "source path"),
        )
        if hashlib.sha256(data).hexdigest() != expected:
            raise Refusal("pinned input digest mismatch")
        return data

    def extract(self, source: dict[str, str], directory: Path) -> None:
        repo = self.repository(required_text(source.get("repoURL"), "repository URL"))
        revision = required_text(source.get("targetRevision"), "target revision")
        commit(self.tools, repo, revision)
        tree = (
            f"{revision}:{plain_path(required_text(source.get('path'), 'source path'))}"
        )
        archive = self.tools.bytes(["git", "-C", repo, "archive", "--format=tar", tree])
        try:
            with tarfile.open(fileobj=io.BytesIO(archive)) as entries:
                for entry in entries:
                    target = directory / plain_path(entry.name)
                    if entry.isdir():
                        target.mkdir(parents=True, exist_ok=True)
                    elif entry.isfile():
                        target.parent.mkdir(parents=True, exist_ok=True)
                        content = entries.extractfile(entry)
                        if content is None:
                            raise Refusal("missing source file content")
                        with target.open("xb") as file, content:
                            shutil.copyfileobj(content, file)
                    else:
                        raise Refusal(
                            "source contains an unsupported link or special file"
                        )
        except tarfile.TarError as exc:
            raise Refusal(
                "cannot extract pinned chart or overlay; verify the source path"
            ) from exc


def commit(tools: Tools, repo: Path, revision: str) -> None:
    if not isinstance(revision, str) or not re.fullmatch(r"[a-f0-9]{40}", revision):
        raise Refusal("select a full immutable Git commit")
    if tools.run(["git", "-C", repo, "cat-file", "-t", revision]).strip() != "commit":
        raise Refusal("selected Git object must be a commit")


def plain_path(value: str) -> PurePosixPath:
    path = PurePosixPath(value)
    if path.is_absolute() or ".." in path.parts or not path.parts:
        raise Refusal("source path must be relative to the selected Git tree")
    return path

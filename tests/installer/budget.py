"""Measure calls at the installed entry point, including shared diagnostics."""

import json
import os
from pathlib import Path
import shlex

from handoff.installer import main, Route
from installer.book import check_trace, sections


class Trace:
    def __init__(self, session, stage, capsys):
        self.stage = stage
        self.capsys = capsys
        self.calls = []
        self.commands = {}
        root = Path(os.environ.get("INSTALLER_DIST", "docs"))
        lines = (root / "installer-runbook.md").read_text().splitlines()
        for _, key, route, line in sections(lines):
            if key == "call" and isinstance(route, Route):
                self.commands[route.operation] = shlex.split(lines[line - 1])[1:]
        self.bindings = {
            "$CHECKOUT_SESSION": str(session),
            "$INPUT_STAGE": "foundations" if stage == "database" else stage,
        }

    def call(self, operation, status=0):
        args = [self.bindings.get(arg, arg) for arg in self.commands[operation]]
        self.calls.append(Route.parse(args).operation)
        code = main(args)
        result = self.capsys.readouterr()
        assert code == status, result.err
        return json.loads(result.out) if result.out else result.err

    def finish(self, record):
        check_trace(self.stage, self.calls)
        record("operator_calls", ",".join(self.calls))
        record("revision", os.environ.get("GITHUB_SHA", "local"))

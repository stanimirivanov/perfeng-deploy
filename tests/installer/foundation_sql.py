"""Inject a recorded SQL failure in the final installed foundation observation."""

import json

from installer import infrastructure
from installer.delivery import original_checkpoint
from installer.journey import Journey
from installer.laptop import exercise
from installer.services import Services


class ReadbackComplete(Exception):
    """Stop the isolated fault scenario before preparation is enrolled."""


class Readback:
    """Preserve the original session across the refused and recovered process."""

    def __init__(self, installed, fault, record):
        session, _, commands, _, _ = installed
        self.command = commands["sync-seaweedfs"]
        self.readiness = session / "foundations/readiness.json"
        self.fault = fault
        self.record = record
        self.diagnosis = (
            "[database-observation]" if fault == "encoding" else "[invalid-input]"
        )
        self.writes = []
        self.observations = []
        self.request = Services.request
        self.observe = Journey.observe

    def install(self, monkeypatch):
        monkeypatch.setattr(
            Services, "request", lambda api, *a: self.intercept(api, *a)
        )
        monkeypatch.setattr(
            Journey, "observe", lambda journey, *a: self.inspect(journey, *a)
        )
        monkeypatch.setattr(infrastructure, "exercise", self.final_sync)

    def attempts(self):
        return {
            p.name: (p.read_bytes(), p.stat().st_ino, p.stat().st_ctime_ns)
            for p in self.readiness.parent.glob("*.attempt")
        }

    def intercept(self, api, args, data, env):
        if args[8:10] == ["patch", "applications.argoproj.io"]:
            self.writes.append("sync")
        elif "patch" in args or "--data-binary" in args or "create" in args:
            self.writes.append("other")
        reply = self.request(api, args, data, env)
        if args[0] != "psql":
            return reply
        assert reply and env["PGUSER"] == "postgres"
        self.observations.append((api, self.attempts(), len(self.writes)))
        if len(self.observations) > 1:
            return reply
        if self.fault == "exit":
            return {"returncode": 2}
        return dict(
            returncode=0,
            stdout_hex=b"private-sql-canary\xff".hex(),
            stderr_hex=b"private-error".hex(),
        )

    def inspect(self, journey, command, env, elapsed, result):
        if command == self.command:
            assert self.diagnosis in result.stderr and not result.stdout
            assert "private-sql-canary" not in result.stderr
            assert "private-error" not in result.stderr
            if self.fault == "encoding":
                assert (
                    "Database" in result.stderr
                    and "do not resubmit" in result.stderr.lower()
                )
                assert "foundation-internal" not in result.stderr
            else:
                assert "inspect the original claim and Application" in result.stderr
        self.observe(journey, command, env, elapsed, result)

    def final_sync(self, command, *args, **kwargs):
        if command != self.command:
            return exercise(command, *args, **kwargs)
        exercise(command, *args, **dict(kwargs, refused=self.diagnosis))
        ((api, retained, write_count),) = self.observations
        assert len(retained) == 2 and self.attempts() == retained
        assert not self.readiness.exists() and not api.jobs and not api.posts
        assert "database-roles-dispatch" not in api.patches
        assert self.writes.count("sync") == len(api.syncs) == len(api.states) == 2
        assert len(self.writes) == write_count
        recovered = json.loads(exercise(command, *args))
        assert recovered["status"] == "already complete"
        assert recovered["readiness"]["ready"] is True
        original_checkpoint(api, recovered)
        assert self.attempts() == retained and len(self.writes) == write_count
        assert len(api.syncs) == 2 and not api.jobs and not api.posts
        assert len(self.observations) == 2 and api.sql_reads == 2
        self.record("refusal", self.diagnosis)
        self.record("foundation_sync_patch_requests", self.writes.count("sync"))
        self.record("foundation_sync_effects", len(api.states))
        self.record("recovery_writes", len(self.writes) - write_count)
        self.record("sql_reads", api.sql_reads)
        self.record("roles_posts", len(api.posts))
        self.record("recovered_readiness", recovered["status"])
        raise ReadbackComplete

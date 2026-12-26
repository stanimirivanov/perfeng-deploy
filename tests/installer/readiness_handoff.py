"""Interrupt original readiness without supplying a substitute predecessor."""

import json
import os

from installer import delivery
from installer.journey import FoundationExecutions
from installer.laptop import exercise


class BrokenReadiness:
    """Measure the actual processes and effects of the broken handoff."""

    def __init__(self, installed, monkeypatch, record, fault):
        self.session, env, self.commands, self.journey, _ = installed
        self.executions = FoundationExecutions(self.session, env)
        self.path = self.session / "foundations/readiness.json"
        self.report = record
        self.fault = fault
        self.verified = []
        self.services = []
        self.retained = []
        self.checkpoint = delivery.original_checkpoint
        self.advance = delivery.advance
        monkeypatch.setattr(delivery, "original_checkpoint", self.interrupt)
        monkeypatch.setattr(delivery, "advance", self.capture)

    def capture(self, api, laptop, *args):
        self.services.append((api, laptop[0]))
        return self.advance(api, laptop, *args)

    def attempts(self):
        return {
            p.name: (p.read_bytes(), p.stat().st_ino, p.stat().st_ctime_ns)
            for p in self.path.parent.glob("*.attempt")
        }

    def interrupt(self, api, result):
        self.retained.append(self.attempts())
        if self.fault == "early-recovery":
            with delivery.isolated_session(api, self.services[0][1]) as recovery:
                observed = json.loads(
                    exercise(
                        self.commands["sync-postgres"], self.session.parent, recovery
                    )
                )
                assert observed["status"] == "already complete"
        if self.fault == "altered":
            self.path.write_bytes(self.path.read_bytes() + b" ")
        else:
            self.path.unlink()
        return self.checkpoint(api, result)

    def record(self, key, value):
        if key == "verified":
            self.verified.append(value)
            self.executions.verified(key, value)
            self.report(key, value)

    def verify_stop(self):
        ((api, _),) = self.services
        (retained,) = self.retained
        assert len(retained) == 2 and self.attempts() == retained
        assert self.journey.steps[-1] == "sync-seaweedfs"
        assert self.verified[-1] == "stage-inputs"
        assert len(api.syncs) == len(api.states) == 2 and api.sql_reads == 1
        assert api.seal_attempts == api.patches == ["e3-server-dispatch"]
        assert (
            not api.posts and not api.jobs and not api.audit and not api.verifications
        )
        assert not api.resources.posts and not api.role_logins
        self.executions.record(self.report, after_roles=False)
        for step in self.journey.steps:
            self.report("invocation", step)
        for key, value in dict(
            revision=os.environ.get("GITHUB_SHA", "local"),
            last_verified=self.verified[-1],
            last_invocation=self.journey.steps[-1],
            attempts_retained=len(retained),
            sync_patches=len(api.syncs),
            controller_effects=len(api.states),
            roles_attempts=api.seal_attempts.count("database-roles-dispatch"),
            roles_seals=api.patches.count("database-roles-dispatch"),
            roles_posts=len(api.posts),
            job_witnesses=len(api.audit),
            owner_posts=len(api.resources.posts),
            sql_reads=api.sql_reads,
        ).items():
            self.report(key, value)

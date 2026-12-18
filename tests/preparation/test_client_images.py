"""Run the unsigned release's actual preparation clients on isolated Docker."""

from contextlib import ExitStack
import json
import os
from pathlib import Path
import secrets
import subprocess
from tempfile import TemporaryDirectory

import pytest

from handoff import publish, verify

HOST = "postgres.perf-platform.svc.cluster.local"
RUN = (
    "run",
    "--pull=never",
    "--read-only",
    "--cap-drop=ALL",
    "--security-opt=no-new-privileges",
)
START = """
cd /db
umask 077
cat >admin
initdb -D data -U postgres --auth-host=scram-sha-256 --auth-local=trust --pwfile=admin >/dev/null
echo "hostssl all all all scram-sha-256" >>data/pg_hba.conf
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=$1 -addext "subjectAltName=DNS:$1" -keyout server.key -out server.crt 2>/dev/null
pg_ctl -D data -l /db/log -o "-k /db -h '*' -c ssl=on -c ssl_cert_file=/db/server.crt -c ssl_key_file=/db/server.key" -w start
createdb -h /db perfeng
"""
CHECK = """
#!/bin/sh
set -eu
test -z "${PGPASSWORD+x}"
if grep -aFqf /run/login/password /proc/$$/cmdline; then exit 90; fi
test "$(stat -c %u:%a "$PGPASSFILE")" = 999:600
echo 'private login' >> /run/pgpass/status
case "$FAULT" in
    broad) chmod 0644 "$PGPASSFILE";;
    missing) rm "$PGPASSFILE";;
esac
exec /usr/bin/psql "$@"
""".lstrip()


def candidate(tmp_path, marker):
    root = Path(__file__).parents[2]
    revision = (
        subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=root, timeout=10)
        .decode()
        .strip()
    )
    out = tmp_path / "candidate"
    digest = publish(
        root,
        revision,
        Path(os.environ["PERFENG_SOURCES"]),
        out,
        {"PATH": os.environ["PATH"], "PGPASSWORD": marker},
    )
    verify(out, digest)
    jobs = {}
    sql = tmp_path / "sql"
    sql.mkdir()
    for path in (out / "manifests").glob("*.json"):
        obj = json.loads(path.read_bytes())
        meta = obj["metadata"]
        if meta.get("name") == "perfeng-checkout-439-preparation-v1":
            for name in ("schema-qualification.sql", "runtime-grants.sql"):
                (sql / name).write_text(obj["data"][name])
        if obj["kind"] == "Job" and meta.get("generateName", "").startswith(
            "perfeng-checkout-439-"
        ):
            jobs[
                meta["generateName"]
                .removeprefix("perfeng-checkout-439-")
                .removesuffix("-")
            ] = obj["spec"]["template"]["spec"]
    for path in out.rglob("*"):
        if path.is_file() and marker.encode() in path.read_bytes():
            pytest.fail("credential in release", pytrace=False)

    return jobs, sql


def checked_docker(marker):
    def docker(*args, data="", env=None, ok=True):
        if any(marker in arg for arg in args):
            pytest.fail("credential in argv", pytrace=False)
        result = subprocess.run(
            ["docker", *args],
            env={"PATH": os.environ["PATH"], **(env or {})},
            input=data,
            text=True,
            capture_output=True,
            timeout=60,
        )
        if marker in result.stdout + result.stderr:
            pytest.fail("credential in output", pytrace=False)
        if (result.returncode == 0) != ok or result.returncode not in (0, 1, 64, 255):
            pytest.fail(
                f"unexpected {args[0]} exit {result.returncode}: {result.stdout} {result.stderr}",
                pytrace=False,
            )
        return result.stdout + result.stderr

    return docker


def start_database(stack, docker, db, image, admin):
    docker("network", "create", "--internal", db)
    stack.callback(docker, "network", "rm", db)
    docker(
        *RUN,
        "-d",
        "--name",
        db,
        "--network",
        db,
        "--network-alias",
        HOST,
        "--tmpfs",
        "/db:uid=999,gid=999,mode=0700",
        "--user",
        "999:999",
        "--entrypoint",
        "sleep",
        image,
        "600",
    )
    stack.callback(docker, "rm", "-fv", db)
    docker(
        "exec",
        "-i",
        db,
        "sh",
        "-ec",
        START,
        "sh",
        HOST,
        data=admin,
    )


class Clients:
    def __init__(self, tmp_path, stack):
        marker = secrets.token_hex(18)
        passwords = {
            key: marker + ":\\\\" + secrets.token_hex(8)
            for key in (
                "PGPASSWORD",
                "KEYCLOAK_PASSWORD",
                "MIGRATION_PASSWORD",
                "RUNTIME_PASSWORD",
            )
        }
        jobs, sql = candidate(tmp_path, marker)
        docker = checked_docker(marker)
        db = "pg-" + secrets.token_hex(8)
        image = jobs["database-roles"]["containers"][0]["image"]
        start_database(stack, docker, db, image, passwords["PGPASSWORD"])
        ca = tmp_path / "ca.pem"
        ca.write_text(docker("exec", db, "cat", "/db/server.crt"))
        probe = tmp_path / "psql"
        probe.write_text(CHECK)
        probe.chmod(0o755)
        login = Path(stack.enter_context(TemporaryDirectory(dir=tmp_path)))
        # Only the writer gets the scratch group. Clients mount it read-only.
        login.chmod(0o771)
        self.jobs, self.sql, self.image = jobs, sql, image
        self.docker, self.db, self.passwords = docker, db, passwords
        self.ca, self.probe, self.login = ca, probe, login

    def write(self, uid, name, value, mode):
        self.docker(
            *RUN,
            "--rm",
            "-i",
            "--network=none",
            "--user",
            uid,
            "--group-add",
            str(self.login.stat().st_gid),
            "-v",
            f"{self.login}:/login",
            "--entrypoint",
            "sh",
            self.image,
            "-ec",
            'umask 077; cat > "/login/$1"; chmod "$2" "/login/$1"',
            "sh",
            name,
            mode,
            data=value,
        )

    def client(self, step, fault="", *, ok=True):
        pod = self.jobs[step]
        c = pod["containers"][0]
        user = pod["securityContext"]["runAsUser"]
        assert user > 0 and c["securityContext"]["readOnlyRootFilesystem"]
        env = {
            item["name"]: item.get("value", self.passwords.get(item["name"]))
            for item in c["env"]
        }
        args = [
            "--rm",
            "--network",
            self.db,
            "--user",
            f"{user}:{pod['securityContext']['runAsGroup']}",
            "-v",
            f"{self.ca}:/etc/perfeng/postgres-trust/ca.pem:ro",
            "-v",
            f"{self.login}:/run/login:ro",
        ]
        if (
            step in ("database-roles", "keycloak-database", "migration")
            and fault != "legacy"
        ):
            del env["PGPASSWORD"]
            env["PGPASSFILE"] = "/run/login/file"
        command = c["command"]
        script = c.get("args", [])
        if step in ("schema-qualification", "runtime-grants"):
            args.extend(
                [
                    "--tmpfs",
                    "/run/pgpass:uid=999,gid=999,mode=0700",
                    "-v",
                    f"{self.sql}:/sql:ro",
                ]
            )
            if fault in ("broad", "missing", "probe"):
                env["FAULT"] = fault
                args.extend(["-v", f"{self.probe}:/usr/local/bin/psql:ro"])
                script = [
                    """trap 'test ! -e "$PGPASSFILE" && cat /run/pgpass/status' EXIT
(
"""
                    + script[0]
                    + "\n)"
                ]
        if fault == "tls":
            self.ca.write_text("invalid trust")
        for key in env:
            args.extend(["-e", key])
        output = self.docker(
            *RUN,
            *args,
            "--entrypoint",
            command[0],
            c["image"],
            *command[1:],
            *script,
            env=env,
            ok=ok,
        )
        if fault == "tls":
            self.ca.write_text(self.docker("exec", self.db, "cat", "/db/server.crt"))
        return output


def qualify_owners(lab):
    for step in ("database-roles", "keycloak-database"):
        lab.write(
            "999:999",
            "file",
            f"{HOST}:5432:perfeng:postgres:"
            + lab.passwords["PGPASSWORD"].replace("\\", "\\\\").replace(":", "\\:")
            + "\n",
            "0600",
        )
        assert "[DATABASE_INPUT]" in lab.client(step, ok=False)
        lab.client(step, "legacy")
    (lab.login / "file").unlink()
    lab.client("migration", ok=False)
    entry = (
        f"{HOST}:5432:perfeng:perfeng_migration:"
        + lab.passwords["MIGRATION_PASSWORD"].replace("\\", "\\\\").replace(":", "\\:")
        + "\n"
    )
    lab.write("65532:65532", "file", entry.rstrip() + "invalid", "0600")
    lab.client("migration", ok=False)
    lab.write("65532:65532", "file", entry, "0600")
    lab.client("migration", "tls", ok=False)
    lab.client("migration")
    (lab.login / "file").unlink()
    lab.write("65532:65532", "file", entry, "0644")
    lab.client("migration")  # pgx accepts group/world-readable input.
    (lab.login / "file").unlink()


def qualify_psql(lab, step):
    migration = lab.passwords["MIGRATION_PASSWORD"]
    lab.client(step, ok=False)
    for value in (
        migration + "bad",
        migration + "\n",
        migration + "\r",
        "",
        migration + "\x00",
    ):
        lab.write("999:999", "password", value, "0440")
        lab.client(step, ok=False)
        (lab.login / "password").unlink()
    lab.write("999:999", "password", migration, "0440")
    lab.client(step, "tls", ok=False)
    for fault in ("missing", "broad", "probe"):
        assert "private login" in lab.client(step, fault, ok=fault == "probe")
    lab.client(step)
    (lab.login / "password").unlink()


@pytest.mark.integration
@pytest.mark.skipif(
    os.getenv("PERFENG_TEST_PREPARATION_IMAGES") != "1",
    reason="requires local pinned Docker images",
)
def test_retained_clients(tmp_path):
    with ExitStack() as stack:
        lab = Clients(tmp_path, stack)
        qualify_owners(lab)
        for step in ("schema-qualification", "runtime-grants"):
            qualify_psql(lab, step)
        lab.docker("exec", lab.db, "cat", "/db/log")

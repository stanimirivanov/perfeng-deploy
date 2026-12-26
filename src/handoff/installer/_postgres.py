"""Verify the independently enrolled PostgreSQL destination and effective logins."""

from dataclasses import dataclass
import os
from pathlib import Path
import subprocess  # noqa: S404 -- bounded fixed psql probes

from handoff._root_preview import Doc, byte_digest
from handoff.errors import Code, Refused
from ._checks import access

_IDENTITY = """SELECT system_identifier, oid, host(inet_server_addr()), inet_server_port()
FROM pg_control_system(), pg_database WHERE datname=current_database()"""
_LOGIN = """SELECT current_user, session_user, current_database(), ssl, version,
has_database_privilege(current_user,current_database(),'CONNECT'),
has_database_privilege(current_user,current_database(),'CREATE'),
rolsuper OR rolcreatedb OR rolcreaterole OR rolreplication OR rolbypassrls,
EXISTS(SELECT FROM pg_auth_members WHERE roleid=r.oid OR member=r.oid)
FROM pg_stat_ssl, pg_roles r WHERE pid=pg_backend_pid() AND rolname=current_user"""
_OWNER = """SELECT pg_get_userbyid(datdba), datallowconn, datistemplate,
has_schema_privilege(current_user,'public','USAGE'),
has_schema_privilege(current_user,'public','CREATE')
FROM pg_database WHERE datname=current_database()"""


@dataclass(frozen=True)
class Database:
    """Use a Database-provided loopback forward with the released TLS hostname."""

    destination: Doc
    directory: Path
    port: int

    def query(self, user: str, database: str, sql: str) -> list[str]:
        ca = self.directory / "ca.crt"
        access(
            byte_digest(ca.read_bytes()) == self.destination["tlsCaDigest"]
            and type(self.port) is int
            and 0 < self.port < 65536,
            "Database: restore the enrolled CA and loopback forward",
        )
        reply = subprocess.run(  # noqa: S603 -- fixed read-only SQL with no shell
            ["psql", "-XwqAt", "-v", "ON_ERROR_STOP=1", "-c", sql],  # noqa: S607 -- fixed tool
            env=dict(
                PATH=os.environ["PATH"],
                HOME="/nonexistent",
                LANG="C",
                PGHOSTADDR="127.0.0.1",
                PGHOST=self.destination["tlsHost"],
                PGPORT=str(self.port),
                PGUSER=user,
                PGDATABASE=database,
                PGPASSFILE=str(self.directory / "preparation.pgpass"),
                PGSSLMODE="verify-full",
                PGSSLROOTCERT=str(ca),
                PGGSSENCMODE="disable",
                PGREQUIREAUTH="scram-sha-256",
                PGSSLMINPROTOCOLVERSION="TLSv1.2",
                PGCONNECT_TIMEOUT="8",
                PGOPTIONS="-c default_transaction_read_only=on",
            ),
            capture_output=True,
            timeout=15,
            check=True,
        )
        try:
            output = reply.stdout.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise Refused(
                "Database: restore valid UTF-8 output from the enrolled PostgreSQL client",
                code=Code.DATABASE_OBSERVATION,
            ) from exc
        return output.strip().split("|")

    def verify_empty(self, *, keycloak: bool) -> None:
        sql = (
            "SELECT (SELECT count(*) FROM pg_roles WHERE rolname='perfeng_checkout_keycloak'), "
            "(SELECT count(*) FROM pg_database WHERE datname='keycloak')"
            if keycloak
            else "SELECT count(*) FROM pg_roles WHERE rolname IN ('perfeng_runtime','perfeng_migration')"
        )
        access(
            self.query("postgres", "perfeng", sql)
            == (["0", "0"] if keycloak else ["0"]),
            "Database: reconcile existing or partial database state before first submission",
        )

    def verify_destination(self) -> None:
        expected = [
            str(self.destination[k])
            for k in ("systemIdentifier", "databaseOid", "serverAddress", "tlsPort")
        ]
        access(
            self.query("postgres", "perfeng", _IDENTITY) == expected,
            "Database: reconcile the enrolled PostgreSQL destination",
        )

    def verify_login(self, user: str) -> None:
        keycloak = user == "perfeng_checkout_keycloak"
        db = "keycloak" if keycloak else "perfeng"
        result = self.query(user, db, _LOGIN)
        access(
            len(result) == 9
            and result[:4] == [user, user, db, "t"]
            and result[4] in {"TLSv1.2", "TLSv1.3"}
            and result[5:]
            == ["t", "f" if user == "perfeng_runtime" else "t", "f", "f"],
            "Database: reconcile the original role privileges and TLS login",
        )
        if keycloak:
            access(
                self.query(user, db, _OWNER) == [user, "t", "f", "t", "t"],
                "Database: reconcile Keycloak ownership and schema privileges",
            )

"""Faults that preserve printed commands while removing the wait between them."""

BOUNDARIES = [
    ("compare-project", "preview-root"),
    ("preview-root", "create-root"),
    ("preview-root-sync", "sync-root"),
    ("deliver-postgres-tls", "deliver-postgres-password"),
    ("deliver-seaweedfs", "sync-postgres"),
    ("sync-postgres", "sync-seaweedfs"),
    ("database-roles", "keycloak-database"),
    ("preview-migration", "observe-migration"),
    ("run-status", "verify-original"),
]


def command(operation):
    return f'"$INSTALL_ENV/bin/perfeng-install" {operation} "$CHECKOUT_SESSION"'


def rejoin(book, before, after):
    left, right = command(before), command(after)
    start = book.index(left) + len(left)
    end = book.index(right, start)
    assert book[start:end].startswith("\n```\n")
    assert book[start:end].endswith("```sh\n")
    return book[:start] + "\n" + book[end:]

"""Check retained container, execution and network evidence during offline replay."""

from datetime import UTC, datetime, timedelta
from fractions import Fraction
from ipaddress import ip_address
import re

from handoff.canonical_json import encode


def utc(seconds):
    """Convert epoch seconds only when the signed window can represent them exactly."""
    micros = seconds * 1_000_000
    assert micros.denominator == 1, "capture timestamp exceeds microsecond precision"
    epoch = datetime(1970, 1, 1, tzinfo=UTC)
    return (epoch + timedelta(microseconds=micros.numerator)).isoformat()


def check_pod_execution(pod, template):
    spec = pod.get("spec")
    assert isinstance(spec, dict)
    assert spec.get("hostNetwork", False) is False
    for field in ("initContainers", "ephemeralContainers"):
        assert spec.get(field, []) == []
    containers = spec.get("containers")
    assert isinstance(containers, list) and len(containers) == 1
    container = containers[0]
    assert isinstance(container, dict)
    (approved,) = template["containers"]
    for field in ("name", "image", "command"):
        assert container.get(field) == approved[field]
    assert container.get("args", []) == approved.get("args", []) == []
    assert encode(container.get("volumeMounts")) == encode(approved["volumeMounts"]), (
        "CA mount differs"
    )
    assert encode(spec.get("volumes")) == encode(template["volumes"]), (
        "CA volume differs"
    )


def check_controller(event, mount, proof, live, template):
    response = event["responseObject"]
    pod = proof["pod"]
    projected = {
        key: event[key]
        for key in (
            "apiVersion",
            "kind",
            "auditID",
            "level",
            "stage",
            "verb",
            "requestURI",
            "requestReceivedTimestamp",
            "stageTimestamp",
        )
    }
    projected.update(
        code=event["responseStatus"]["code"],
        username=event["user"]["username"],
        creatorUid=event["user"]["uid"],
        impersonatedUser=event.get("impersonatedUser"),
        responseApiVersion=response["apiVersion"],
        responseKind=response["kind"],
        responseUid=response["metadata"]["uid"],
    )
    assert encode(projected) == encode(pod["createAudit"])
    assert mount["annotations"]["io.kubernetes.cri.sandbox-uid"] == pod["uid"]
    for record in (response, live):
        check_pod_execution(record, template)
        metadata = record["metadata"]
        assert metadata["uid"] == pod["uid"]
        assert metadata["namespace"] == pod["namespace"]
        assert metadata["name"] == response["metadata"]["name"]
        assert encode(metadata["ownerReferences"]) == encode([pod["controller"]])
    assert mount["args"] == ["/usr/local/bin/migrate"]


def check_runtime(directory, mount, pod, proof):
    ca = proof["mountedCa"]
    assert mount.get("digest") == ca["digest"].removeprefix("sha256:"), (
        "CA mount digest differs"
    )
    for field in ("path", "observedAt", "unchangedThrough"):
        assert mount.get(field) == ca[field], f"CA mount {field} differs"
    (container,) = pod["status"]["containerStatuses"]
    assert container["name"] == pod["spec"]["containers"][0]["name"]
    assert container["containerID"] == "containerd://" + mount["container"]
    assert mount["args"] == pod["spec"]["containers"][0]["command"]
    assert (
        mount["annotations"]["io.kubernetes.cri.image-name"]
        == pod["spec"]["containers"][0]["image"]
    )
    check_execution(directory / "exec.txt", mount, ca["containerStartedAt"])
    conn = proof["connection"]
    assert conn["sourceAddress"] == pod["status"]["podIP"]
    check_network(directory / "tcp.txt", mount["link"], conn)


EXEC = re.compile(
    r"\s*(\S+)\s+([1-9][0-9]*)\s+\[[0-9]+\]\s+([0-9]+(?:\.[0-9]{1,9})?):"
    r"\s+sched:sched_process_exec:\s+filename=(\S+)"
    r"(?:\s+pid=([1-9][0-9]*)\s+old_pid=([1-9][0-9]*))?\s*"
)


def check_execution(path, mount, started):
    """Require one unambiguous exec for the measured container process."""
    pid = mount["pid"]
    assert type(pid) is int and pid > 0, "invalid execution PID"
    events = []
    for line in path.read_text().splitlines():
        record = EXEC.fullmatch(line)
        assert record, "unrecognized execution record"
        name, current, seconds, executable, event_pid, old_pid = record.groups()
        assert event_pid is None or event_pid == current, "execution PID differs"
        if str(pid) in (current, old_pid) or executable == "/usr/local/bin/migrate":
            assert current == str(pid) and old_pid in (None, current), (
                "execution PID changed"
            )
            assert name == "migrate" and executable == "/usr/local/bin/migrate", (
                "conflicting execution"
            )
            events.append(Fraction(seconds))
    assert len(events) == 1, "missing or repeated migration execution"
    assert type(mount["time"]) is int and type(mount["monotonic"]) is int, (
        "CA mount clock samples must be integer nanoseconds"
    )
    offset = Fraction(mount["time"] - mount["monotonic"], 10**9)
    assert utc(events[0] + offset) == started, "execution start differs"


PACKET = re.compile(
    r"([0-9]+(?:\.[0-9]+)?) ifindex ([0-9]+) (\S+) "
    r"([0-9a-fA-F:.]+)\.([0-9]+) > ([0-9a-fA-F:.]+)\.([0-9]+): Flags \[([^\]]+)\],.*"
)


def check_network(path, link, conn):
    """Check all database traffic for the Pod before selecting the signed flow."""
    client = conn["sourceAddress"], conn["sourcePort"]
    server = conn["destinationAddress"], conn["destinationPort"]
    events = []
    for line in path.read_text().splitlines():
        packet = PACKET.fullmatch(line)
        assert packet, "unrecognized TCP record"
        seconds, index, address, src, sport, dst, dport, flags = packet.groups()
        assert src == str(ip_address(src)) and dst == str(ip_address(dst))
        source, target = (src, int(sport)), (dst, int(dport))
        interface = int(index) == link["link_index"]
        if not interface and client[0] not in (src, dst):
            continue
        if server[0] not in (src, dst) and server[1] not in (source[1], target[1]):
            continue
        assert interface and address == link["address"], "Pod interface differs"
        assert (source, target) in ((client, server), (server, client)), (
            "competing database connection"
        )
        assert "R" not in flags, "database connection reset"
        if source == client and ("S" in flags or "F" in flags):
            events.append((flags, utc(Fraction(seconds))))
    assert events == [("S", conn["openedAt"]), ("F.", conn["closedAt"])], (
        "ambiguous TCP lifecycle"
    )

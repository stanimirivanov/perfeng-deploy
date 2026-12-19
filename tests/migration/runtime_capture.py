"""Check retained container, execution and network evidence during offline replay."""

from datetime import UTC, datetime
from decimal import Decimal
from ipaddress import ip_address
import re


def utc(seconds):
    return datetime.fromtimestamp(float(seconds), UTC).isoformat()


def check_runtime(directory, mount, pod, proof):
    (container,) = pod["status"]["containerStatuses"]
    assert container["name"] == pod["spec"]["containers"][0]["name"]
    assert container["containerID"] == "containerd://" + mount["container"]
    assert mount["args"] == pod["spec"]["containers"][0]["command"]
    assert (
        mount["annotations"]["io.kubernetes.cri.image-name"]
        == pod["spec"]["containers"][0]["image"]
    )
    check_execution(
        directory / "exec.txt", mount, proof["mountedCa"]["containerStartedAt"]
    )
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
            events.append(Decimal(seconds))
    assert len(events) == 1, "missing or repeated migration execution"
    offset = Decimal(mount["time"] - mount["monotonic"]) / 10**9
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
            events.append((flags, utc(seconds)))
    assert events == [("S", conn["openedAt"]), ("F.", conn["closedAt"])], (
        "ambiguous TCP lifecycle"
    )

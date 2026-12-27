"""Traffic with a known content for the rig (check.py): attacks that have to raise an alert, traffic
that stays just under each threshold, and normal traffic. The thresholds are those of
crates/oxiwatch/rules/examples.rules and combined.rules.
"""

from __future__ import annotations

import sys
from dataclasses import dataclass
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "corpus"))
from gen_rules import ACK, FIN, PSH, RST, SYN, dns, tcp, udp  # noqa: E402

NANO = 1_000_000_000
START = 1_700_300_000 * NANO
# How long oxiwatch, like Zeek, waits after a close or an unanswered SYN before it writes the row of
# a connection: the rule sees the connection only then.
CLOSED = 5.0


@dataclass(frozen=True)
class Alert:
    """An alert that has to come."""

    note: str
    # The host that it is about, and the other one, if the rule names them.
    src: str | None
    dst: str | None
    # The number of the packet after which the attack is over the threshold.
    packet: int
    # What the rule has counted then, and the time of the row that it counted last, in seconds since
    # the start.
    n: int
    ts: float
    # How many seconds of capture time pass after the packet before the row is there.
    wait: float

    def key(self, speed: float = 1) -> tuple[str, str, str, int, float]:
        """What the alert has to say, when the times in the packets were moved together."""
        ts = round(START / NANO + self.ts / speed, 6)
        return (self.note, self.src or "-", self.dst or "-", self.n, ts)


class Scene:
    """Collects packets by their time, and what is true from which packet on."""

    def __init__(self, net: str = "10.0.0") -> None:
        self.net = net
        self.port = 20_000
        self.packets: list[tuple[float, bytes]] = []
        self.marks: list[tuple[str, str | None, str | None, int, int, float, float]] = []

    def host(self, last: int) -> str:
        return f"{self.net}.{last}"

    def add(self, at: float, frame: bytes) -> int:
        self.packets.append((at, frame))
        return len(self.packets) - 1

    def alert(
        self,
        note: str,
        src: str | None,
        dst: str | None,
        n: int,
        row: tuple[float, int],
        wait: float = CLOSED,
    ) -> None:
        """An alert that has to come with this row, when the rule has counted `n`. A row is given by
        its time and the number of its last packet, as the functions below return it."""
        self.marks.append((note, src, dst, row[1], n, row[0], wait))

    def next_port(self) -> int:
        self.port += 1
        return self.port

    def rejected(self, at: float, src: str, dst: str, port: int) -> tuple[float, int]:
        """A connection that is refused."""
        own = self.next_port()
        self.add(at, tcp(src, own, dst, port, 100, 0, SYN))
        return at, self.add(at + 0.0005, tcp(dst, port, src, own, 0, 101, RST | ACK))

    def unanswered(self, at: float, src: str, dst: str, port: int) -> tuple[float, int]:
        return at, self.add(at, tcp(src, self.next_port(), dst, port, 100, 0, SYN))

    def session(
        self, at: float, src: str, dst: str, port: int, talk: list[tuple[bytes, bytes]]
    ) -> tuple[float, int]:
        """A whole connection with questions and answers, closed by both."""
        own, c, s = self.next_port(), 101, 501
        step = iter(range(10_000))

        def send(up: bool, flags: int, data: bytes = b"") -> int:
            ends = (src, own, dst, port, c, s) if up else (dst, port, src, own, s, c)
            return self.add(at + next(step) * 0.0002, tcp(*ends, flags, data))

        self.add(at + next(step) * 0.0002, tcp(src, own, dst, port, 100, 0, SYN))
        self.add(at + next(step) * 0.0002, tcp(dst, port, src, own, 500, 101, SYN | ACK))
        send(True, ACK)
        for question, answer in talk:
            send(True, PSH | ACK, question)
            c += len(question)
            send(False, PSH | ACK, answer)
            s += len(answer)
        send(True, FIN | ACK)
        c += 1
        send(False, FIN | ACK)
        s += 1
        return at, send(True, ACK)

    def lookup(self, at: float, src: str, name: str, exists: bool) -> tuple[float, int]:
        """A DNS question and its answer: no such name, or a name without an address."""
        own, number = self.next_port(), self.port & 0xFFFF
        server = "10.250.0.53"
        answer = bytearray(dns(number, name, True))
        if exists:
            answer[3] = 0x80
        self.add(at, udp(src, own, server, 53, dns(number, name, False)))
        return at, self.add(at + 0.001, udp(server, 53, src, own, bytes(answer)))

    def finish(self) -> tuple[list[tuple[int, bytes, int]], list[Alert]]:
        """The packets by their times, and the alerts with the packets' numbers in that order."""
        order = sorted(range(len(self.packets)), key=lambda n: self.packets[n][0])
        place = {n: at for at, n in enumerate(order)}
        packets = []
        for n in order:
            at, frame = self.packets[n]
            packets.append((START + round(at * NANO), frame, len(frame)))
        alerts = [Alert(a, b, c, place[n], *rest) for a, b, c, n, *rest in self.marks]
        return packets, alerts


def http(method_path: str, status: str, body: bytes = b"ok") -> tuple[bytes, bytes]:
    request = f"GET {method_path} HTTP/1.1\r\nHost: shop.example\r\n\r\n".encode()
    head = f"HTTP/1.1 {status}\r\nContent-Length: {len(body)}\r\n\r\n".encode()
    return request, head + body


SSH = [(b"SSH-2.0-client\r\n", b"SSH-2.0-server\r\n")]


def attacks(net: str = "10.0.0", tail: float = 8.0) -> Scene:
    """14 seconds with twelve alerts, then `tail` seconds of normal traffic only."""
    s = Scene(net)
    web, target, victim, ssh = (f"10.250.0.{n}" for n in (80, 10, 20, 22))
    # Three kinds of alerts about one host, so a fourth one about the three.
    bad = s.host(66)
    names = [s.lookup(1 + i * 0.05, bad, f"n{i}.example", False) for i in range(25)]
    s.alert("DNS::NXDOMAIN_Storm", bad, None, 21, names[20], 0)
    ports = [s.rejected(3 + i * 0.05, bad, target, 1 + i) for i in range(60)]
    s.alert("Conn::Many_Rejected", bad, None, 21, ports[20])
    s.alert("Scan::Port_Scan", bad, None, 51, ports[50])
    s.alert("Multi::Several_Alerts", bad, None, 3, ports[50])
    # One port on many hosts.
    worm = s.host(67)
    hosts = [s.unanswered(4 + i * 0.1, worm, f"10.251.0.{1 + i}", 445) for i in range(30)]
    s.alert("Scan::Address_Scan", worm, None, 26, hosts[25])
    # Many sources, one server.
    flood = [s.unanswered(6 + i * 0.02, s.host(100 + i), victim, 443) for i in range(110)]
    s.alert("Flood::S0_Storm", None, victim, 101, flood[100])
    # Sessions, requests and names in number.
    guess = s.host(68)
    logins = [s.session(2 + i * 0.3, guess, ssh, 22, SSH) for i in range(25)]
    s.alert("SSH::Many_Connections", guess, ssh, 21, logins[20])
    crawler = s.host(69)
    missing = [
        s.session(5 + i * 0.1, crawler, web, 80, [http(f"/no/{i}", "404 Not Found")])
        for i in range(40)
    ]
    s.alert("HTTP::Many_Not_Found", crawler, None, 31, http_row(missing[30], 0, 1), 0)
    # The 51st reply crosses the threshold while four more requests are still to come.
    inject = [http(f"/item?id={i}'%20or%201=1", "200 OK") for i in range(55)]
    thief = s.host(70)
    requests = s.session(9, thief, web, 80, inject)
    s.alert("HTTP::SQL_Injection_Attacker", thief, None, 51, http_row(requests, 50, len(inject)), 0)
    tunnel = s.host(71)
    long = [s.lookup(7 + i * 0.1, tunnel, f"{i:03}{'x' * 58}.t.example", True) for i in range(55)]
    s.alert("DNS::Many_Long_Names", tunnel, None, 51, long[50], 0)
    # Two kinds of alerts about one host are not yet several.
    leak = s.host(72)
    both = [s.lookup(7.03 + i * 0.1, leak, f"{i:03}{'z' * 58}.t.example", False) for i in range(55)]
    s.alert("DNS::NXDOMAIN_Storm", leak, None, 21, both[20], 0)
    s.alert("DNS::Many_Long_Names", leak, None, 51, both[50], 0)
    decoys(s)
    normal(s, 14 + tail)
    return s


def http_row(session: tuple[float, int], before: int, total: int) -> tuple[float, int]:
    """The row is timestamped at the request but becomes available on its reply."""
    at, last = session
    # Scene.session adds three closing packets after the final reply and two per exchange.
    reply = last - 3 - 2 * (total - before - 1)
    return at + (3 + 2 * before) * 0.0002, reply


def decoys(s: Scene) -> None:
    """Each as much as its rule allows, and not one more. (The one for `Multi::Several_Alerts` is in
    `attacks`.)"""
    web, quiet, ssh = "10.250.0.80", "10.250.0.11", "10.250.0.22"
    for i in range(50):
        s.unanswered(1 + i * 0.1, s.host(80), quiet, 1 + i)
    for i in range(60):
        s.lookup(1.02 + i * 0.1, s.host(81), f"n{i % 20}.example", False)
    for i in range(20):
        s.session(1.5 + i * 0.2, s.host(82), ssh, 22, SSH)
        s.rejected(2.5 + i * 0.2, s.host(83), quiet, 8000 + i)
    for i in range(30):
        s.session(3.03 + i * 0.1, s.host(84), web, 80, [http(f"/old/{i}", "404 Not Found")])
    for i in range(25):
        s.unanswered(2 + i * 0.2, s.host(85), f"10.251.0.{1 + i}", 139)
    for i in range(100):
        s.unanswered(9 + i * 0.02, s.host(100 + i), "10.250.0.12", 443)
    for i in range(50):
        s.lookup(3.04 + i * 0.1, s.host(86), f"{i:03}{'y' * 58}.t.example", True)
    s.session(
        8, s.host(87), web, 80, [http(f"/item?id={i}'%20or%201=1", "200 OK") for i in range(50)]
    )


def normal(s: Scene, until: float) -> None:
    """Pages and names of ten clients, ten times a second."""
    for i in range(int(until * 10)):
        client = s.host(1 + i % 10)
        s.lookup(i * 0.1 + 0.01, client, "shop.example", True)
        s.session(i * 0.1 + 0.02, client, "10.250.0.80", 80, [http(f"/page/{i}", "200 OK")])


def slow_scan() -> Scene:
    """60 ports, one every 3 seconds: no scan within a minute, unless it is played faster."""
    s = Scene()
    ports = [s.unanswered(i * 3.0, s.host(90), "10.250.0.10", 1 + i) for i in range(60)]
    s.alert("Scan::Port_Scan", s.host(90), None, 51, ports[50])
    normal(s, 188)
    return s

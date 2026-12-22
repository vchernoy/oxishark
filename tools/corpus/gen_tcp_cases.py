#!/usr/bin/env python3
"""Small hand-shaped TCP conversations, one case per stream, for TCP sequence analysis and HTTP
reassembly details that tshark handles in a specific way (each case is named in `CASES`).

The captures are deterministic (no random numbers) and small enough to commit:
`corpus/tcp_cases/tcp_cases.pcap`. They are compared with tshark in the flows and reasm modes
(`python3 tools/oracle/run_all.py compare tcp_cases --mode reasm --min 100`).

Usage: gen_tcp_cases.py <outdir>
"""

import os
import sys

from scapy.all import IP, TCP, Ether, Raw
from scapy.utils import PcapWriter

CLIENT_MAC = "02:00:00:00:00:01"
SERVER_MAC = "02:00:00:00:00:02"
GET = b"GET /a HTTP/1.1\r\nHost: x\r\n\r\n"
RESP = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello"
CLOSE_HEAD = b"HTTP/1.1 302 Moved Temporarily\r\nLocation: http://x/b\r\nConnection: close\r\n\r\n"
CLOSE_BODY = b"HTTP/1.0 200 OK\r\nConnection: close\r\n\r\nbody until the end"


class Conv:
    """One TCP conversation between a client and a server on port 80, packets in order."""

    def __init__(self, out, n, t):
        self.out, self.t = out, t
        self.c, self.s = f"10.7.{n}.1", f"10.7.{n}.2"
        self.cp, self.sp = 40000 + n, 80
        self.cseq, self.sseq = 1000, 5000  # next sequence numbers (the SYN takes one)

    def send(self, from_client, seq, ack, flags, data=b""):
        a, b = (self.c, self.s) if from_client else (self.s, self.c)
        pa, pb = (self.cp, self.sp) if from_client else (self.sp, self.cp)
        eth = Ether(
            src=CLIENT_MAC if from_client else SERVER_MAC,
            dst=SERVER_MAC if from_client else CLIENT_MAC,
        )
        p = (
            eth
            / IP(src=a, dst=b, id=0)
            / TCP(sport=pa, dport=pb, seq=seq, ack=ack, flags=flags, window=4096)
            / Raw(data)
        )
        p.time = self.t
        self.t += 0.001
        self.out.write(p)

    def handshake(self):
        self.send(True, self.cseq, 0, "S")
        self.send(False, self.sseq, self.cseq + 1, "SA")
        self.send(True, self.cseq + 1, self.sseq + 1, "A")
        self.cseq += 1
        self.sseq += 1

    def request(self, data=GET):
        self.send(True, self.cseq, self.sseq, "PA", data)
        self.cseq += len(data)

    def response(self, data, flags="PA", at=None):
        """The server sends `data` (at `at` bytes from the start of its stream if given)."""
        seq = self.sseq if at is None else at
        self.send(False, seq, self.cseq, flags, data)
        if at is None:
            self.sseq += len(data) + (1 if "F" in flags else 0)

    def ack(self, from_client=True):
        if from_client:
            self.send(True, self.cseq, self.sseq, "A")
        else:
            self.send(False, self.sseq, self.cseq, "A")


def spurious_one_segment(c):
    """A complete response sent again after the client acknowledged it (#349)."""
    c.handshake()
    c.request()
    start = c.sseq
    c.response(RESP)
    c.ack()
    c.response(RESP, at=start)


def retransmitted_then_spurious(c):
    """A response sent again before and again after its ACK."""
    c.handshake()
    c.request()
    start = c.sseq
    c.response(RESP)
    c.response(RESP, at=start)
    c.ack()
    c.response(RESP, at=start)


def spurious_two_segments(c):
    """A response in two segments; the second one comes again after the ACK."""
    c.handshake()
    c.request()
    start = c.sseq
    head, body = RESP[:30], RESP[30:]
    c.response(head)
    c.response(body)
    c.ack()
    c.response(body, at=start + len(head))


def spurious_request(c):
    """A request sent again after its ACK."""
    c.handshake()
    start = c.cseq
    c.request()
    c.send(False, c.sseq, c.cseq, "A")
    c.send(True, start, c.sseq, "PA", GET)


def fin_headers_only(c):
    """A response without a length whose headers and the FIN share a segment (#349)."""
    c.handshake()
    c.request()
    c.response(CLOSE_HEAD, flags="FPA")
    c.ack()


def fin_with_body(c):
    """A response without a length: headers, body and FIN in one segment."""
    c.handshake()
    c.request()
    c.response(CLOSE_BODY, flags="FPA")
    c.ack()


def fin_on_second_segment(c):
    """A response without a length in two segments, the FIN on the second one."""
    c.handshake()
    c.request()
    c.response(CLOSE_BODY[:30])
    c.response(CLOSE_BODY[30:], flags="FPA")
    c.ack()


def fin_in_empty_segment(c):
    """A response without a length, then a segment with only a FIN."""
    c.handshake()
    c.request()
    c.response(CLOSE_BODY)
    c.response(b"", flags="FA")
    c.ack()


def fin_after_headers_only(c):
    """Headers of a response without a length, the FIN in a later empty segment."""
    c.handshake()
    c.request()
    c.response(CLOSE_HEAD)
    c.response(b"", flags="FA")
    c.ack()


def _big_response(n_segments, size=100):
    """A response with a Content-Length and `n_segments` segments of `size` bytes."""
    total = n_segments * size
    head = b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n"
    length = total - len(head % 0) - 2  # the number has three digits
    head = head % length
    data = head + b"x" * (total - len(head))
    return [data[i * size : (i + 1) * size] for i in range(n_segments)]


def _segments(c, segs, resend, ack_after):
    """Sends `segs`; `resend` (index) is sent again after the segment `ack_after`; the client
    acknowledges what it got right after `ack_after` when `acked`."""
    c.handshake()
    c.request()
    starts = []
    for k, data in enumerate(segs):
        starts.append(c.sseq)
        c.response(data)
        if k == ack_after[0]:
            if ack_after[1]:
                c.ack()
            c.response(segs[resend], at=starts[resend])


def repeat_of_first_after_ack(c):
    """A message in five segments; the first is sent again after it was acknowledged (spurious):
    it is not one of the segments of the message."""
    _segments(c, _big_response(5), 0, (1, True))


def repeat_before_ack(c):
    """The same, the repeat of the second segment comes before any ACK (a plain retransmission)."""
    _segments(c, _big_response(5), 1, (1, False))


def repeat_of_old_segment_after_ack(c):
    """The repeat is of the second segment, sent after the ACK of the first four of seven."""
    _segments(c, _big_response(7), 1, (3, True))


def repeat_of_old_segment_before_ack(c):
    """The same without the ACK: a plain retransmission of an older segment."""
    _segments(c, _big_response(7), 1, (3, False))


HEAD_REQ = b"HEAD /a HTTP/1.1\r\nHost: x\r\n\r\n"
BODYLESS = b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\n"


def _requests_then_responses(c, steps):
    """`steps`: "H" a HEAD request, "G" a GET request, "r" a response whose headers promise a
    body of ten bytes that never comes, "a" an ACK from the client."""
    c.handshake()
    for step in steps:
        if step == "H":
            c.request(HEAD_REQ)
        elif step == "G":
            c.request()
        elif step == "r":
            c.response(BODYLESS)
        else:
            c.ack()


def head_answers_two_responses(c):
    """After one HEAD request the next two responses have no body, a third is read with one."""
    _requests_then_responses(c, "Hrrrrr")


def head_then_get(c):
    """A newer GET request ends the HEAD state."""
    _requests_then_responses(c, "HrGrrr")


def head_twice(c):
    """Two HEAD requests in a row still make two bodyless responses, not four."""
    _requests_then_responses(c, "HHrrrr")


def head_again_after_two(c):
    """A second HEAD request after the two responses starts the count again."""
    _requests_then_responses(c, "HrrHrrr")


def head_with_acks(c):
    """ACKs between the responses do not count."""
    _requests_then_responses(c, "Hrararr")


CASES = [
    spurious_one_segment,
    retransmitted_then_spurious,
    spurious_two_segments,
    spurious_request,
    fin_headers_only,
    fin_with_body,
    fin_on_second_segment,
    fin_in_empty_segment,
    fin_after_headers_only,
    head_answers_two_responses,
    head_then_get,
    head_twice,
    head_again_after_two,
    head_with_acks,
    repeat_of_first_after_ack,
    repeat_before_ack,
    repeat_of_old_segment_after_ack,
    repeat_of_old_segment_before_ack,
]


def generate(outdir):
    os.makedirs(outdir, exist_ok=True)
    path = f"{outdir}/tcp_cases.pcap"
    out = PcapWriter(path, linktype=1)
    t = 1_700_000_000.0
    for n, case in enumerate(CASES):
        conv = Conv(out, n + 1, t)
        case(conv)
        t = conv.t + 1.0
    out.close()
    return path


if __name__ == "__main__":
    print(generate(sys.argv[1]))

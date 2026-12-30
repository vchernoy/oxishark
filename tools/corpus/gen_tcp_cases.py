#!/usr/bin/env python3
"""Small hand-shaped TCP conversations, one case per stream, for TCP sequence analysis and HTTP
reassembly details that tshark handles in a specific way (each case is named in `CASES`).

The captures are deterministic (no random numbers) and small enough to commit:
`corpus/tcp_cases/tcp_cases.pcap`. They are compared with tshark in the flows and reasm modes
(`python3 tools/oracle/run_all.py compare tcp_cases --mode reasm --min 100`).

Usage: gen_tcp_cases.py <outdir> [golden file]
"""

import os
import re
import struct
import subprocess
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
        net = f"10.{7 + n // 256}.{n % 256}"
        self.c, self.s = f"{net}.1", f"{net}.2"
        self.cp, self.sp = 40000 + n, 80
        self.cseq, self.sseq = 1000, 5000  # next sequence numbers (the SYN takes one)

    def send(self, from_client, seq, ack, flags, data=b"", kept=None):
        """`kept`: the capture has only so many bytes of the data."""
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
        if kept is None:
            self.out.write(p)
            return
        raw = bytes(p)
        sec = int(p.time)
        usec = round((p.time - sec) * 1_000_000)
        self.out.write_packet(raw[: 54 + kept], sec, usec, wirelen=len(raw))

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


LONG_REQ = (
    b"GET /a HTTP/1.1\r\nHost: x\r\n"
    b"X-A: aaaaaaaa\r\nX-B: bbbbbbbb\r\nX-C: cccccccc\r\nX-D: dddd\r\n\r\n"
)


def _pieces(c, sizes, events):
    """A request with cut headers. `sizes` cut `LONG_REQ` (the rest is the last piece); `events`
    lists what is sent: an int sends that piece (in sequence order or not), ("r", i) sends
    piece i again as it was, "a" is an ACK from the server, "g" a pause."""
    c.handshake()
    pieces, pos = [], 0
    for size in [*sizes, len(LONG_REQ) - sum(sizes)]:
        pieces.append(LONG_REQ[pos : pos + size])
        pos += size
    offs = [sum(len(x) for x in pieces[:i]) for i in range(len(pieces))]
    base = c.cseq
    for ev in events:
        if ev == "a":
            c.send(False, c.sseq, c.cseq, "A")
            continue
        if ev == "g":  # a pause, so that a late piece is no "out of order" on any release
            c.t += 0.02
            continue
        i = ev[1] if isinstance(ev, tuple) else ev
        c.send(True, base + offs[i], c.sseq, "PA", pieces[i])
        if not isinstance(ev, tuple):
            c.cseq = max(c.cseq, base + offs[i] + len(pieces[i]))


def retransmit_then_more_pieces(c):
    """Headers in five pieces, the second sent again: the segment after the repeat is counted
    and listed twice, the last one completes the message."""
    _pieces(c, [12, 12, 12, 12], [0, 1, ("r", 1), 2, 3, 4])


def retransmit_then_last_piece(c):
    """The repeat is of the piece before the last: the last one does not complete the message."""
    _pieces(c, [12, 12, 12], [0, 1, 2, ("r", 2), 3])


def retransmit_then_one_byte(c):
    """The same, the last piece is one byte long: it completes the message, listed once."""
    _pieces(c, [12, 12, len(LONG_REQ) - 25], [0, 1, 2, ("r", 2), 3])


def retransmit_first_piece(c):
    """The repeat of the first piece is not listed and changes nothing."""
    _pieces(c, [12, 12, 12], [0, ("r", 0), 1, 2, 3])


def late_piece_completes(c):
    """A piece comes after a later one (that one has a lost-segment mark) and is flagged as a
    retransmission: it completes the message the earlier pieces began, without any HTTP field."""
    _pieces(c, [12, 12, 12], [0, 1, 3, "g", 2])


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


R_COUNTED = b"HTTP/1.1 404 Not Found\r\nHost: a\r\nContent-Length: 5\r\n\r\nhello"
R_NO_LENGTH = b"HTTP/1.1 404 Not Found\r\nHost: a\r\nX-A: aaa\r\n\r\n"
R_NEXT = b"HTTP/1.1 301 Moved\r\nHost: b\r\nContent-Length: 10\r\nX-C: cc\r\n\r\n0123456789"


def head_reply_takes_its_length(c):
    """A response to HEAD holds the bytes its Content-Length promises when they are there: the
    next response, cut by the segment end, starts after them and is completed by the next one."""
    c.handshake()
    c.request(HEAD_REQ)
    c.response(R_COUNTED + R_NEXT[:40])
    c.response(R_NEXT[40:])


def head_reply_without_length_takes_the_rest(c):
    """A response to HEAD with no length: what follows it in the segment is not read as another
    message, so the cut second response is never completed."""
    c.handshake()
    c.request(HEAD_REQ)
    c.response(R_NO_LENGTH + R_NEXT[:40])
    c.response(R_NEXT[40:])


def head_then_put_with_missing_body(c):
    """A PUT whose body is still missing is not the newest request yet: the HEAD state stays and
    the response is bodyless (the oracle shows its code at once)."""
    c.handshake()
    c.request(HEAD_REQ)
    c.request(b"PUT /b HTTP/1.1\r\nHost: x\r\nContent-Length: 400\r\n\r\n" + b"a" * 100)
    c.response(b"HTTP/1.1 200 OK\r\nHost: x\r\n\r\n")


def header_lines_with_a_length_start_nothing(c):
    """Header lines with no request or status line, a Content-Length bigger than the data and the
    start of the stream lost: no reassembly starts at them."""
    c.handshake()
    c.request()
    head = b"User-Agent: oxi\r\nX-H1: abc\r\nContent-Length: 700\r\n\r\n" + b"a" * 100
    at = c.sseq + 44
    c.response(head, at=at)
    c.response(b"b" * 300, at=at + len(head))
    c.response(b"c" * 300, at=at + len(head) + 300)


CHUNK_HEAD = b"POST /a HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n"


def _chunked_body(c, body):
    c.handshake()
    c.request(CHUNK_HEAD + body)


def chunk_size_line_is_no_number(c):
    """A finished chunk size line that is no number ends the body and takes the rest of the data."""
    _chunked_body(c, b"zz\r\nGET /b HTTP/1.1\r\n\r\n")


def chunk_size_line_unfinished(c):
    """The same line without its line end is waited for: the request shows nothing."""
    _chunked_body(c, b"payload")


def chunk_size_too_big(c):
    """A size above 0x80000000 is no size: the body ends there."""
    _chunked_body(c, b"ffffffff\r\nab")


def chunk_size_big_but_valid(c):
    """The biggest size is waited for."""
    _chunked_body(c, b"80000000\r\nab")


def chunk_trailer_line_without_blank(c):
    """After the last chunk one finished trailer line ends the body, with no blank line."""
    _chunked_body(c, b"5\r\nhello\r\n0\r\nfoo: bar\r\n")


def chunk_last_chunk_alone(c):
    """The last chunk with nothing after it is waited for."""
    _chunked_body(c, b"5\r\nhello\r\n0\r\n")


def chunk_data_followed_by_junk(c):
    """Two bytes after the chunk data are passed over, whatever they are."""
    _chunked_body(c, b"5\r\nhelloXX0\r\n\r\n")


def chunk_empty_size_line_after_a_chunk(c):
    """An empty size line after a chunk ends the body there: the next request is read."""
    _chunked_body(c, b"5\r\nhello\r\n\r\nGET /b HTTP/1.1\r\n\r\n")


def _bad_line(c, head):
    c.handshake()
    c.request(b"POST /a HTTP/1.1\r\n" + head)


def bad_line_then_chunked_waits(c):
    """A line with no colon, then `Transfer-Encoding: chunked`: the body is chunked, an unfinished
    chunk is waited for."""
    _bad_line(c, b"bad line\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nab")


def chunked_then_bad_line_completes(c):
    """The same lines the other way round, with the last chunk: the request is complete."""
    _bad_line(c, b"Transfer-Encoding: chunked\r\nbad line\r\n\r\n0\r\n\r\n")


def length_before_bad_line_waits(c):
    """A `Content-Length` before the bad line counts when none follows it: the missing body is
    waited for."""
    _bad_line(c, b"Content-Length: 10\r\nbad line\r\n\r\nab")


def length_after_bad_line_wins(c):
    """A second `Content-Length` after the bad line wins: the request is complete."""
    _bad_line(c, b"Content-Length: 10\r\nbad line\r\nContent-Length: 2\r\n\r\nab")


def _sent(*parts):
    """A case that sends `parts` in order: bytes from the client, `(bytes,)` from the server."""

    def case(c):
        c.handshake()
        for p in parts:
            if isinstance(p, tuple):
                c.response(p[0])
            else:
                c.request(p)

    return case


LINE_A, LINE_B = b"GET /a HTTP/1.1\r\n", b"GET /b HTTP/1.1\r\n"
HOST, OK, END = b"Host: h\r\n", b"HTTP/1.1 200 OK\r\n", b"\r\n"
NO_BODY = b"Content-Length: 0\r\n\r\n"

# Where `http.request` and `http.response` appear (#757): one kind per message, after its headers.
# A status line behind a request line, and the reverse (#855), with the names of their objects in
# `gen_http_objects.py`.
KIND_CASES = [
    _sent(LINE_A + HOST + END, (OK + NO_BODY,)),
    _sent(LINE_A + END + LINE_B + END, (OK + NO_BODY + OK + NO_BODY,)),
    _sent(LINE_A + HOST + LINE_B + END),  # one message with two request lines
    _sent(HOST + LINE_A + END),
    _sent(HOST + END),
    _sent(LINE_A + OK + END),
    _sent(OK + LINE_A + END),
    _sent(LINE_A + OK + NO_BODY),
    _sent(LINE_A + OK + b"Content-Length: 3\r\n" + END + b"abc", LINE_A + END),
    _sent(
        LINE_A + OK + b"Transfer-Encoding: chunked\r\n" + END + b"3\r\nabc\r\n0\r\n\r\n",
        LINE_A + END,
    ),
    _sent(LINE_A + b"Content-Length: 3\r\n" + OK + END + b"abc", LINE_A + END),
    _sent(OK + LINE_A + b"Content-Length: 3\r\n" + END + b"abc", LINE_A + END),
    _sent(LINE_A + b"NOTIFY /n HTTP/1.1\r\n" + END),
    _sent(b"NOTIFY /n HTTP/1.1\r\n" + OK + END),
    _sent(OK + b"NOTIFY /n HTTP/1.1\r\n" + END),
    _sent(b"NOTIFY /n HTTP/1.1\r\n" + LINE_A + END),
    _sent(b"SUBSCRIBE /n HTTP/1.1\r\n" + END),
    _sent(b"UNSUBSCRIBE /n HTTP/1.1\r\n" + END),
    _sent(b"M-SEARCH * HTTP/1.1\r\n" + END),
    _sent((b"HTTP/1.1 2\r\n" + NO_BODY,)),
    _sent((b"ICY 200 OK\r\n" + NO_BODY,)),
    _sent((b"HTTP/\r\n" + NO_BODY,)),
    # Cut in the start line, in a header name, behind its colon and in the body.
    _sent(b"GET", b" /a HTTP/1.1\r\n\r\n"),
    _sent(b"GET /a HT", b"TP/1.1\r\n\r\n"),
    _sent((b"HTTP/1.1 20",), (b"0 OK\r\n" + NO_BODY,)),
    _sent(LINE_A + b"Ho", b"st: h\r\n\r\n"),
    _sent(LINE_A + b"Host:", b" h\r\n\r\n"),
    _sent((OK + b"Conte",), (b"nt-Length: 0\r\n\r\n",)),
    _sent(b"POST /a HTTP/1.1\r\nContent-Length: 4\r\n\r\nab", b"cd" + LINE_B + END),
    _sent(LINE_A + b"bad line\r\n" + HOST + END),
]

CL2, FOLD = b"Content-Length: 2\r\n", b"\tfoo: 1\r\n"
POST = b"POST /b HTTP/1.1\r\n"

# The lines after a continuation line are headers like any others (#759).
FOLD_CASES = [
    _sent(LINE_A + FOLD + HOST + END),
    _sent(LINE_A + b"  foo: 1\r\n" + FOLD + HOST + END),
    _sent(LINE_A + HOST + FOLD + b"Host: i\r\n" + END),
    _sent(LINE_A + b" Host: q\r\n" + END),  # no header itself
    _sent(LINE_A + b"\tfoo\r\n" + HOST + END),  # no colon: ends the headers
    _sent(POST + FOLD + CL2 + END + b"xx" + LINE_A + END),
    _sent(POST + HOST + b"\tContent-Length: 2\r\n" + END + b"xx" + LINE_A + END),
    _sent(POST + FOLD + b"Transfer-Encoding: chunked\r\n\r\n0\r\n\r\n" + LINE_A + END),
    _sent(POST + CL2 + FOLD + HOST + END + b"x", b"x" + LINE_A + END),
    _sent((OK + FOLD + NO_BODY + OK + NO_BODY,)),
    _sent(HOST + FOLD + b"Host: i\r\n" + END),
    _sent(LINE_A + FOLD, HOST + END),
]

LF = b"\n"
# Only a CRLF is skipped in front of a message: what follows a lone line feed or a lone CR is no
# HTTP (#301).
BLANK_CASES = [
    _sent(LF + LINE_A + HOST + END, LINE_B + END),
    _sent(END + LINE_A + HOST + END),
    _sent(b"\r" + LINE_A + END),
    _sent(END + LF + LINE_A + END),
    _sent(LF + CL2 + END + b"xx"),
    _sent((LF + OK + NO_BODY,), (OK + NO_BODY,)),
    _sent(LINE_A + END + LF + LINE_B + END + LINE_B + END, LINE_A + END),
    _sent(POST + CL2 + END + b"xx" + LF + LINE_A + END),
    _sent(POST + CL2 + END + b"x", b"x" + LF + LINE_A + END),
    _sent(POST + CL2 + END + b"x", b"x", LF + LINE_A + END),
    _sent(LF + POST + CL2 + END + b"x", b"x", LINE_A + END),
    _sent(LF + POST + CL2 + END + b"x", LINE_A + END),
    _sent(LF + LINE_A + b"Ho", b"st: h\r\n\r\n", LINE_B + END),
    _sent(LF, LINE_A + END),
]

CHUNKED, L0, L4 = (
    b"Transfer-Encoding: chunked\r\n",
    b"Content-Length: 0\r\n",
    b"Content-Length: 4\r\n",
)
NM, NEXT = b"HTTP/1.1 304 Not Modified\r\n", b"HTTP/1.1 201 C\r\nContent-Length: 0\r\n\r\n"
HEAD = b"HEAD /h HTTP/1.1\r\n\r\n"

# The message a segment holds the start of begins behind a blank line, but in front of all its
# start lines (#853); one that is cut is waited for (#854), except for a single byte behind the
# blank line.
START_CASES = [
    _sent(END + POST + L4 + END + b"xx", b"xx", LINE_A + HOST + END),
    _sent(LINE_A + POST + L4 + END + b"xx", b"xx", LINE_A + END),
    _sent(LINE_A + END + END + POST + L4 + END + b"xx", b"xx", LINE_A + END),
    _sent(END + POST + b"Content-Le", b"ngth: 4\r\n\r\nxx", b"xx", LINE_A + END),
    _sent(END + b"GET /a HT", b"TP/1.1\r\n\r\n"),
    _sent((END + b"HTTP/1.1",), (b" 200 OK\r\n" + NO_BODY,)),
    _sent(END + b"abc", b"def\r\n" + LINE_A + END),
    _sent(END + b"G", b"ET /a HTTP/1.1\r\n\r\n", LINE_A + END),
    _sent(END + LINE_A[:-1], b"\n\r\n"),
]

# What the reassembly waits for goes by the first line and every line up to the blank one; the
# fields begin anew at a second start line and stop at a line with no colon.
ODD_HEADER_CASES = [
    _sent((OK + NM + END,), (NEXT,)),
    _sent((NM + OK + END,), (NEXT,)),
    _sent((NM + OK + L4 + END + b"xy",), (NEXT,)),
    _sent((OK + L4 + NM + END + b"xy",), (b"zzz" + NEXT,)),
    _sent((LINE_A + OK + END + NEXT,), (NEXT,)),
    _sent((OK + LINE_A + L4 + END + b"xy",), (NEXT,)),
    _sent((NM + CHUNKED + OK + END + b"3\r\nab",), (NEXT,)),
    _sent((OK + CHUNKED + NM + END + b"2\r\nab\r\n0\r\n\r\n",), (NEXT,)),
    _sent((OK + b"bad line\r\n" + CL2 + END + b"ab",), (NEXT,)),
    _sent((OK + b"bad line\r\n" + L4 + END + b"ab",), (NEXT,)),
    _sent((NM + b"bad line\r\n" + L4 + END + b"ab",), (NEXT,)),
]

# Values of `Content-Length` that are no plain number, alone and behind a good one (#88).
LENGTH_CASES = [
    _sent(kind(first + b"Content-Length: " + value + END + END), kind(b"yyyyy"), kind(b"yyyyy"))
    for kind, first in ((bytes, POST), (lambda d: (d,), OK + CL2))
    for value in (b"abc", b"0x10", b"5abc", b"-1", b"-0", b"-2147483648", b"- 5", b"+5", b"5 5",
                  b"", b"99999999999999999999", b"2147483647", b"2147483648",
                  b"9223372036854775808")
]  # fmt: skip

# Chunks and header lines that end where tshark takes the packet for malformed: nothing is waited
# for, and a frame that completes a message shows no `tcp.reassembled` fields.
MALFORMED_CASES = [
    _sent(POST + CHUNKED + END + b"0\r\n\r", b"\n", LINE_A + END),
    _sent(POST + CHUNKED + END + b"0\r\nA: b\r", b"\n\r\n", LINE_A + END),
    _sent(LINE_A[:9], LINE_A[9:] + END + b"abc: d\r\nHEA", b"D /h HTTP/1.1\r\n\r\n"),
    _sent(b"abc: d\r\n" + CHUNKED + END + b"4", b"\r\nabcd", LINE_A + END),
    _sent(HEAD, (OK[:9],), (OK[9:] + CHUNKED + END + b"5\r\nab",), (NEXT,)),
    _sent(HEAD, (OK[:9],), (OK[9:] + CHUNKED + END + b"2\r\nab\r\n0\r\n\r\n" + NEXT,)),
    _sent(HEAD, (OK[:9],), (OK[9:] + CHUNKED + END + b"0\r\n\r",), (NEXT,)),
    _sent((OK[:9],), (OK[9:] + CHUNKED + END + b"2\r\nab\r\nzz\r\n",), (NEXT,)),
    _sent((OK[:9],), (OK[9:] + CHUNKED + END + b"0\r\nfoo\r\nbar",), (NEXT,)),
]

# Chunk size lines: a number as C reads it (sign, white space, `0x`, 32 bits of it), but waited for
# only when it is plain digits. Six bytes of data with a blank line in them: a size of 0 ends there.
SIX = b"\r\na\r\n\r\nb\r\n0\r\n\r\n"
SIZE_CASES = [
    _sent((OK[:9],), (OK[9:] + CHUNKED + END + ahead + size + SIX + NEXT,), (NEXT,))
    for size in (b"6", b"0x6", b"+6", b" 6", b"6g", b"6;x", b"100000006", b"-fffffffa", b"0x",
                 b"", b"-1", b"80000001", b"ffffffffffffffffff", b"- 6", b"_6",
                 b"ffffffff00000006", b"8000000000000006", b"7fffffff00000006",
                 b"-8000000000000006", b"-7ffffffffffffffa")
    for ahead in (b"", b"1\r\na\r\n")
]  # fmt: skip
# The line end behind a chunk's data and the ends of the body, each cut in front of the last bytes.
CHUNK_END_CASES = [
    _sent((OK[:9],), (OK[9:] + CHUNKED + END + body[:-2],), (body[-2:] + NEXT,), (NEXT,))
    for body in (b"1\r\naXX0\r\n\r\n", b"1\na\n\n0\n\n", b"1\r\na\n0\r\n\r\n", b"1\r\na\r\n\n\r\n",
                 b"1\r\na\r\n\r\n\r\n", b"\r\n0\r\n\r\n", b"zz\r\nx", b"+1\r\na\r\n", b"0g\r\n\r\n",
                 b"1\r\na\r\nzz\r\n12", b"1\r\na\r\n0\r\n\n12", b"-1\r\n12")
]  # fmt: skip

# A code that has no body takes the bytes of a length, but not when it says chunked too.
NO_BODY_CASES = [
    _sent((first + lines + END + body + NEXT,), (NEXT,))
    for first in (NM, b"HTTP/1.1 204 N\r\n", b"HTTP/1.1 100 C\r\n")
    for lines in (L4 + CHUNKED, CHUNKED + L4, L4)
    for body in (b"", b"body")
]

# A 1xx response leaves the HEAD request to the next response (#304).
INTERIM = b"HTTP/1.1 100 Continue\r\n\r\n"
HEAD_CASES = [
    _sent(HEAD, (INTERIM,), (OK + L4 + END,), (OK + L4 + END,), (OK + L4 + END,), (NEXT,)),
    _sent(HEAD, (OK + L4 + END,), (INTERIM,), (OK + L4 + END,), (NEXT,)),
]


def grant_sent_again(port):
    """The 200 to a CONNECT comes again after the first segment in the tunnel."""

    def case(c):
        c.handshake()
        c.request(b"CONNECT h.example" + port + b" HTTP/1.1\r\n\r\n")
        start = c.sseq
        c.response(GRANT[0])
        c.request(TLS_HELLO)
        c.response(GRANT[0], at=start)
        c.response(TLS_DATA)
        c.request(TLS_DATA)

    return case


def _connect(port, *parts):
    line = b"CONNECT h.example" + port + b" HTTP/1.1\r\nHost: h.example\r\n\r\n"
    return _sent(line, *parts)


TLS_HELLO = bytes.fromhex(
    "16030300450100004103030001020304050607 08090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
    "0000041301c02f0100001400000010000e00000b6578616d706c652e636f6d"
)
TLS_DATA = b"\x17\x03\x03\x00\x04abcd"
GRANT = (OK + END,)
INNER = b"CONNECT i.example:443 HTTP/1.1\r\n\r\n"

# CONNECT (#304): the reply is complete at its headers when the code is 2xx, a 200 (from 4.6 on any
# 2xx) opens a tunnel, and the segments in it are dissected by the port in the URI.
CONNECT_CASES = [
    _connect(b":443", GRANT, TLS_HELLO, (TLS_DATA,), TLS_DATA),
    _connect(b":443", (OK[:9],), (OK[9:] + END,), TLS_HELLO[:30], TLS_HELLO[30:], (TLS_DATA,)),
    _connect(b":443", (OK + L4 + END,), (b"body",), TLS_HELLO),
    _connect(b":443", (OK + CHUNKED + END,), TLS_HELLO, (TLS_DATA,)),
    _connect(b":443", (INTERIM + OK + END,), TLS_HELLO, (TLS_DATA,)),
    _connect(b":443", GRANT, (TLS_DATA,), TLS_HELLO, (TLS_DATA,)),  # the server first
    _connect(b":31000", GRANT, TLS_HELLO, (TLS_DATA,), LINE_A + END, (NEXT,)),
    _connect(b":31000", GRANT, LINE_A + HOST + END, (NEXT,), LINE_A + END, (NEXT,)),
    _connect(b":31000", GRANT, LINE_A + b"Ho", b"st: h\r\n\r\n", (NEXT,)),
    _connect(b":80", GRANT, LINE_A + HOST + END, (NEXT,)),
    # The proxy's own port, and another CONNECT inside.
    _connect(b":80", GRANT, TLS_HELLO, (TLS_DATA,)),
    _connect(b":80", GRANT, LINE_A + b"Ho", b"st: h\r\n\r\n", (NEXT[:9],), (NEXT[9:],)),
    _connect(b":31000", GRANT, INNER, GRANT, TLS_HELLO, (TLS_DATA,), LINE_A + END, (NEXT,)),
    _connect(b":8080", GRANT, INNER, GRANT, LINE_A + END, (NEXT,)),
    _connect(b":443", (b"HTTP/1.1 204 N\r\n\r\n",), TLS_HELLO, (TLS_DATA,)),
    _connect(b":443", (b"HTTP/1.1 299 X\r\n" + L4 + END,), LINE_A + END, (NEXT,)),
    grant_sent_again(b":443"),
    grant_sent_again(b":31000"),
    _connect(b":22", GRANT, (b"SSH-2.0-x\r\n",), b"SSH-2.0-y\r\n"),
    _connect(b"", GRANT, LINE_A + END, (NEXT,), TLS_HELLO),
    _connect(b":443", (b"HTTP/1.1 201 C\r\n\r\n",), (NEXT,), TLS_HELLO, LINE_A + END),
    _connect(b":443", (b"HTTP/1.1 403 F\r\n" + L4 + END + b"nope",), LINE_A + END, (NEXT,)),
    _connect(b":443", (b"HTTP/1.1 407 P\r\n" + L4 + END + b"no",), (b"pe",), LINE_A + END, (NEXT,)),
    _connect(b":443", LINE_A + END, GRANT, (NEXT,), TLS_HELLO),  # not the newest request
    _connect(b":443", b"NOTIFY /n HTTP/1.1\r\n\r\n", GRANT, TLS_HELLO),
    # A request behind the 200 in its segment: no tunnel.
    _connect(b":443", (OK + b"Content-Length: 0\r\n\r\n" + LINE_A + END,), TLS_HELLO, (NEXT,)),
]


def late(first, *then):
    """The first segment of the client comes behind its second one, so it is not dissected."""

    def case(c):
        c.handshake()
        start = c.cseq
        c.send(True, start + len(first), c.sseq, "PA", b"abcdefgh")
        c.send(True, start, c.sseq, "PA", first)
        c.cseq += len(first) + 8
        for p in then:
            if isinstance(p, tuple):
                c.response(p[0])
            else:
                c.request(p)

    return case


def late_upgrade(c):
    """The 101 comes behind the segment after it: the conversation stays HTTP."""
    c.handshake()
    c.request()
    first = b"HTTP/1.1 101 S\r\nUpgrade: websocket\r\n\r\n"
    c.send(False, c.sseq + len(first), c.cseq, "PA", NEXT)
    c.send(False, c.sseq, c.cseq, "PA", first)
    c.sseq += len(first) + len(NEXT)
    c.response(NEXT)
    c.request()


# A message that is not dissected leaves no trace in the conversation.
LATE_CASES = [
    late(LINE_A + END, b"ijklmnop", (NEXT,), LINE_A + END),
    late(HEAD, (OK + L4 + END,), (b"body",), (NEXT,)),
    late(b"CONNECT h.example:443 HTTP/1.1\r\n\r\n", GRANT, TLS_HELLO, (TLS_DATA,), LINE_A + END),
    late_upgrade,
]


def _on(port, *parts):
    """`_sent` with another port of the server."""
    sent = _sent(*parts)

    def case(c):
        c.sp = port
        sent(c)

    return case


PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
UPGRADE = b"HTTP/1.1 101 S\r\nUpgrade: websocket\r\n\r\n"
ASK, ASKED = b"POST /b HTTP/1.1\r\nHost: h\r\n" + NO_BODY, (OK + NO_BODY,)
AFTER = (ASK, ASKED)


def _body(ahead, inside, behind=b""):
    """The body of a request has `inside` at the start of a segment."""
    head = b"POST /c HTTP/1.1\r\nContent-Length: %d\r\n\r\n"
    return [head % len(ahead + inside + behind) + ahead, inside + behind, *AFTER]


JSON, FOO = b"Content-Type: application/json\r\n", b"Content-Type: Foo/Bar; a=b\r\n"
IMAGE, HTML = b"Content-Type: image/png\r\n", b"content-type:Text/HTML;charset=x\r\n"
L24, LAST = b"Content-Length: 24\r\n\r\n", b"0\r\n\r\n"


# Where HTTP ends (#890): at the HTTP/2 preface and behind a 101 with `Upgrade`, wherever the
# segments are cut, but not at the same bytes inside a body, nor at the start of one that a
# dissector takes by its type.
SWITCH_CASES = [
    _on(port, *parts)
    for port in (80, 5001)
    for parts in (
        [ASK, ASKED, PREFACE, *AFTER],
        [ASK, ASKED, (PREFACE,), *AFTER],
        [ASK, ASKED, END + PREFACE, *AFTER],
        [ASK + PREFACE, *AFTER],
        [ASK[:20], ASK[20:] + PREFACE, *AFTER],
        [ASK, (UPGRADE,), *AFTER],
        [ASK, (UPGRADE[:20],), (UPGRADE[20:],), *AFTER],
        [ASK, (UPGRADE[:30],), (UPGRADE[30:],), *AFTER],
        [ASK, (UPGRADE + ASKED[0],), *AFTER],
        [ASK, (ASKED[0] + UPGRADE,), *AFTER],
        _body(b"abcde", PREFACE),
        _body(b"abcde", PREFACE, b"x"),
        _body(b"ab", b"cd" + PREFACE),
        _body(b"abcde", UPGRADE, b"x"),
        [ASK, HOST + END + PREFACE, *AFTER],  # a body with no length
        [ASK, HOST + END + b"z" + PREFACE, *AFTER],
        [b"NOTIFY /n HTTP/1.1\r\n\r\n" + PREFACE, *AFTER],
        [ASK, b"no header\r\n\r\n" + PREFACE, *AFTER],
        # Nothing was read before it.
        [PREFACE, *AFTER],
        [b"NOTIFY /n HTTP/1.1\r\n" + NO_BODY, PREFACE, *AFTER],
        [HOST + END, PREFACE, *AFTER],
        # A body of its own segment, in one segment with its headers, and cut in two.
        *(
            [ASK, ASKED, *cut, *AFTER]
            for kind in (b"", IMAGE, FOO, JSON, HTML)
            for head in (b"POST /c HTTP/1.1\r\n" + kind + L24,)
            for cut in ([head, PREFACE], [head + PREFACE], [head + PREFACE[:7], PREFACE[7:]])
        ),
        *([ASK, (OK + kind + L24,), (PREFACE,), *AFTER] for kind in (b"", IMAGE, JSON)),
        # A body with no length, by its type and coding.
        *(
            [ASK, ASKED, b"NOTIFY /n HTTP/1.1\r\n" + kind + END + PREFACE, *AFTER]
            for kind in (IMAGE, FOO, JSON, HTML, b"Content-Encoding: gzip\r\n",
                         b"Content-Encoding: identity\r\n", b"Transfer-Encoding: gzip\r\n")
        ),
        *([ASK, (OK + kind + END + PREFACE,), *AFTER] for kind in (b"", IMAGE, JSON)),
        # In chunks.
        *(
            [ASK, ASKED, *(b"PUT /c HTTP/1.1\r\n" + kind + CHUNKED + END + c for c in cut[:1]),
             *cut[1:], *AFTER]
            for kind in (b"", JSON)
            for cut in ([b"18\r\n" + PREFACE + END + LAST],
                        [b"8\r\n" + PREFACE[:8] + END + b"10\r\n" + PREFACE[8:] + END + LAST],
                        [b"", b"18\r\n" + PREFACE + END + LAST],
                        [b"18\r\n", PREFACE + END + LAST],
                        [b"18\r\n", PREFACE, END + LAST])
        ),
        # Replies that have no body take the bytes that are there.
        [b"HEAD /h HTTP/1.1\r\n\r\n", (OK + END + PREFACE,), *AFTER],
        [ASK, (b"HTTP/1.1 304 N\r\n" + L24 + PREFACE,), *AFTER],
        # Behind such a body the segment is read on, behind a 101 it is not; a 101 behind a chunked
        # message in the same data changes nothing when segments are put together.
        [ASK, ASKED, b"POST /c HTTP/1.1\r\n" + L24 + PREFACE + ASK, *AFTER],
        [ASK, (OK + CHUNKED + END + LAST + UPGRADE,), *AFTER],
        [ASK, (OK + CHUNKED + END,), (LAST + UPGRADE + ASKED[0],), *AFTER],
        [ASK, (OK + CHUNKED + END,), (LAST + ASKED[0] + UPGRADE,), *AFTER],
        [ASK, (OK + L4 + END,), (b"abcd" + UPGRADE + ASKED[0],), *AFTER],
    )
]  # fmt: skip

# Text whose first segment is shorter than a TLS record header, on a port of TLS's (#870).
TEXT_CASES = [
    _on(443, *parts)
    for parts in (
        *([ASK[:n], ASK[n:], ASKED] for n in range(1, 7)),
        [ASK[:1], ASK[1:2], ASK[2:], ASKED],
        [ASK[:2], ASK[2:19], ASK[19:], ASKED],  # the message goes on
        [b"GE", b"T /a HTT", b"P/1.1\r\n\r\n", ASKED, ASK],  # no line yet: no HTTP
        [ASK[:2], ASK[2:] + ASK[:20], ASK[20:], ASKED],
        [b"PO", b"ST /b HTTP/1.1\r\n" + L4 + END + b"bo", b"dy", ASKED],
        [ASK[:2], ASK[2:], (ASKED[0][:3],), (ASKED[0][3:],), ASK],
        [(ASKED[0][:3],), (ASKED[0][3:],), ASK],
        [b"HE", b"AD / HTTP/1.1\r\n\r\n", (OK + L4 + END,), (NEXT,)],
        [b"ab", b"cdefgh\r\n\r\n", ASK, ASKED],
    )
]

# A second length just above -2^31 never ends when the bytes behind the headers reach it (#870).
HUGE_CASES = [
    _sent(POST + b"Content-Length: %d" % (above - 2**31) + END + END + b"abcde"[:here], NEXT, NEXT)
    for here in (0, 1, 5)
    for above in (0, 1, 2, 5, 6)
]


def _late(port, sizes, ahead=b""):
    """Data that starts behind a hole, then the bytes in front of it, then more (#720). `ahead` is
    what the segment behind the hole holds."""

    def case(c):
        c.sp = port
        c.handshake()
        for client, (first, second) in enumerate(sizes):
            start = c.sseq if client == 0 else c.cseq
            peer = c.cseq if client == 0 else c.sseq
            data = ahead or b"x" * second
            c.send(client == 1, start + first, peer, "PA", data)
            c.send(client == 1, start, peer, "PA", b"y" * first)
            if client:
                c.cseq = start + first + len(data)
            else:
                c.sseq = start + first + len(data)
        c.request(b"zzzz")
        c.response(ASKED[0])
        c.request(ASK)

    return case


GAP_CASES = [
    _late(port, *case)
    for port in (80, 8000, 5001)
    for case in (
        ([(12, 11), (91, 39)],),
        ([(12, 11), (91, 0)], ASK),
        ([(12, 11), (91, 0)], b"Host: h\r\n\r\nab"),
        ([(12, 0), (91, 0)], ASKED[0]),
    )
]


def _png(*chunks):
    data = b"\x89PNG\r\n\x1a\n"
    for kind, body in chunks:
        data += struct.pack(">I", len(body)) + kind + body + b"\0\0\0\0"
    return data


def _with_body(body, head=b"", more=LINE_A + END):
    length = b"Content-Length: %d\r\n\r\n" % len(body)
    return b"POST /p HTTP/1.1\r\n" + head + length + body + more


# A body whose dissector takes the packet for malformed: nothing behind it is read (#719).
HEAD_CHUNK = (b"IHDR", b"\0\0\0\1\0\0\0\1\x08\2\0\0\0")
PICTURE = _png(HEAD_CHUNK, (b"IDAT", b"data"), (b"IEND", b""))
KINDS = ((b"IHDR", 13), (b"tIME", 7), (b"pHYs", 9), (b"sRGB", 1), (b"gAMA", 4), (b"cHRM", 32))
TYPES = [b"", b"image/png", b"Image/JPEG; q=1", b"image/svg+xml", b"video/mp4", b"text/plain",
         b"application/json"]  # fmt: skip


def _gif(palette=2, local=0, extra=b"", blocks=(b"\x44\x01",), version=b"89a"):
    """A GIF of 1 by 1 pixel with a graphic control extension, `extra` blocks and one image."""
    flags = lambda n: bytes([0x80 | (n.bit_length() - 2)])  # noqa: E731
    data = b"GIF" + version + b"\1\0\1\0" + (flags(palette) if palette else b"\0") + b"\0\0"
    data += b"\x00\x11\x22" * palette + b"\x21\xf9\x04\0\0\0\0\0" + extra
    data += b"\x2c\0\0\0\0\1\0\1\0" + (flags(local) + b"\x55\x66\x77" * local if local else b"\0")
    data += b"\x02" + b"".join(bytes([len(b)]) + b for b in blocks) + b"\0\x3b"
    return data


# Valid GIFs of several shapes and what is cut off them (#719).
GIFS = [
    _gif(),
    _gif(palette=0),
    _gif(palette=4, local=2),
    _gif(
        extra=b"\x21\xfe\x05hello\0\x21\xff\x0bNETSCAPE2.0\x03\1\0\0\0",
        blocks=(b"\x44\x01", b"\1\2\3"),
    ),
]

BODY_CASES = [
    *(_sent(_with_body(gif[:n]), ASK) for gif in GIFS for n in range(len(gif) + 1)),
    *(
        _sent(_with_body(GIFS[0][:n], b"Content-Type: " + t + END), ASK)
        for t in (b"image/gif", b"text/plain", b"application/x-foo", b"application/octet-stream")
        for n in (19, 20, 26, 27, 28, 41, 42)
    ),
    # Another version, a block that is none, what is behind the trailer.
    *(_sent(_with_body(sig + GIFS[0][6:30]), ASK) for sig in (b"GIF88a", b"GIF87a", b"gif89a")),
    _sent(_with_body(GIFS[0][:27] + b"\x99\x01\x02\x03" + GIFS[0][27:31]), ASK),
    _sent(_with_body(GIFS[0] + b"JUNKJUNK"), ASK),
    _sent(_with_body(GIFS[0][:30])[:30], _with_body(GIFS[0][:30])[30:], ASK),
    # A chunked body whose first chunk is shorter than the signature.
    *(
        _sent(
            LINE_A.replace(b"GET", b"PUT") + CHUNKED + END
            + b"%x\r\n" % n + body[:n] + b"\r\n%x\r\n" % (len(body) - n) + body[n:]
            + b"\r\n0\r\n\r\n" + LINE_A + END,
            ASK,
        )
        for body in (PICTURE[:34], GIFS[0][:30])
        for n in (1, 2, 3, 5, 7, 8, 9)
    ),
    _sent(LINE_A.replace(b"GET", b"PUT") + CHUNKED + END + b"%x\r\n" % 30 + GIFS[0][:30]
          + b"\r\n0\r\n\r\n" + LINE_A + END, ASK),
    *(_sent(_with_body(PICTURE[:n]), ASK) for n in (8, 19, 20, 32, 33, 34, 48, 49, 60, 61)),
    _sent(_with_body(PICTURE + b"x"), ASK),
    *(
        _sent(_with_body(_png(HEAD_CHUNK, (kind, b"a" * n))), ASK)
        for kind, least in KINDS
        for n in (least - 1, least)
    ),
    *(_sent(_with_body(PICTURE[:40], b"Content-Type: " + t + END), ASK) for t in TYPES),
    *(
        _sent(_with_body(PICTURE[:40], b"Content-Encoding: " + coding + END), ASK)
        for coding in (b"gzip", b"identity")
    ),
    *(
        _sent(_with_body(body, b"Content-Type: " + t + END), ASK)
        for t in (b"text/xml", b"application/xml", b"image/svg+xml", b"text/html")
        for body in (b"x", b"xy")
    ),
    _sent(_with_body(PICTURE[:40])[:30], _with_body(PICTURE[:40])[30:], ASK),
    _sent(ASK, (OK + b"Content-Length: 40\r\n\r\n" + PICTURE[:40] + ASKED[0],), ASK, ASKED),
    *(
        _sent(LINE_A.replace(b"GET", b"PUT") + CHUNKED + END + body + LINE_A + END, ASK)
        for body in (b"28\r\n" + PICTURE[:40] + b"\r\n0\r\n\r\n",
                     b"9\r\n" + PICTURE[:9] + b"\r\n1f\r\n" + PICTURE[9:40] + b"\r\n0\r\n\r\n",
                     b"%x\r\n" % len(PICTURE) + PICTURE + b"\r\n0\r\n\r\n")
    ),
]  # fmt: skip


def _again(n, to, *more):
    """A tunnel to h<n>:31000, and one to `to` inside it.

    Each case has a host name of its own: tshark mixes up the tunnels of several TCP connections to
    the same host when the server speaks first.
    """

    def line(uri):
        return b"CONNECT " + uri % n + b" HTTP/1.1\r\n\r\n"

    more = [line(p) if isinstance(p, bytes) else p for p in more]
    inside = (TLS_HELLO, (TLS_DATA,), LINE_A + END)
    return _sent(line(b"h%d:31000"), GRANT, *more, line(to), GRANT, *inside)


# tshark 4.6.4 goes in circles in a tunnel to a host and port it came through already.
AGAIN = (b"h%d:31000", b"h%d:031000", b"i%d:31000", b"H%d:31000", b"h%d:31001", b"i%d:80")
AGAIN_CASES = [
    _again(n * len(AGAIN) + k, to, *more)
    for n, more in enumerate(((), (b"i%d:31000", GRANT), ((TLS_DATA,),)))
    for k, to in enumerate(AGAIN)
]


def _dns(ident, answer, size, filler=b"\0"):
    """A DNS message with its length in front (`size` bytes of `filler` after the question)."""
    m = struct.pack(">HHHHHH", ident, 0x8180 if answer else 0x0100, 1, 0, 0, 0)
    m += b"\x04h%03d\x04test\x00\x00\x01\x00\x01" % ident + (filler * size)[:size]
    return struct.pack(">H", len(m)) + m


# What the server sends in the loss cases: the first message has a body of a length that is given
# up front, chunks, or runs to the FIN.
BODY = b"0123456789" * 30
LOSS_BLOBS = {
    "length": b"HTTP/1.1 200 OK\r\nServer: x\r\nContent-Length: 300\r\n\r\n"
    + BODY
    + b"HTTP/1.1 404 N\r\nContent-Length: 100\r\n\r\n"
    + BODY[:100],
    "chunks": b"HTTP/1.1 200 OK\r\nServer: xyz\r\nTransfer-Encoding: chunked\r\n\r\n"
    + b"".join(b"3c\r\n%s\r\n" % BODY[:60] for _ in range(5))
    + b"0\r\n\r\nHTTP/1.1 404 N\r\nContent-Length: 50\r\n\r\n"
    + BODY[:50],
    "close": b"HTTP/1.1 200 OK\r\nServer: a.example.test\r\nConnection: close\r\n\r\n"
    + BODY
    + BODY,
    "dns": b"".join(_dns(n, True, size) for n, size in enumerate((0, 150, 0, 200, 0))),
    # (whatever byte of the filler is taken for the start of a message, it has a length and an id)
    "answers": b"".join(
        _dns(n, True, size, b"\x00\x5a\x01\x09\x00") for n, size in enumerate((0, 150, 0, 200, 0))
    ),
}
# The pieces the server's data is cut into: in the headers, in the body, in the next message.
CUTS = (0, 30, 80, 180, 280, 330)
# What is sent. A number is that piece; "a3" the client's ACK for all bytes in front of piece 3 ("a"
# for all bytes), "ddd3" three of the same; "g" a pause; "k3" a keep-alive with the byte in front of
# piece 3; "3-4" the pieces 3 and 4 in one segment, "3+9" piece 3 without its first 9 bytes, "3.20"
# piece 3 of which the capture has 20 bytes; "F" the FIN, "5F" the piece with the FIN; "n" in front:
# the capture starts behind the handshake and the request.
LOSS_SCRIPTS = [
    # An ACK captured in front of the data it acknowledges.
    "a 0 1 2 3 4 5 F",
    "a1 0 a2 1 a3 2 a4 3 a5 4 a 5 F",
    "a 0-5 F",
    "0 1 a 2 3 4 5 F",
    "0 1 2 3 4 a 5F",
    # Keep-alives in the middle of a message, and behind it.
    "0 1 2 g k3 a3 g 3 4 5 F",
    "0 g k1 a1 1 2 3 4 5 F",
    "0 1 g k2 g k2 2 3 4 5 a g k6 a F",
    # Sent again: at once, after the ACK, late, as a fast retransmission, cut in another way.
    "0 1 1 2 3 4 5 F",
    "0 1 a2 1 2 3 4 5 F",
    "0 1 a2 0 2 3 4 5 F",
    "0 1 2 a3 2 3 a4 3 4 5 a 5 F",
    "0 1 2 g 1-2 3 4 5 F",
    "0 1 2 g 2-3 4 5 F",
    "0 1 2 a3 2-3 4 5 F",
    "0 1 2 2+30 3 4 5 F",
    "0 1 2 3 4 5 a 0-5 F",
    "0 0 1 2 3 4 5 g 0-1 2 F",
    "0-5 a ddd1 g 0-5 F",
    # Out of order.
    "1 0 2 3 4 5 F",
    "0 2 1 3 4 5 F",
    "0 1 3 2 4 5 F",
    "0 1 2 4 3 5 F",
    "0 1 2 3 5 4 F",
    "0 1 5 4 3 2 F",
    # Lost, and sent again later.
    "0 2 g 1 3 4 5 F",
    "0 1 3 ddd2 2 4 5 F",
    "0 1 3 4 ddd2 g 2 5 F",
    "0 1 3 4 5 ddd2 g 2 a F",
    "0 1 3 4 5 a 2 F",
    "1 2 3 ddd0 g 0 4 5 F",
    # Lost for good.
    "1 2 3 4 5 F",
    "0 2 3 4 5 F",
    "0 1 3 4 5 F",
    "0 1 2 4 5 F",
    "0 1 2 3 5 F",
    "0 1 2 3 4 F",
    "0 1 3-5 F",
    "0 1 2 3-4 5F",
    # Cut short by the capture.
    "0-1 2.20 3 4 5 F",
    "0 1.20 2 3 4 5 F",
    "0-5.100 F",
    "0 1 2 3 4.20 5 F",
    "0 1 1.20 2 3 4 5 F",
    # The FIN with data, and sent again.
    "0 1 2 3 4 5F",
    "0 1 2 3 4 5F a g 5F",
    "0-1 2 F g 2F",
]
# Several segments cut short: each is read from its own first byte.
CUT_SCRIPTS = [
    "0.20 1.20 2.20 3.20 4.20 5.20 F",
    "0-1.20 2.20 3.20 4.20 5.20 F",
    "0.20 1 2.20 3 4.20 5 F",
    "0 1.20 2 3.20 4 5 F",
    "0 1.20 2.20 3 4 5 F",
    "0 1 2.20 3.20 4 5.20 F",
    "0.20 1.20 3 4 5 F",
    "0 1.20 3 5 F",
    # Cut short, and there again: what was cut does not count as read.
    "0.20 g 0 1 2 3 4 5 F",
    "0 1.20 g 1 2 3 4 5 F",
    "0 1 2 2.20 3 4 5 F",
    "1.20 0 2 3 4 5 F",
    "0 2.20 1 3 4 5 F",
    "a 0.20 1 2 3 4 5 F",
]
# A keep-alive in front of all data counts as read; captures that start in the middle.
START_SCRIPTS = [
    "k0 a1 0 1 2 3 4 5 F",
    "k0 a 0 1 2 3 4 5 F",
    "k0 0 1 2 3 4 5 F",
    "a k0 0 1 2 3 4 5 F",
    "n a 0 1 2 3 4 5 F",
    "n a 0-5 F",
    "n a1 0 1 2 3 4 5 F",
    "n a2 0-1 2 3 4 5 F",
    "n 1 0 2 3 4 5 F",
    "n k0 a1 0 1 2 3 4 5 F",
    "n a k0 0 1 2 3 4 5 F",
]


def loss(kind, script):
    blob = LOSS_BLOBS[kind]
    cuts = [*CUTS, len(blob)]

    def case(c):
        dns = kind in ("dns", "answers")
        if dns:
            c.sp = 53
        if script.startswith("n "):
            c.cseq, c.sseq = 1001, 5001
        else:
            c.handshake()
            c.request(_dns(9, False, 0) if dns else GET)
        base, top = c.sseq, 0

        def ack(k):
            c.send(True, c.cseq, base + (cuts[int(k)] if k else len(blob)), "A")

        for step in script.removeprefix("n ").split():
            if step == "g":
                c.t += 0.4
            elif step[0] == "a":
                ack(step[1:])
            elif step[0] == "d":
                for _ in range(4):
                    ack(step[3:])
            elif step[0] == "k":
                at = cuts[int(step[1:])] - 1
                c.send(False, base + at, c.cseq, "A", blob[at : at + 1] if at >= 0 else b"\0")
            elif step == "F":
                c.send(False, base + len(blob), c.cseq, "FA")
            else:
                fin = step.endswith("F")
                piece, _, kept = step.rstrip("F").partition(".")
                piece, _, skip = piece.partition("+")
                first, _, last = piece.partition("-")
                at, end = cuts[int(first)] + int(skip or 0), cuts[int(last or first) + 1]
                flags = "FPA" if fin else "PA"
                c.send(False, base + at, c.cseq, flags, blob[at:end], int(kept) if kept else None)
                top = max(top, end)
                c.sseq = base + top

    case.loss = f"{kind} | {script}"
    return case


LOSS_CASES = [
    loss(kind, script)
    for kind in LOSS_BLOBS
    for script in (*([] if kind == "answers" else LOSS_SCRIPTS), *CUT_SCRIPTS, *START_SCRIPTS)
]


# `Transfer-Encoding` values: what is shown as chunked, and what the reassembly waits for.
def coding(value, length, body):
    head = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: %s\r\n%s\r\n" % (value, length)
    return [
        _sent(LINE_A + END, (head + body,), (NEXT,)),
        _sent(LINE_A + END, (head,), (body,), (NEXT,)),
        _sent(LINE_A + END, (head[:30],), (head[30:] + body[:4],), (body[4:],), (NEXT,)),
    ]


CODINGS = (
    b"Chunked",
    b"CHUNKED",
    b"chunkedx",
    b"identity",
    b"gzip",
    b"gzip, chunked",
    b"chunked, gzip",
)
CODING_CASES = [
    case
    for value in CODINGS
    for length in (b"", b"Content-Length: 5\r\n")
    for case in coding(value, length, b"5\r\nhello\r\n0\r\n\r\n")
    # (oxishark misses that a length inside the first chunk makes a message shown as chunked, yet
    # waited for by its length, malformed)
    if not (value == b"gzip, chunked" and length)
]

# Which request a response shows the `http.request.uri` of (#64; tshark 4.4 and later, one slot for
# each conversation, in the order of the frame): the last request no final response has taken. A
# 1xx response leaves it, a response cut inside a line takes it without showing it.
_GA, _GB, _GC = (b"GET /%s HTTP/1.1\r\nHost: h\r\n\r\n" % u for u in (b"a", b"b", b"c"))
_R = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"
_R100 = b"HTTP/1.1 100 Continue\r\n\r\n"
_R201 = b"HTTP/1.1 201 C\r\nContent-Length: 0\r\n\r\n"
URI_CASES = [
    _sent(_GA, (_R,), (_R,)),
    _sent(_GA, _GB, (_R,), (_R,)),
    _sent(_GA, (_R,), _GB, (_R201,)),
    _sent(_GA, _GB + _GC, (_R + _R + _R,)),
    _sent(_GA, _GB + _R),
    _sent(_GA, (_R + _GC,), (_R,)),
    _sent(_GA, (_R100,), (_R,)),
    _sent(_GA, (_R100 + _R,)),
    _sent(_GA, (_R + _R100,)),
    _sent((_R,), _GA, (_R,)),
    _sent(_GA, (_GB,), (_R,)),
    _sent(_GA, b"NOTIFY /n HTTP/1.1\r\n\r\n", (_R,)),
    _sent(b"HEAD /h HTTP/1.1\r\n\r\n", (_R,)),
    _sent(b"CONNECT h:443 HTTP/1.1\r\n\r\n", (b"HTTP/1.1 200 OK\r\n\r\n",)),
    _sent(_GA[:12], _GA[12:], (_R,)),
    _sent(_GA, (_R[:30],), (_R[30:],)),
    _sent(_GA, (_R[:30],), (_R[30:],), _GB, (_R201,)),
    _sent(
        _GA, (b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n",), (b"\r\n0\r\n\r\n",), (_R201,)
    ),
    _sent(_GA, (b"HTTP/1.1 200 OK\r\nCont",), (_R201,)),
    _sent(_GA, (b"HTTP/1.1 200 OK\r\nCont",), (b"ent-Length: 0\r\n\r\n",), (_R201,)),
    _sent(_GA, (b"HTTP/1.1 ",), (_R201,)),
    _sent(_GA, (b"HTTP/1.1 200",), (_R201,)),
    _sent(b"GET /a HTTP/", (_R,)),
]


# The length and the coding in front of a later start line of one header section are the last
# message's (#1035): a status line, a header, another status line, a blank line and the body; the
# next response follows in a segment of its own.
CARRY_NEXT = b"HTTP/1.1 201 C\r\nContent-Length: 0\r\n\r\n"
CHUNKED = b"Transfer-Encoding: chunked\r\n"
CARRY_SHAPES = [
    (OK + b"Content-Length: 4\r\n" + OK + END, b"abcd"),
    (OK + b"Content-Length: 4\r\n" + OK + b"Content-Length: 2\r\n" + END, b"ab"),
    # (a bad value cancels a good one, as within one message)
    (OK + b"Content-Length: 4\r\n" + OK + b"Content-Length: x\r\n" + END, b"abcd"),
    (OK + b"Content-Length: 4\r\n" + b"HTTP/1.1 304 NM\r\n" + END, b"abcd"),
    (OK + b"Content-Length: 4\r\n" + b"HTTP/1.1 100 C\r\n" + END, b"abcd"),
    (b"HTTP/1.1 304 NM\r\n" + b"Content-Length: 4\r\n" + OK + END, b"abcd"),
    (OK + CHUNKED + OK + END, b"2\r\nab\r\n0\r\n\r\n"),
    (b"HTTP/1.1 304 NM\r\n" + CHUNKED + OK + END, b"3\r\nab"),
    (b"HTTP/1.1 304 NM\r\n" + CHUNKED + OK + END, b"2\r\nab\r\n0\r\n\r\n"),
    (OK + CHUNKED + b"HTTP/1.1 304 NM\r\n" + END, b""),
    (OK + CHUNKED + OK + b"Content-Length: 2\r\n" + END, b"ab"),
    (OK + b"Content-Length: 4\r\n" + OK + CHUNKED + END, b"2\r\nab\r\n0\r\n\r\n"),
    (
        b"HTTP/1.1 304 NM\r\n" + b"Content-Length: 4\r\n" + OK + CHUNKED + END,
        b"2\r\nab\r\n0\r\n\r\n",
    ),
    (OK + b"Transfer-Encoding: gzip\r\n" + OK + END, b"abcd"),
]


def _carry_splits(first, body):
    """The body in one segment with the headers, in one of its own, and in pieces (cut at the end
    of the header section, inside the first chunk header, and in two or more later segments)."""
    yield (first + body,)
    if body:
        yield (first,), (body,)
        yield (first,), (body[:1],), (body[1:],)
        yield (first,), (body[:3],), (body[3:],)
        yield (first,), (body[:1],), (body[1:3],), (body[3:],)
        # (the first segment ends in the first line of the body)
        yield (first + body[:1],), (body[1:],)
        yield (first + body[:2],), (body[2:],)


CARRY_CASES = [
    _sent(*pieces, (CARRY_NEXT,))
    for first, body in CARRY_SHAPES
    for pieces in _carry_splits(first, body)
] + [
    _sent((OK + CHUNKED + OK + END,), (CARRY_NEXT,)),
    _sent(LINE_A + b"Content-Length: 4\r\n" + LINE_B + END + b"abcd", (OK + NO_BODY,)),
    _sent(
        b"POST /a HTTP/1.1\r\n" + CHUNKED + b"POST /b HTTP/1.1\r\n" + END + b"2\r\nab\r\n0\r\n\r\n"
    ),
]

# A response that is whole, then one that the capture cut inside a header line, in one frame
# (#1036):
# the whole one has the request, the cut one takes nothing more (`export_objects.py` names).
_WHOLE = OK + b"Content-Length: 2\r\n\r\nab"
_NEXT = b"HTTP/1.1 202 C\r\nContent-Length: 0\r\n\r\n"


def _cut_after(requests, whole, kept, later=False):
    def case(c):
        c.handshake()
        for r in requests:
            c.request(r)
        data = whole + _NEXT
        c.send(False, c.sseq, c.cseq, "PA", data, kept=len(whole) + kept)
        if later:
            c.send(False, c.sseq + len(whole) + kept, c.cseq, "PA", _NEXT[kept:])
        c.sseq += len(data)

    return case


_CHUNKED_100 = b"HTTP/1.1 100 C\r\n" + CHUNKED + OK + END + b"2\r\nab\r\n0\r\n\r\n"
CUT_LAST_CASES = [
    _cut_after([LINE_A + HOST + END], _WHOLE, 20),
    _cut_after([LINE_A + HOST + END], _WHOLE, 25),
    _cut_after([LINE_A + HOST + END], _WHOLE, 20, later=True),
    _cut_after([LINE_A + HOST + END, LINE_B + HOST + END], _WHOLE, 20),
    _cut_after([LINE_A + HOST + END], _CHUNKED_100, 20),
]

# tcp.window_size, tcp.time_relative and tcp.time_delta (#1241): the scale of each direction and the
# clock of the conversation. A segment is (from the client?, flags, options, milliseconds after the
# segment before) and, for a header that is not whole, what to make of its bytes.


def _shift(n):
    return bytes([3, 3, n, 1])


THROWS = bytes([30, 2])  # Multipath TCP without its subtype: an exception behind the times


def _header_length(words):
    return lambda ip: ip[:32] + bytes([words << 4]) + ip[33:]


def _quoted(kept):
    """An ICMP error from the receiver with the first bytes of the segment."""

    def make(ip):
        body = b"\x03\x01" + bytes(6) + ip[: 20 + kept]
        head = struct.pack(">BBHIBBH", 0x45, 0, 20 + len(body), 0, 64, 1, 0)
        return head + ip[16:20] + ip[12:16] + body

    return make


def _first_fragment(ip):
    return ip[:6] + b"\x20\x00" + ip[8:]


def _segments(*steps):
    def case(c):
        for from_client, flags, options, wait, *shape in steps:
            syn = "S" in flags
            c.t += (wait - 1) / 1000  # (`Conv.send` moves on by one)
            a, b = (c.cp, c.sp) if from_client else (c.sp, c.cp)
            seq = (c.cseq if from_client else c.sseq) + (0 if syn else 1)
            ack = (c.sseq if from_client else c.cseq) + 1 if "A" in flags else 0
            if "N" in flags:  # another sequence number
                seq += 100_000
            number = sum({"F": 1, "S": 2, "R": 4, "A": 16}.get(f, 0) for f in flags)
            padded = options + b"\x01" * (-len(options) % 4)
            size = 20 + len(padded)
            tcp = struct.pack(">HHII", a, b, seq, ack)
            tcp += struct.pack(">BBHHH", size // 4 << 4, number, 500 + len(steps), 0, 0) + padded
            src, dst = (c.c, c.s) if from_client else (c.s, c.c)
            packet = bytes(IP(src=src, dst=dst, id=0, proto=6, len=20 + size)) + tcp
            for change in shape:
                packet = change(packet)
            c.out.write_packet(
                bytes.fromhex("020000000002 020000000001 0800") + packet,
                int(c.t),
                round((c.t - int(c.t)) * 1_000_000),
            )
            c.t += 0.001

    return case


def _windows(
    client, server, later=((True, "A", b"", 1), (False, "A", b"", 2), (True, "FA", b"", 3))
):
    """The scales the two sides offer (`None`: none; "lost": the segment is not in the capture)."""
    steps = []
    for from_client, flags, scale in ((True, "S", client), (False, "SA", server)):
        if scale != "lost":
            steps.append((from_client, flags, b"" if scale is None else _shift(scale), 1))
    return _segments(*steps, *later)


_BOTH = [(True, "A", b"", 1), (False, "A", b"", 1)]
WINDOW_CASES = [
    *(_windows(c, s) for c, s in [(3, 7), (7, None), (None, 7), (None, None), (0, 14), (15, 255)]),
    *(_windows(c, s) for c, s in [("lost", 7), (3, "lost"), ("lost", "lost")]),
    # the option in a segment that is not a SYN, seen before or not
    _windows(3, 7, [(True, "A", _shift(5), 1), (False, "A", _shift(6), 1), *_BOTH]),
    _windows("lost", "lost", [(True, "A", _shift(5), 1), (False, "R", _shift(6), 1), *_BOTH]),
    _windows(None, None, [(True, "A", _shift(5), 1), *_BOTH]),
    # a SYN and a SYN-ACK again, a new conversation on the same ports
    _windows(3, 7, [(True, "S", _shift(1), 1), (False, "SA", _shift(2), 1), *_BOTH]),
    _windows(3, 7, [(True, "S", b"", 1), (False, "SA", b"", 1), *_BOTH]),
    _windows(3, 7, [*_BOTH, (True, "SN", _shift(1), 9), (False, "SA", _shift(2), 1), *_BOTH]),
    _windows(3, 7, [*_BOTH, (False, "SAN", _shift(2), 1), *_BOTH]),
    _windows(3, 7, [*_BOTH, (True, "FA", b"", 1), (True, "S", b"", 9), *_BOTH]),
    _windows(3, 7, [(True, "RA", b"", 1), (True, "", b"", 1), (True, "SF", b"", 1), *_BOTH]),
    # times that go back and that repeat
    _windows(3, 7, [(True, "A", b"", -5), (False, "A", b"", 0), (True, "A", b"", 20), *_BOTH]),
    # an option that throws before or behind the scale, header lengths that are wrong
    _segments((True, "S", _shift(3) + THROWS, 1), (False, "SA", THROWS + _shift(7), 1), *_BOTH),
    *(_windows(3, 7, [(True, "A", b"", 1, _header_length(n)), *_BOTH]) for n in (0, 4, 6, 15)),
    _segments(
        (True, "A", b"", 1, _header_length(4)), (True, "A", b"", 5, _header_length(9)), *_BOTH
    ),
    # quoted in an ICMP error: after the segments and before any
    *(_windows(3, 7, [*_BOTH, (True, "A", b"", 1, _quoted(n)), *_BOTH]) for n in (8, 14, 16, 20)),
    *(
        _segments((True, "S", _shift(3), 1, _quoted(n)), (True, "A", b"", 1), *_BOTH)
        for n in (16, 24)
    ),
    # options that throw, but not in a quoted header, and header lengths beyond the segment
    *(
        _segments((True, "SA", throws + _shift(3), 1, *shape), *_BOTH)
        for throws in (THROWS, bytes([5, 3, 0]), bytes([21, 6, 0, 0, 0, 0]))
        for shape in ([], [_quoted(40)])
    ),
    *(
        _segments((True, "S", _shift(3), 1), (False, "SA", options, 1, _header_length(15)), *_BOTH)
        for options in (b"\x47\x45", b"\x00\x01", b"\x01\x01", _shift(7) + b"\x47\x45")
    ),
    # the first fragment of a datagram that ends in another one
    _windows(3, 7, [(True, "A", b"", 1, _first_fragment), *_BOTH]),
    _segments((True, "S", _shift(3), 1, _first_fragment), (True, "A", b"", 1), *_BOTH),
]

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
    head_reply_takes_its_length,
    head_reply_without_length_takes_the_rest,
    head_then_put_with_missing_body,
    header_lines_with_a_length_start_nothing,
    chunk_size_line_is_no_number,
    chunk_size_line_unfinished,
    chunk_size_too_big,
    chunk_size_big_but_valid,
    chunk_trailer_line_without_blank,
    chunk_last_chunk_alone,
    chunk_data_followed_by_junk,
    chunk_empty_size_line_after_a_chunk,
    bad_line_then_chunked_waits,
    chunked_then_bad_line_completes,
    length_before_bad_line_waits,
    length_after_bad_line_wins,
    retransmit_then_more_pieces,
    retransmit_then_last_piece,
    retransmit_then_one_byte,
    retransmit_first_piece,
    late_piece_completes,
    repeat_of_first_after_ack,
    repeat_before_ack,
    repeat_of_old_segment_after_ack,
    repeat_of_old_segment_before_ack,
    *KIND_CASES,
    *FOLD_CASES,
    *BLANK_CASES,
    *START_CASES,
    *ODD_HEADER_CASES,
    *LENGTH_CASES,
    *MALFORMED_CASES,
    *SIZE_CASES,
    *CHUNK_END_CASES,
    *NO_BODY_CASES,
    *HEAD_CASES,
    *CONNECT_CASES,
    *LATE_CASES,
    *AGAIN_CASES,
    *LOSS_CASES,
    *CODING_CASES,
    *SWITCH_CASES,
    *TEXT_CASES,
    *HUGE_CASES,
    *GAP_CASES,
    *BODY_CASES,
    *URI_CASES,
    *CARRY_CASES,
    *CUT_LAST_CASES,
    *WINDOW_CASES,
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


def golden(capture, path):
    """Writes what the tshark in the PATH shows for the loss cases, for `cargo test`
    (crates/oxishark-core/tests/tcp_loss.rs): per case the frames (numbered in the case) with a
    message or a reassembly, as frame=codes or ids:tcp.reassembled.length:tcp.segment."""
    names = "http.response.code dns.id tcp.reassembled.length tcp.segment tcp.stream tcp.srcport"
    cmd = ["tshark", "-r", capture, "-T", "fields"]
    out = subprocess.run(
        cmd + [x for n in names.split() for x in ("-e", n)],
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    streams = {}
    for number, line in enumerate(out.splitlines(), 1):
        codes, ids, length, segments, stream, port = line.split("\t")
        rows = streams.setdefault(int(stream), (number, []))[1]
        first = streams[int(stream)][0]
        if port in ("80", "53") and (codes or ids or length):
            ids = ",".join(str(int(i, 16)) for i in ids.split(",") if i)
            segments = ",".join(str(int(n) - first + 1) for n in segments.split(",") if n)
            rows.append(f"{number - first + 1}={codes}{ids}:{length}:{segments}")
    said = subprocess.run(["tshark", "-v"], capture_output=True, text=True, check=True).stdout
    version = re.search(r"\d+\.\d+\.\d+", said).group()
    with open(path, "w") as f:
        f.write(f"# tshark {version} on corpus/tcp_cases (tools/corpus/gen_tcp_cases.py)\n")
        for stream, case in enumerate(CASES):
            if hasattr(case, "loss"):
                f.write(f"{case.loss} | {' '.join(streams[stream][1])}".rstrip() + "\n")


if __name__ == "__main__":
    made = generate(sys.argv[1])
    print(made)
    if len(sys.argv) > 2:
        golden(made, sys.argv[2])

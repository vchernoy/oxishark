"""Compare http.request.full_uri with tshark on random HTTP conversations (#1241)."""

import random
import struct
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor

import tshark_table
from hierarchy import CLI, GLOBAL, ethernet, ip, tcp

FIELDS = [
    "frame.number",
    "http.request.uri",
    "http.host",
    "http.response.code",
    "http.request.full_uri",
]
URIS = ["/", "/a?b=c", "*", "x", "http://b/z", "HTTPS://q/", "b:443", "", "/\xe9", "//h", "http:/x"]
METHODS = ["GET"] * 6 + ["POST", "HEAD", "CONNECT", "NOTIFY", "SUBSCRIBE"]
METHODS += ["M-SEARCH", "M-GET", "OPTIONS", "M-NOTIFY"]
HOSTS = [["Host: h"]] * 5 + [
    [],
    ["Host:"],
    ["Host:  a b \t"],
    ["host: x", "Host: y"],
    ["X: 1", "Host: h:81"],
    ["Host: h\xff\x01"],
]
REPLIES = ["200 OK"] * 5 + ["100 Continue", "404 No", "204 N", "101 S"]
BODIES = [
    ("Content-Length: 5\r\n", "hello"),
    ("Content-Length: 0\r\n", ""),
    ("Transfer-Encoding: chunked\r\n", "3\r\nabc\r\n0\r\n\r\n"),
]


def request(rng):
    headers, body, method = rng.choice(HOSTS), "", rng.choice(METHODS)
    if method == "POST":
        headers, body = [*headers, "Content-Length: 3"], "abc"
    version = rng.choice([" HTTP/1.1"] * 6 + ["", " HTTP/1.0 z"])
    end = rng.choice(["\r\n"] * 8 + ["\n", "", "junk\r\n\r\n"])
    lines = "".join(line + "\r\n" for line in headers)
    return f"{method} {rng.choice(URIS)}{version}\r\n{lines}{end}{body}"


def reply(rng):
    status, end = rng.choice(REPLIES), rng.choice(["\r\n"] * 8 + ["", "bad\r\n\r\n"])
    header, body = ("", "") if status[:3] in ("100", "204", "101") else rng.choice(BODIES)
    return f"HTTP/1.1 {status}\r\n{header}{end}{body}"


def conversations(seed, count):
    """Conversations of requests and replies in both directions, some of them in pieces."""
    rng, frames = random.Random(seed), []
    for client in range(20000, 20000 + count):
        seq, port = [1, 1], rng.choice([80, 80, 8080, 3128, 5000])
        for _ in range(rng.randint(1, 5)):
            back = rng.random() < 0.5
            make = reply if back else request
            data = "".join(make(rng) for _ in range(rng.choice([1, 1, 1, 2, 3]))).encode("latin1")
            cuts = []
            if rng.random() < 0.35 and len(data) > 3:
                cuts = sorted(rng.sample(range(1, len(data)), rng.choice([1, 1, 2])))
            for start, end in zip([0, *cuts], [*cuts, len(data)], strict=True):
                ports, ends = ((port, client), (2, 1)) if back else ((client, port), (1, 2))
                header = (seq[back], seq[not back], 0x18, data[start:end])
                frames.append(ethernet(ip(False, *ends, 6, tcp(*ports, *header))))
                seq[back] += end - start
    return GLOBAL + b"".join(
        struct.pack("<IIII", number, 0, len(frame), len(frame)) + frame
        for number, frame in enumerate(frames, 1)
    )


def output(args, data, env=None):
    return subprocess.run(args, input=data, capture_output=True, check=True, env=env).stdout


def check(seed, desegment, env):
    """The rows where another HTTP field differs are left to the comparisons of those fields."""
    data = conversations(seed, 1500)
    args = ["-n", "-r", "-", "-o", f"tcp.desegment_tcp_streams:{desegment}", "-T", "fields"]
    for field in FIELDS:
        args += ["-e", field]
    expected = output(["tshark", *args], data)
    # 4.0 writes a byte of the host that is no UTF-8 as it is, which no text column can hold here.
    expected = expected.replace(b"\xff", "\ufffd".encode())
    actual = output([CLI, *args], data, env)
    seen = left_out = 0
    pairs = zip(expected.splitlines(), actual.splitlines(), strict=True)
    for want, got in pairs:
        (*others, uri), (*our_others, our_uri) = want.split(b"\t"), got.split(b"\t")
        if others != our_others:
            left_out += 1
        elif uri != our_uri:
            raise SystemExit(f"full URI differs, seed {seed}, desegment {desegment}\n{want}\n{got}")
        else:
            seen += uri != b""
    if seen < 1000 or left_out * 50 > len(expected.splitlines()):
        raise SystemExit(f"too few rows compared: {seen} with the field, {left_out} left out")
    return seen


def main():
    env = tshark_table.our_env()
    seeds = [int(seed) for seed in sys.argv[1:]] or [1, 2]
    runs = [(seed, desegment) for seed in seeds for desegment in ("TRUE", "FALSE")]
    with ThreadPoolExecutor() as pool:
        seen = sum(pool.map(lambda run: check(*run, env), runs))
    print(f"full request URIs: {seen} rows exact on {env['OXISHARK_COMPAT']}")


if __name__ == "__main__":
    main()

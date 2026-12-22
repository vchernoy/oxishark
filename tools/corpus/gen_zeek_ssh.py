#!/usr/bin/env python3
"""SSH connections for comparing oxiwatch's ssh.log with Zeek's, built byte by byte (stdlib only).

Nothing is encrypted for real: the version exchange and the key exchange are written as SSH sends
them in clear (RFC 4253, 5656, 4419), and the encrypted part is random bytes in segments of the
sizes an SSH server's authentication replies have, which is all Zeek looks at. Each scenario is its
own TCP connection: successful and failed logins (password, none, after a banner), compression,
servers that talk first, banners before the version line, SSH 1.99 and 1.5, line endings, banners
split over segments, algorithm negotiation that fails or differs per direction, the
Diffie-Hellman, group exchange and elliptic-curve key exchanges with RSA and Ed25519 host keys,
NEWKEYS and encrypted data in one segment, SSH on another port, a client that does not speak
SSH, missing handshakes, local and remote addresses, IPv6.
Usage: gen_zeek_ssh.py <outdir>                  (writes zeek_ssh.pcap)
       gen_zeek_ssh.py <outdir> --random <seed>  (writes zeek_ssh_random_<seed>.pcap)
"""

from __future__ import annotations

import os
import random
import struct
import sys

from gen_zeek_dns import Pcap, tcp

T0 = 1_700_400_000
FIN, SYN, RST, PSH, ACK = 0x01, 0x02, 0x04, 0x08, 0x10

CLIENT, SERVER = "10.5.0.10", "198.51.100.22"
CLIENT_BANNER = b"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13\r\n"
SERVER_BANNER = b"SSH-2.0-OpenSSH_8.9p1\r\n"


def string(b: bytes | str) -> bytes:
    if isinstance(b, str):
        b = b.encode()
    return struct.pack(">I", len(b)) + b


def namelist(names: list[str]) -> bytes:
    return string(",".join(names))


def packet(payload: bytes, block: int = 8, extra_pad: int = 0) -> bytes:
    """A binary packet as sent before encryption: length, padding length, payload, padding."""
    pad = block - (len(payload) + 5) % block
    if pad < 4:
        pad += block
    pad += extra_pad * block
    return struct.pack(">IB", len(payload) + pad + 1, pad) + payload + bytes(pad)


KEX = ["curve25519-sha256", "curve25519-sha256@libssh.org", "ecdh-sha2-nistp256"]
HOSTKEY = ["ssh-ed25519", "rsa-sha2-512", "rsa-sha2-256"]
CIPHER = ["chacha20-poly1305@openssh.com", "aes128-ctr", "aes256-gcm@openssh.com"]
MAC = ["umac-64-etm@openssh.com", "hmac-sha2-256-etm@openssh.com", "hmac-sha2-256"]
COMP = ["none", "zlib@openssh.com"]


def kexinit(
    kex=KEX,
    hostkey=HOSTKEY,
    c2s=CIPHER,
    s2c=None,
    mac=MAC,
    mac_s2c=None,
    comp=COMP,
    comp_s2c=None,
    cookie: bytes = b"\x11" * 16,
    languages: tuple[str, str] = ("", ""),
    extra_pad: int = 0,
) -> bytes:
    return packet(
        b"\x14"
        + cookie
        + namelist(kex)
        + namelist(hostkey)
        + namelist(c2s)
        + namelist(s2c if s2c is not None else c2s)
        + namelist(mac)
        + namelist(mac_s2c if mac_s2c is not None else mac)
        + namelist(comp)
        + namelist(comp_s2c if comp_s2c is not None else comp)
        + string(languages[0])
        + string(languages[1])
        + b"\x00\x00\x00\x00\x00",
        extra_pad=extra_pad,
    )


def ed25519_key(seed: int) -> bytes:
    return string("ssh-ed25519") + string(bytes((seed * 7 + i) & 0xFF for i in range(32)))


def rsa_key(seed: int) -> bytes:
    return (
        string("ssh-rsa")
        + string(b"\x01\x00\x01")
        + string(b"\x00" + bytes((seed + i * 3) & 0xFF for i in range(256)))
    )


def ecdh_init() -> bytes:
    return packet(b"\x1e" + string(b"\x04" * 32))


def ecdh_reply(key: bytes) -> bytes:
    return packet(
        b"\x1f"
        + string(key)
        + string(b"\x05" * 32)
        + string(string("ssh-ed25519") + string(b"\x06" * 64))
    )


def dh_init() -> bytes:
    return packet(b"\x1e" + string(b"\x00" + b"\x07" * 256))


def dh_reply(key: bytes) -> bytes:
    return packet(b"\x1f" + string(key) + string(b"\x08" * 256) + string(b"\x09" * 100))


def gex_request() -> bytes:
    return packet(b"\x22" + struct.pack(">III", 2048, 3072, 8192))


def gex_group() -> bytes:
    return packet(b"\x1f" + string(b"\x00" + b"\xff" * 384) + string(b"\x02"))


def gex_init() -> bytes:
    return packet(b"\x20" + string(b"\x0a" * 384))


def gex_reply(key: bytes) -> bytes:
    return packet(b"\x21" + string(key) + string(b"\x0b" * 384) + string(b"\x0c" * 100))


NEWKEYS = packet(b"\x15")


def mpint1(value: bytes) -> bytes:
    """An SSH 1 multiple-precision integer: its size in bits, then the bytes."""
    return struct.pack(">H", len(value) * 8) + value


def ssh1_public_key() -> bytes:
    return (
        b"\x33" * 8
        + struct.pack(">I", 768)
        + mpint1(b"\x01\x00\x01")
        + mpint1(b"\xc1" * 96)
        + struct.pack(">I", 1024)
        + mpint1(b"\x01\x00\x01")
        + mpint1(b"\xd2" * 128)
        + struct.pack(">III", 2, 0x48, 4)
    )


def ssh1_packet(msg_type: int, data: bytes) -> bytes:
    """An SSH 1 packet: length, padding to 8 bytes, type, data, a CRC (not checked by Zeek)."""
    length = len(data) + 5
    return struct.pack(">I", length) + bytes(8 - length % 8) + bytes([msg_type]) + data + b"crc!"


class Conn:
    """One TCP connection between a client and a server."""

    def __init__(
        self,
        p: Pcap,
        t: float,
        cport: int,
        sport: int = 22,
        client: str = CLIENT,
        server: str = SERVER,
        handshake: bool = True,
    ) -> None:
        self.p, self.t = p, t
        self.ends = [(client, cport), (server, sport)]
        self.seq = [1_000_000 + cport * 11, 5_000_000 + cport * 17]
        if handshake:
            self.pkt(0, SYN)
            self.seq[0] += 1
            self.pkt(1, SYN | ACK)
            self.seq[1] += 1
            self.pkt(0, ACK)

    def pkt(self, side: int, flags: int, data: bytes = b"", seq: int | None = None) -> None:
        (src, sp), (dst, dp) = self.ends[side], self.ends[1 - side]
        s = self.seq[side] if seq is None else seq
        self.t += 0.001
        self.p.add(self.t, tcp(src, sp, dst, dp, s, self.seq[1 - side], flags, data))

    def send(self, side: int, data: bytes, sizes: list[int] | None = None) -> None:
        """Sends `data`, cut into segments of `sizes` (the rest in one segment)."""
        rest = data
        for n in (sizes or []) + [len(data)]:
            if not rest:
                break
            piece, rest = rest[:n], rest[n:]
            self.pkt(side, PSH | ACK, piece)
            self.seq[side] += len(piece)

    def enc(self, side: int, *sizes: int) -> None:
        """Encrypted segments of the given sizes."""
        for n in sizes:
            self.send(side, bytes((n * 31 + i) & 0xFF for i in range(n)))

    def close(self) -> None:
        self.pkt(0, FIN | ACK)
        self.seq[0] += 1
        self.pkt(1, FIN | ACK)
        self.seq[1] += 1
        self.pkt(0, ACK)


def handshake(
    c: Conn,
    client_kex: bytes | None = None,
    server_kex: bytes | None = None,
    key: bytes | None = None,
    server_first: bool = True,
    reply=ecdh_reply,
    init=ecdh_init,
) -> None:
    """Banners, KEXINITs, the key exchange and NEWKEYS from both sides."""
    if server_first:
        c.send(1, SERVER_BANNER)
        c.send(0, CLIENT_BANNER)
    else:
        c.send(0, CLIENT_BANNER)
        c.send(1, SERVER_BANNER)
    c.send(0, client_kex or kexinit())
    c.send(1, server_kex or kexinit(cookie=b"\x22" * 16))
    c.send(0, init())
    c.send(1, reply(key or ed25519_key(c.ends[0][1])) + NEWKEYS)
    c.send(0, NEWKEYS)


def scenarios(p: Pcap) -> None:
    t = float(T0)
    port = 50000

    def conn(**kw) -> Conn:
        nonlocal t, port
        t += 30.0
        port += 1
        return Conn(p, t, port, **kw)

    # Password login that fails twice, then succeeds (service accept 52 bytes, failures 68,
    # success 36: the success message is 16 bytes shorter than the service accept).
    c = conn()
    handshake(c)
    c.enc(0, 52)
    c.enc(1, 52)
    for _ in range(3):
        c.enc(0, 116)
        c.enc(1, 68)
    c.enc(0, 116)
    c.enc(1, 36)
    c.enc(0, 100, 500)
    c.enc(1, 600, 1200)
    c.close()
    # Login with the "none" method: success right after the service accept.
    c = conn()
    handshake(c)
    c.enc(0, 44)
    c.enc(1, 44)
    c.enc(0, 60)
    c.enc(1, 28)
    c.close()
    # Failures only, then the client gives up.
    c = conn()
    handshake(c)
    c.enc(0, 52)
    c.enc(1, 52)
    for _ in range(4):
        c.enc(0, 116)
        c.enc(1, 84)
    c.close()
    # A pre-authentication banner (more than 256 bytes above the service accept) is skipped.
    c = conn()
    handshake(c)
    c.enc(0, 52)
    c.enc(1, 52)
    c.enc(0, 116)
    c.enc(1, 420)
    c.enc(1, 68)
    c.enc(0, 116)
    c.enc(1, 36)
    c.close()
    # Compression negotiated: Zeek gives no authentication result.
    c = conn()
    handshake(
        c,
        client_kex=kexinit(comp=["zlib@openssh.com", "none"]),
        server_kex=kexinit(comp=["zlib@openssh.com"], cookie=b"\x22" * 16),
    )
    c.enc(0, 52)
    c.enc(1, 52)
    c.enc(0, 116)
    c.enc(1, 36)
    c.close()
    # The server sends encrypted data before the client (ignored), no authentication seen.
    c = conn()
    handshake(c)
    c.enc(1, 64, 64)
    c.close()
    # Handshake only, connection reset.
    c = conn()
    handshake(c)
    c.pkt(0, RST | ACK)
    # The client speaks first; NEWKEYS and the first encrypted message in one segment.
    c = conn()
    c.send(0, CLIENT_BANNER)
    c.send(1, SERVER_BANNER)
    c.send(1, kexinit(cookie=b"\x22" * 16))
    c.send(0, kexinit())
    c.send(0, ecdh_init())
    c.send(1, ecdh_reply(ed25519_key(3)) + NEWKEYS)
    c.send(0, NEWKEYS + bytes(52))
    c.enc(1, 52)
    c.enc(0, 116)
    c.enc(1, 36)
    c.close()
    # Banner lines before the server's version, LF-only line endings, a banner split over
    # three segments, banner and KEXINIT in one segment.
    c = conn()
    c.send(1, b"Welcome to the server\r\nAuthorized use only\r\n" + SERVER_BANNER)
    c.send(0, b"SSH-2.0-PuTTY_Release_0.80\n")
    c.send(0, kexinit())
    c.send(1, kexinit(cookie=b"\x22" * 16))
    c.close()
    c = conn()
    c.send(1, b"SSH-2.0-dropbear_2022.83", [7, 9])
    c.send(1, b"\r\n" + kexinit(cookie=b"\x22" * 16))
    c.send(0, CLIENT_BANNER + kexinit())
    c.send(0, ecdh_init())
    c.send(1, ecdh_reply(ed25519_key(4)) + NEWKEYS)
    c.close()
    # A banner with a trailing space and comments, odd bytes, a CR without LF.
    c = conn()
    c.send(1, b"SSH-2.0-Server_1.0 some comment \xc3\xa9\r\n")
    c.send(0, b"SSH-2.0-client\tx\r\n")
    c.close()
    c = conn()
    c.send(1, b"SSH-2.0-crserver\r")
    c.send(0, b"SSH-2.0-crclient\r")
    c.send(0, b"\n")
    c.close()
    # Versions: 1.99 server with a 2.0 client, 1.5 server with a 2.0 client, 1.5 with 1.5,
    # 1.99 with 1.99, short version strings.
    for server, client in (
        (b"SSH-1.99-OpenSSH_3.9", b"SSH-2.0-OpenSSH_9.6"),
        (b"SSH-1.5-old", b"SSH-2.0-OpenSSH_9.6"),
        (b"SSH-2.0-OpenSSH_9.6", b"SSH-1.5-old"),
        (b"SSH-1.5-old", b"SSH-1.5-older"),
        (b"SSH-1.99-a", b"SSH-1.99-b"),
        (b"SSH-1.99-a", b"SSH-1.5-b"),
        (b"SSH-", b"SSH-2.0-x"),
        (b"SSH-3.0-future", b"SSH-2.0-x"),
    ):
        c = conn()
        c.send(1, server + b"\r\n")
        c.send(0, client + b"\r\n")
        c.close()
    # Algorithm negotiation: no common cipher; different MACs per direction; the client's
    # preference wins.
    c = conn()
    handshake(c, server_kex=kexinit(c2s=["3des-cbc"], cookie=b"\x22" * 16))
    c.close()
    c = conn()
    handshake(
        c,
        client_kex=kexinit(
            mac=["hmac-sha1", "hmac-sha2-256"], mac_s2c=["hmac-sha2-512", "hmac-sha1"]
        ),
        server_kex=kexinit(
            mac=["hmac-sha2-256", "hmac-sha1", "hmac-sha2-512"], cookie=b"\x22" * 16
        ),
    )
    c.close()
    c = conn()
    handshake(
        c,
        client_kex=kexinit(
            c2s=["aes256-ctr", "aes128-ctr"], hostkey=["rsa-sha2-256", "ssh-ed25519"]
        ),
        server_kex=kexinit(c2s=["aes128-ctr", "aes256-ctr"], cookie=b"\x22" * 16),
    )
    c.close()
    # Diffie-Hellman group 14 and group exchange with RSA host keys.
    c = conn()
    handshake(
        c,
        client_kex=kexinit(kex=["diffie-hellman-group14-sha256"], hostkey=["rsa-sha2-512"]),
        server_kex=kexinit(kex=["diffie-hellman-group14-sha256"], hostkey=["rsa-sha2-512"]),
        key=rsa_key(1),
        init=dh_init,
        reply=dh_reply,
    )
    c.enc(0, 52)
    c.enc(1, 52)
    c.enc(0, 116)
    c.enc(1, 36)
    c.close()
    c = conn()
    c.send(1, SERVER_BANNER)
    c.send(0, CLIENT_BANNER)
    c.send(0, kexinit(kex=["diffie-hellman-group-exchange-sha256"], hostkey=["ssh-rsa"]))
    c.send(1, kexinit(kex=["diffie-hellman-group-exchange-sha256"], hostkey=["ssh-rsa"]))
    c.send(0, gex_request())
    c.send(1, gex_group())
    c.send(0, gex_init())
    c.send(1, gex_reply(rsa_key(2)) + NEWKEYS)
    c.send(0, NEWKEYS)
    c.close()
    # A key exchange algorithm Zeek does not know, and no common one.
    for kex in (["sntrup761x25519-sha512@openssh.com"], ["kex-strange@example.com"]):
        c = conn()
        handshake(c, client_kex=kexinit(kex=kex), server_kex=kexinit(kex=kex))
        c.close()
    c = conn()
    handshake(c, server_kex=kexinit(kex=["diffie-hellman-group1-sha1"]))
    c.close()
    # Extra padding blocks; languages set; the client sends its key exchange before the
    # server's KEXINIT arrives.
    c = conn()
    c.send(1, SERVER_BANNER)
    c.send(0, CLIENT_BANNER)
    c.send(0, kexinit(languages=("en", "")))
    c.send(1, kexinit(cookie=b"\x22" * 16, extra_pad=3))
    c.send(0, ecdh_init())
    c.send(1, ecdh_reply(ed25519_key(5)) + NEWKEYS)
    c.send(0, NEWKEYS)
    c.close()
    c = conn()
    c.send(1, SERVER_BANNER)
    c.send(0, CLIENT_BANNER)
    c.send(0, kexinit() + ecdh_init())
    c.send(1, kexinit(cookie=b"\x22" * 16))
    c.send(1, ecdh_reply(ed25519_key(6)) + NEWKEYS)
    c.close()
    # SSH on another port (found by Zeek's signatures), the client first there too.
    c = conn(sport=2222)
    handshake(c)
    c.enc(0, 52)
    c.enc(1, 52)
    c.enc(0, 116)
    c.enc(1, 36)
    c.close()
    c = conn(sport=2223)
    c.send(0, CLIENT_BANNER)
    c.send(1, SERVER_BANNER)
    c.send(0, kexinit())
    c.send(1, kexinit(cookie=b"\x22" * 16))
    c.close()
    # Lower-case "ssh-" on port 22 and on another port.
    c = conn()
    c.send(1, b"ssh-2.0-lower\r\n")
    c.send(0, b"ssh-2.0-lower\r\n")
    c.close()
    c = conn(sport=2224)
    c.send(1, b"ssh-2.0-lower\r\n")
    c.send(0, b"SSH-2.0-upper\r\n")
    c.close()
    # Something else on port 22: HTTP from the client, a server that only greets.
    c = conn()
    c.send(0, b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
    c.send(1, b"HTTP/1.1 400 Bad Request\r\n\r\n")
    c.close()
    c = conn()
    c.send(1, SERVER_BANNER)
    c.close()
    # No handshake seen (the capture starts later), no SYN-ACK.
    c = conn(handshake=False)
    c.send(1, SERVER_BANNER)
    c.send(0, CLIENT_BANNER)
    c.close()
    c = conn(handshake=False)
    c.pkt(0, SYN)
    c.seq[0] += 1
    c.send(0, CLIENT_BANNER)
    c.close()
    # SSH 1.5 on both sides: the server's public key and the client's session key.
    c = conn()
    c.send(1, b"SSH-1.5-OpenSSH_2.0\n")
    c.send(0, b"SSH-1.5-client\n")
    c.send(1, ssh1_packet(2, ssh1_public_key()))
    c.send(0, ssh1_packet(3, b"\x03" + b"\x44" * 8 + mpint1(b"\x55" * 128) + b"\x00\x00\x00\x00"))
    c.enc(0, 40)
    c.enc(1, 40)
    c.close()
    # Local and remote addresses (Zeek's private address space counts as local, documentation
    # ranges included): a remote client to a local server, a local client to a remote server,
    # both remote, IPv6.
    for client, server in (
        ("11.2.3.4", "192.168.1.22"),
        ("192.168.1.5", "11.0.0.22"),
        ("11.2.3.4", "11.9.9.22"),
        ("2001:db8:5::10", "2600:5::22"),
        ("2600:5::10", "fd00::22"),
    ):
        c = conn(client=client, server=server)
        handshake(c)
        c.enc(0, 52)
        c.enc(1, 52)
        c.enc(0, 116)
        c.enc(1, 36)
        c.close()


def random_scenarios(p: Pcap, seed: int) -> None:
    """Random SSH conversations: random banners, algorithm lists, segment boundaries and
    authentication reply sizes, now and then damaged."""
    rnd = random.Random(seed)
    t = float(T0)
    pool_kex = KEX + ["diffie-hellman-group14-sha256", "diffie-hellman-group-exchange-sha256", "x"]
    for i in range(300):
        t += 30.0
        c = Conn(p, t, 40000 + i, sport=rnd.choice([22, 22, 22, 2022]))

        def pick(pool: list[str]) -> list[str]:
            return rnd.sample(pool, rnd.randint(1, len(pool)))

        kex_c, kex_s = pick(pool_kex), pick(pool_kex)
        comp = pick(COMP)
        ck = kexinit(kex=kex_c, hostkey=pick(HOSTKEY), c2s=pick(CIPHER), mac=pick(MAC), comp=comp)
        sk = kexinit(
            kex=kex_s, hostkey=pick(HOSTKEY), c2s=pick(CIPHER), mac=pick(MAC), comp=pick(COMP)
        )
        common = [k for k in kex_c if k in kex_s]
        k = common[0] if common else ""
        if k.startswith("diffie-hellman-group-exchange"):
            init, reply, pre = (
                gex_init(),
                gex_reply(rsa_key(i)),
                [(0, gex_request()), (1, gex_group())],
            )
        elif k.startswith("diffie-hellman"):
            init, reply, pre = dh_init(), dh_reply(rsa_key(i)), []
        else:
            init, reply, pre = ecdh_init(), ecdh_reply(ed25519_key(i)), []
        sb = rnd.choice(
            [SERVER_BANNER, b"SSH-1.99-x\r\n", b"Hello\r\n" + SERVER_BANNER, b"SSH-2.0-y\n"]
        )
        cb = rnd.choice([CLIENT_BANNER, b"SSH-2.0-z\n", b"SSH-1.5-q\r\n"])
        msgs = [
            (1, sb),
            (0, cb),
            (0, ck),
            (1, sk),
            *pre,
            (0, init),
            (1, reply + NEWKEYS),
            (0, NEWKEYS),
        ]
        if rnd.random() < 0.2:
            msgs[0], msgs[1] = msgs[1], msgs[0]
        if rnd.random() < 0.1:
            msgs = msgs[: rnd.randint(1, len(msgs))]
        for side, clean in msgs:
            data = clean
            if rnd.random() < 0.05:
                damaged = bytearray(clean)
                damaged[rnd.randrange(len(damaged))] = rnd.randrange(256)
                data = bytes(damaged)
            sizes = [rnd.randint(1, max(1, len(data))) for _ in range(rnd.randint(0, 2))]
            c.send(side, data, sizes)
        if rnd.random() < 0.8:
            accept = rnd.choice([28, 44, 52, 60])
            c.enc(0, 52)
            c.enc(1, accept)
            fail = rnd.choice([accept + 16, accept + 32, accept + 300])
            for _ in range(rnd.randint(0, 4)):
                c.enc(0, 116)
                c.enc(1, rnd.choice([fail, fail, accept - 16, 400]))
        if rnd.random() < 0.9:
            c.close()


def main() -> int:
    out = sys.argv[1] if len(sys.argv) > 1 else "."
    os.makedirs(out, exist_ok=True)
    p = Pcap()
    if len(sys.argv) > 3 and sys.argv[2] == "--random":
        seed = int(sys.argv[3])
        random_scenarios(p, seed)
        p.write(os.path.join(out, f"zeek_ssh_random_{seed}.pcap"))
        return 0
    scenarios(p)
    p.write(os.path.join(out, "zeek_ssh.pcap"))
    return 0


if __name__ == "__main__":
    sys.exit(main())

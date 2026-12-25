#!/usr/bin/env python3
"""More TLS handshakes for corpus/synthetic (issues #618 and #567).

Real handshakes against a local `openssl s_server` / `s_client` on the loopback interface (needs
root or CAP_NET_RAW, tshark and openssl). Each capture is kept as recorded (the random values and
the keys differ on every run, so run this once and commit the files). They cover what
gen_tls_dissect.py does not: RSA and DHE key exchange, resumption, a HelloRetryRequest, client
certificates, alerts and other ALPN values, a stapled OCSP response, handshake messages cut into
small records, pre-shared keys, SRP and Next Protocol Negotiation.

  gen_tls_fields.py [OUTDIR [NAME...]]     default corpus/synthetic, all captures
"""

import os
import signal
import subprocess
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
OUT = sys.argv[1] if len(sys.argv) > 1 else os.path.join(ROOT, "corpus", "synthetic")


def keypair(tmp, name, kind, cn):
    key, cert = os.path.join(tmp, f"{name}.key"), os.path.join(tmp, f"{name}.pem")
    if not os.path.exists(cert):
        newkey = (
            ["rsa:2048"] if kind == "rsa" else ["ec", "-pkeyopt", "ec_paramgen_curve:prime256v1"]
        )
        subprocess.run(
            ["openssl", "req", "-x509", "-newkey", *newkey, "-nodes", "-keyout", key]
            + ["-out", cert, "-days", "3650", "-subj", f"/CN={cn}"],
            check=True,
            capture_output=True,
        )
    return key, cert


def record(path, port, tmp, server_args, clients, kind="ec", client_cert=False):
    """Records one run of `s_server` and one or more `s_client` command lines (a list of argument
    lists, run one after the other)."""
    key, cert = keypair(tmp, f"srv_{kind}", kind, "example.test")
    ckey, ccert = keypair(tmp, "client", "ec", "client.test")
    cap = subprocess.Popen(
        ["tshark", "-q", "-i", "lo", "-f", f"tcp port {port}", "-F", "pcap", "-w", path],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        text=True,
    )
    for line in cap.stderr:
        if "Capturing on" in line:
            break
    time.sleep(0.5)
    extra = ["-Verify", "1", "-CAfile", ccert, "-verify_return_error"] if client_cert else []
    srv = subprocess.Popen(
        ["openssl", "s_server", "-accept", str(port), "-cert", cert, "-key", key, "-www"]
        + extra
        + server_args,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    time.sleep(0.5)
    for client in clients:
        args = [*client, "-cert", ccert, "-key", ckey] if client_cert else client
        proc = subprocess.Popen(
            ["openssl", "s_client", "-connect", f"127.0.0.1:{port}", *args],
            stdin=subprocess.PIPE,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        # The input is closed late, so that the session tickets of TLS 1.3 arrive first.
        proc.stdin.write(b"GET / HTTP/1.0\r\n\r\n")
        proc.stdin.flush()
        time.sleep(0.8)
        proc.stdin.close()
        proc.wait(timeout=20)
        time.sleep(0.4)
    srv.terminate()
    srv.wait()
    time.sleep(0.3)
    cap.send_signal(signal.SIGINT)
    cap.wait(timeout=10)


def authority(tmp):
    """A CA (ca.pem), a server certificate with the usual extensions (kind "leaf"), an OCSP
    response for it and an SRP verifier file."""

    def run(*args, data=None):
        args = ["openssl", *args]
        subprocess.run(args, check=True, capture_output=True, cwd=tmp, input=data)

    def write(name, text):
        with open(os.path.join(tmp, name), "w", encoding="ascii") as f:
            f.write(text)

    subject = "/C=US/ST=CA/O=Example/CN=example.org"
    new, days = ["-newkey", "rsa:2048", "-nodes", "-keyout"], ["-days", "3650"]
    ca_name = "/C=US/O=Example Org/CN=Test CA"
    run("req", "-x509", *new, "ca.key", "-out", "ca.pem", *days, "-subj", ca_name)
    run("req", *new, "srv_leaf.key", "-out", "leaf.csr", "-subj", subject)
    write(
        "leaf.cnf",
        "subjectAltName=DNS:example.org,DNS:*.example.org,IP:10.0.0.1\n"
        "keyUsage=critical,digitalSignature,keyEncipherment\n"
        "extendedKeyUsage=serverAuth,clientAuth\n"
        "basicConstraints=critical,CA:FALSE\n"
        "authorityKeyIdentifier=keyid,issuer\n"
        "subjectKeyIdentifier=hash\n"
        "crlDistributionPoints=URI:http://crl.example.org/a.crl\n"
        "authorityInfoAccess=OCSP;URI:http://ocsp.example.org/,caIssuers;URI:http://ca.example.org/\n"
        "certificatePolicies=1.2.3.4,2.23.140.1.2.1\n",
    )
    sign = ["-CA", "ca.pem", "-CAkey", "ca.key", "-set_serial", "0x1234567890abcdef"]
    run(
        "x509",
        "-req",
        "-in",
        "leaf.csr",
        *sign,
        *days,
        "-extfile",
        "leaf.cnf",
        "-out",
        "srv_leaf.pem",
    )
    write("index.txt", f"V\t360101000000Z\t\t1234567890ABCDEF\tunknown\t{subject}\n")
    run("ocsp", "-issuer", "ca.pem", "-cert", "srv_leaf.pem", "-reqout", "req.der")
    signer = ["-CA", "ca.pem", "-rsigner", "ca.pem", "-rkey", "ca.key"]
    run("ocsp", "-index", "index.txt", *signer, "-reqin", "req.der", "-respout", "ocsp.der")
    write("srp.v", "")
    run("srp", "-srpvfile", "srp.v", "-add", "-passout", "pass:pw", "user1")


def main():
    os.makedirs(OUT, exist_ok=True)
    with tempfile.TemporaryDirectory() as tmp:
        sess12, sess13 = os.path.join(tmp, "s12"), os.path.join(tmp, "s13")
        sni = ["-servername", "example.org"]
        authority(tmp)
        ca = ["-cert_chain", os.path.join(tmp, "ca.pem")]
        psk = ["-tls1_2", "-psk", "abcd", "-cipher", "RSA-PSK-AES128-GCM-SHA256"]
        dhe_psk = ["-tls1_2", "-psk", "abcd", "-cipher", "DHE-PSK-AES128-GCM-SHA256"]
        runs = {
            # name: (port, kind, server args, [client args...], client certificate)
            "tlsf_12_rsa": (
                443,
                "rsa",
                ["-tls1_2", "-cipher", "AES128-GCM-SHA256"],
                [["-tls1_2", *sni]],
                False,
            ),
            "tlsf_12_dhe": (
                443,
                "rsa",
                ["-tls1_2", "-cipher", "DHE-RSA-AES256-GCM-SHA384"],
                [["-tls1_2", *sni]],
                False,
            ),
            "tlsf_12_ecdhe_rsa": (
                443,
                "rsa",
                ["-tls1_2"],
                [["-tls1_2", *sni, "-alpn", "http/1.1"]],
                False,
            ),
            "tlsf_12_resume": (
                443,
                "ec",
                ["-tls1_2"],
                [["-tls1_2", "-sess_out", sess12, *sni], ["-tls1_2", "-sess_in", sess12, *sni]],
                False,
            ),
            "tlsf_13_resume": (
                443,
                "ec",
                ["-tls1_3"],
                [["-tls1_3", "-sess_out", sess13, *sni], ["-tls1_3", "-sess_in", sess13, *sni]],
                False,
            ),
            "tlsf_13_hrr": (
                443,
                "ec",
                ["-tls1_3", "-groups", "P-384"],
                [["-tls1_3", "-groups", "X25519:P-384", *sni]],
                False,
            ),
            "tlsf_12_clientcert": (443, "ec", ["-tls1_2"], [["-tls1_2", *sni]], True),
            "tlsf_alert_version": (
                443,
                "ec",
                ["-tls1_3"],
                [["-tls1_2", "-cipher", "DEFAULT@SECLEVEL=0", *sni]],
                False,
            ),
            "tlsf_alert_unknown_ca": (
                443,
                "ec",
                ["-tls1_2"],
                [["-tls1_2", "-verify_return_error", *sni]],
                False,
            ),
            "tlsf_13_nogroups": (
                9443,
                "ec",
                ["-tls1_3"],
                [["-tls1_3", "-groups", "P-256:P-521", "-alpn", "h2,http/1.1"]],
                False,
            ),
        }
        runs.update(
            {
                "tlsf_12_ocsp": (
                    443,
                    "leaf",
                    ["-tls1_2", "-status_file", os.path.join(tmp, "ocsp.der"), *ca],
                    [["-tls1_2", "-status", *sni]],
                    False,
                ),
                "tlsf_12_fragments": (
                    443,
                    "leaf",
                    ["-tls1_2", "-max_send_frag", "512", *ca],
                    [["-tls1_2", "-maxfraglen", "512", *sni]],
                    False,
                ),
                "tlsf_12_rsa_psk": (
                    443,
                    "rsa",
                    [*psk, "-psk_hint", "a hint"],
                    [[*psk, "-psk_identity", "me"]],
                    False,
                ),
                "tlsf_12_dhe_psk": (
                    443,
                    "rsa",
                    [*dhe_psk, "-psk_hint", "a hint"],
                    [[*dhe_psk, "-psk_identity", "me"]],
                    False,
                ),
                "tlsf_12_srp": (
                    443,
                    "rsa",
                    ["-tls1_2", "-srpvfile", os.path.join(tmp, "srp.v"), "-cipher", "SRP"],
                    [["-tls1_2", "-srpuser", "user1", "-srppass", "pass:pw", "-cipher", "SRP"]],
                    False,
                ),
                "tlsf_12_npn": (
                    443,
                    "ec",
                    ["-tls1_2", "-nextprotoneg", "http/1.1,foo"],
                    [["-tls1_2", "-nextprotoneg", "foo", *sni]],
                    False,
                ),
            }
        )
        for name, (port, kind, sa, ca, cc) in runs.items():
            if sys.argv[2:] and name not in sys.argv[2:]:
                continue
            path = os.path.join(OUT, f"{name}.pcap")
            record(path, port, tmp, sa, ca, kind, cc)
            print(name, os.path.getsize(path), "bytes")


if __name__ == "__main__":
    main()

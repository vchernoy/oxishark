"""Check offline --log-level syntax, diagnostics and stdout isolation."""

import subprocess

import tshark_table
from raw_json import CLI, ROOT


def domains(data, env, base):
    # Domain names depend on the executable. Compare the selection rules
    # using a startup domain when installed and the local Capture log.
    old = env["OXISHARK_COMPAT"].startswith("4.0")
    name = "Main" if old else "Plugins"
    marker = f"[{name} ".encode()
    args = ["--log-level=debug", *base]
    startup = subprocess.run(
        ["tshark", *args], input=data, env=env, capture_output=True, check=True
    )
    cases = (
        ("", True),
        ("!", True),
        (",", old),
        ("d", True),
        ("!d", False),
        ("other", False),
        ("!other", True),
        ("other,d", True),
        ("other;d", True),
        ("!other,d", False),
        ("other,!d", False),
        (" d", False),
        ("d ", False),
        ("d*", False),
        ("other:d", False),
    )

    def run(tool, domain, pattern):
        value = pattern.replace("d", domain.lower())
        return subprocess.run(
            [tool, "--log-domains", "other", *args, "--log-domains=" + value],
            input=data,
            env=env,
            capture_output=True,
            check=True,
        )

    for pattern, expected in cases:
        ref, got = run("tshark", name, pattern), run(CLI, "Capture", pattern)
        if marker in startup.stderr and (marker in ref.stderr) != expected:
            raise SystemExit(f"Reference log selection changed for {pattern!r}")
        if ref.stdout != got.stdout or (b"[Capture INFO]" in got.stderr) != expected:
            raise SystemExit(f"Log selection differs for {pattern!r}")
    bad = subprocess.run(
        [CLI, *args, "--log-domains=!Capture"],
        input=b"invalid capture" * 5,
        env=env,
        capture_output=True,
        check=False,
    )
    if not bad.returncode or not bad.stderr or b"[Capture INFO]" in bad.stderr:
        raise SystemExit("Capture errors must remain visible")


def check():
    env = tshark_table.our_env()
    data = (ROOT / "corpus/synthetic/dns_basic.pcap").read_bytes()
    base = ["-nr-", "-Tfields", "-eframe.number", "-eudp.srcport"]
    cases = []
    for level in ("error", "critical", "warning", "message", "info", "debug", "noisy", "InFo"):
        verbose = level.lower() in ("info", "debug", "noisy")
        cases.append((["--log-level", level, *base], verbose))
        cases.append(([*base, f"--log-level={level}"], verbose))
    cases.extend(
        [
            (["--log-level=noisy", *base, "--log-level", "error"], False),
            (["--log-level", "error", *base, "--log-level=debug"], True),
            (["--log-level=info", "-nr-", "-Tjson", "-eudp.srcport"], True),
        ]
    )
    for args, verbose in cases:
        ref, got = [
            subprocess.run([exe, *args], input=data, env=env, capture_output=True, check=True)
            for exe in ("tshark", CLI)
        ]
        if ref.stdout != got.stdout or (b"[Capture INFO]" in got.stderr) != verbose:
            raise SystemExit(f"Log threshold or stdout differs for {args}")
    domains(data, env, base)
    errors = [["--log-level"], ["--log-domains"]]
    errors.extend(
        [f"--log-level={value}"] for value in ("", "fatal", "trace", "1", "warn", "info ")
    )
    for opts in errors:
        ref, got = [
            subprocess.run(
                [exe, *base, *opts], input=data, env=env, capture_output=True, check=False
            )
            for exe in ("tshark", CLI)
        ]
        first = next(line for line in ref.stderr.splitlines() if line.startswith(b"tshark:"))
        if (
            ref.returncode != 1
            or got.returncode != 1
            or ref.stdout != got.stdout
            or (got.stderr.splitlines()[0] != first.replace(b"tshark:", b"oxishark:"))
        ):
            raise SystemExit(f"Log diagnostic differs for {opts}")
    print(f"Log level: {len(cases)} outputs, {len(errors)} diagnostics on {env['OXISHARK_COMPAT']}")


if __name__ == "__main__":
    check()

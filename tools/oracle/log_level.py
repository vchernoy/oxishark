"""Check offline --log-level syntax, diagnostics and stdout isolation."""

import subprocess

import tshark_table
from raw_json import CLI, ROOT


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
    errors = [["--log-level"]]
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

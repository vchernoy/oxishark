"""Check offline --log-level syntax, diagnostics and stdout isolation."""

import subprocess
import tempfile
from pathlib import Path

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


def log_files(data, env, base):
    with tempfile.TemporaryDirectory() as folder:
        directory = Path(folder)
        for i, (options, enabled) in enumerate(
            [
                ([], False),
                (["--log-level=debug"], True),
                (["--log-level=info", "--log-domains=Capture"], True),
                (["--log-level=debug", "--log-domains=!Capture"], False),
            ]
        ):
            outputs = []
            for exe, tag in (("tshark", "reference"), (CLI, "ours")):
                path = directory / f"{tag}-{i}"
                opt = ["--log-file", str(path)] if i % 2 == 0 else [f"--log-file={path}"]
                run = subprocess.run(
                    [exe, *opt, *options, *base],
                    input=data,
                    env=env,
                    capture_output=True,
                    check=True,
                )
                outputs.append(run.stdout)
                log = path.read_bytes()
                if tag == "ours" and (log != run.stderr or (b"[Capture INFO]" in log) != enabled):
                    raise SystemExit("log file must mirror selected diagnostics")
                if tag == "reference" and i == 1 and log and not run.stderr:
                    raise SystemExit("unexpected suppression of reference stderr")
            if outputs[0] != outputs[1]:
                raise SystemExit("log option changed packet output")
        old = directory / "existing"
        old.write_bytes(b"keep")
        new = directory / "unused"
        for extra in (["--log-file", str(old)], ["--log-file", str(new), "--log-file", str(old)]):
            result = subprocess.run(
                [CLI, *extra, *base], input=data, env=env, capture_output=True, check=False
            )
            if (
                not result.returncode
                or result.stdout
                or old.read_bytes() != b"keep"
                or new.exists()
            ):
                raise SystemExit("log path collision")
        return str(directory / "missing" / "file")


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
    missing = log_files(data, env, base)
    errors = [
        ["--log-level"],
        ["--log-domains"],
        ["--log-file"],
        ["--log-file", ""],
        ["--log-file", missing],
    ]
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
            raise SystemExit(
                f"Log diagnostic differs on {env['OXISHARK_COMPAT']} for {opts}: "
                f"{ref.returncode} {first!r} vs {got.returncode} {got.stderr[:180]!r}"
            )
    print(f"Log level: {len(cases)} outputs, {len(errors)} diagnostics on {env['OXISHARK_COMPAT']}")


if __name__ == "__main__":
    check()

"""Bounded reference-only evidence for the two remaining OpenVPN edge misses (#726).

No OxiShark compatibility claim: these are observations of the reference binary
on committed synthetic input and a separate set of artificial boundary controls.
"""

import struct
import subprocess
from hashlib import sha256
from pathlib import Path

from ntp import packet

ROOT = Path(__file__).resolve().parents[2]
OUTPUT_LIMIT = 8 * 1024
# The first template is the complete UDP payload of edge frame 155. The second
# uses only the seven captured bytes of frame 178 followed by artificial zeros;
# it is NOT a reconstruction of that frame's uncaptured bytes.
TEMPLATES = (
    bytes.fromhex(
        "3f5601000000000200010001"
        "c00c000100010000003c000401020304"
        "c00c000100010000003c000401020304"
        "c00c000100010000003c000401020304"
        "c00c000100010000003c000401020304"
    ),
    bytes.fromhex("83718583000100") + bytes(23),
)


def boundary_capture():
    """Return a bounded PCAP and its ordered (template, cap, wire) case identities."""
    data = bytearray(struct.pack("<IHH4I", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
    rows = []
    for payload in TEMPLATES:
        for size in sorted({*range(13), 16, 20, 24, 28, 30, 32, 40, 48, 64, len(payload)}):
            if size > len(payload):
                continue
            # Different source port for every row to avoid sharing UDP conversation state.
            src = 30000 + len(rows)
            rows.append((payload[0], size, size))
            data.extend(packet(True, src, 1194, payload[:size]))
            if size < len(payload):
                src = 30000 + len(rows)
                rows.append((payload[0], size, len(payload)))
                data.extend(packet(True, src, 1194, payload, size))
    return bytes(data), rows


def reference_output(data, env, flags):
    args = ["tshark", "-nr", "-", *flags]
    try:
        result = subprocess.run(
            args, input=data, env=env, capture_output=True, timeout=15, check=False
        )
    except (OSError, subprocess.SubprocessError) as error:
        print(f"#726 OpenVPN reference unavailable {args!r}: {type(error).__name__}")
        return None
    if result.returncode:
        print(
            f"#726 OpenVPN reference unavailable {args!r}: status={result.returncode}, "
            f"stderr prefix={result.stderr[:512]!r}"
        )
        return None
    return result.stdout


def original_trees(data, env):
    """The full original input is retained for both verbose and hierarchy commands."""
    print(f"#726 OpenVPN original edge_seed100.pcap sha256={sha256(data).hexdigest()}")
    for frame in (155, 178):
        for flags in (
            ["-Y", f"frame.number == {frame}", "-V"],
            ["-q", "-z", f"io,phs,frame.number=={frame}"],
        ):
            out = reference_output(data, env, flags)
            if not out:
                print(f"#726 OpenVPN original frame {frame} unavailable: {flags!r}")
                continue
            print(
                f"#726 OpenVPN original frame {frame} {flags!r}: bytes={len(out)} "
                f"sha256={sha256(out).hexdigest()} truncated={len(out) > OUTPUT_LIMIT}"
            )
            print(f"#726 OpenVPN original bytes: {out[:OUTPUT_LIMIT]!r}")


def selected_frames(raw, count):
    """Reject invalid frame identities; an empty selection is valid evidence."""
    lines = raw.splitlines()
    if any(not line.isdigit() for line in lines):
        raise ValueError("non-numeric frame identity")
    frames = [int(line) for line in lines]
    if frames != sorted(set(frames)) or any(not 1 <= frame <= count for frame in frames):
        raise ValueError("duplicate, unordered or out-of-range frame")
    return set(frames)


def boundary_evidence(env):
    data, rows = boundary_capture()
    print(
        f"#726 OpenVPN artificial boundaries: {len(rows)} cases "
        f"sha256={sha256(data).hexdigest()}"
    )
    selections = []
    for expr in ("openvpn", "_ws.malformed", "_ws.short"):
        raw = reference_output(data, env, ["-Y", expr, "-Tfields", "-eframe.number"])
        if raw is None:
            return
        try:
            selections.append(selected_frames(raw, len(rows)))
        except ValueError as error:
            print(f"#726 OpenVPN boundary selection unavailable {expr}: {error}")
            return
    print(
        "#726 OpenVPN artificial matrix: frame template captured reported protocol malformed short"
    )
    for frame, (template, captured, reported) in enumerate(rows, 1):
        flags = " ".join(str(int(frame in selection)) for selection in selections)
        print(f"   {frame} 0x{template:02x} {captured} {reported} {flags}")


def observe(env):
    # Fixed synthetic source only, never an arbitrary user capture.
    env = dict(env, LC_ALL="C", TZ="UTC")
    print(f"#726 OpenVPN reference version {env['OXISHARK_COMPAT']}")
    data = (ROOT / "corpus/synthetic/edge_seed100.pcap").read_bytes()
    original_trees(data, env)
    boundary_evidence(env)

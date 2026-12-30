"""Bounded reference-only evidence for the OpenVPN edge misses (#726).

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

# Public field reference: https://www.wireshark.org/docs/dfref/o/openvpn.html
LAYOUT_FIELDS = (
    "frame.number",
    "openvpn.hmac",
    "openvpn.mpidarraylength",
    "openvpn.mpidarrayelement",
    "openvpn.rsessionid",
    "openvpn.mpid",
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


def control_layout_capture():
    """Isolate alternative count locations and wire/snapshot boundaries.

    The byte positions 9 and 37 are hypotheses, not a parser or a claim that
    these artificial packets are valid OpenVPN traffic. The reference fields
    will tell us which layout, if either, the binary actually read.
    """
    data = bytearray(struct.pack("<IHH4I", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
    rows = []

    def add(case, payload, cuts):
        for cut in sorted({*cuts, len(payload)}):
            rows.append((case, cut, cut))
            data.extend(packet(True, 31000 + len(rows) - 1, 1194, payload[:cut]))
            if cut < len(payload):
                rows.append((case, cut, len(payload)))
                data.extend(packet(True, 31000 + len(rows) - 1, 1194, payload, cut))

    # Hold the actual frame-155 prefix constant and vary the byte which the
    # verbose 4.6.4 output read as the 60-element array length. Test both
    # complete-wire cuts and snapshots of otherwise identical payloads.
    original = TEMPLATES[0]
    for count in (0, 1, 2, 8, 9, 10, 60, 255):
        payload = original[:37] + bytes([count]) + original[38:]
        add(f"edge-count37={count}", payload, (37, 38, 42, 46, 74))
    # Independently alter the first byte after the session ID, which could
    # instead be a count in another layout, without changing total length.
    for first in (0, 2, 255):
        for count in (0, 1, 60):
            payload = original[:9] + bytes([first]) + original[10:37] + bytes([count])
            add(f"edge-byte9={first}-count37={count}", payload + original[38:], ())

    # Synthetic control-shaped messages with/without a proposed authentication
    # prefix, an explicit ID array and a remote-session/message ID tail. These
    # are controls for the reference heuristic, not authenticated messages.
    for auth in (False, True):
        prefix = original[:9]
        if auth:
            prefix += bytes(range(20)) + struct.pack(">II", 1, 1_700_000_000)
        for count in (0, 1, 2, 9, 10):
            payload = prefix + bytes([count])
            payload += b"".join(struct.pack(">I", n + 1) for n in range(count))
            if count:
                payload += bytes.fromhex("0102030405060708")
            payload += struct.pack(">I", 3)
            layout = "auth" if auth else "plain"
            add(f"{layout}-shape-count={count}", payload, (len(payload) - 1,))
    return bytes(data), rows


def layout_selector_capture():
    """Vary the apparent plain count/first ID independently of the alternate count.

    The 4.6.4 control-layout experiment selected offset 37 with the edge
    prefix but offset 9 with the constructed plain messages and with byte 9
    zero. A first-ID value or the remaining length may influence that
    choice. These are controlled inputs, not an inferred reference rule.
    """
    data = bytearray(struct.pack("<IHH4I", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
    rows = []
    original = TEMPLATES[0]

    def add(name, payload, captured=None):
        reported = len(payload)
        if captured is None:
            captured = reported
        data.extend(packet(True, 32000 + len(rows), 1194, payload, captured))
        rows.append((name, captured, reported))

    def edge(count9, first_id, count37):
        return (
            original[:9]
            + struct.pack(">BI", count9, first_id)
            + original[14:37]
            + bytes([count37])
            + original[38:]
        )

    # Hold the wire length, rest of the edge prefix and alternate count
    # constant. Probe each successive high byte of the apparent first ID
    # as well as the original ID (0x0001c00c) and zero.
    for count9 in (0, 1, 2, 10, 60, 255):
        for first_id in (
            0,
            1,
            255,
            256,
            65535,
            65536,
            0x0001C00C,
            0xFFFFFF,
            0x1000000,
            0xFFFFFFFF,
        ):
            add(f"edge-count9={count9}-id={first_id:08x}-count37=60", edge(count9, first_id, 60))

    # Repeat the two contrasting candidate IDs at length boundaries, with a
    # zero or nonzero alternate count. Complete packets and snapshots have
    # the same captured prefix but different reported lengths.
    for first_id in (1, 0x0001C00C):
        for count37 in (0, 60):
            payload = edge(1, first_id, count37)
            name = f"length-count9=1-id={first_id:08x}-count37={count37}"
            for length in (14, 26, 37, 38):
                add(name, payload[:length])
                add(name, payload, length)
            add(name, payload)

    # Controls with an explicit plain ID array and tail, then a padded
    # variant having the same bytes up to the apparent plain message ID.
    for count9 in (1, 2):
        for first_id in (1, 0x0001C00C):
            payload = original[:9] + struct.pack(">BI", count9, first_id)
            if count9 == 2:
                payload += struct.pack(">I", 2)
            payload += bytes(range(1, 9)) + struct.pack(">I", 3)
            name = f"plain-count9={count9}-id={first_id:08x}"
            add(name, payload)
            padded = bytearray(payload.ljust(len(original), b"\0"))
            padded[37] = 60
            add(name + "-padded-count37=60", padded)
    return bytes(data), rows


def id_pattern_capture():
    """Isolate first-ID zero/nonzero positions, magnitudes, count and tail.

    The candidate layout rule is evaluated only after the reference returns
    its fields. Both tails have the same wire length and alternate count.
    Neither is a claim about valid or authenticated traffic.
    """
    data = bytearray(struct.pack("<IHH4I", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
    rows = []
    original = TEMPLATES[0]

    def add(tail, count, first_id):
        payload = bytearray(original)
        payload[9:14] = bytes([count]) + first_id
        if tail == "plain":
            # A remote-session ID and message ID, followed by zero padding.
            # This alternative tail is used with count one only.
            payload[14:] = (bytes(range(1, 9)) + struct.pack(">I", 3)).ljust(62, b"\0")
        payload[37] = 60
        name = f"{tail}-count9={count}-id={first_id.hex()}"
        rows.append((name, len(payload), len(payload)))
        data.extend(packet(True, 33000 + len(rows) - 1, 1194, payload))

    # All zero/nonzero position masks, with magnitudes on both sides of
    # the high-bit boundary, and count zero, small counts and an overrun.
    ids = sorted(
        {
            bytes(value if mask & (1 << i) else 0 for i in range(4))
            for mask in range(16)
            for value in (1, 0x7F, 0x80, 0xFF)
        }
        | {
            bytes.fromhex(value)
            for value in ("0001c00c", "000100ff", "00017fff", "000180ff", "0100ffff", "ff010001")
        }
    )
    for count in (0, 1, 2, 60):
        for first_id in ids:
            add("edge", count, first_id)

    # A second tail covers every position mask with mixed, not uniform,
    # magnitudes, using count one and the same total length.
    for mask in range(16):
        first_id = bytes(
            value if mask & (1 << i) else 0 for i, value in enumerate((1, 0x80, 0x7F, 0xFF))
        )
        # Compare the exact same 5-byte prefix with both tails.
        if first_id not in ids:
            add("edge", 1, first_id)
        add("plain", 1, first_id)
    return bytes(data), rows


def compare_id_pattern(cases, rows):
    """Compare an explicitly tentative hypothesis with measured field cells."""
    matches = mismatches = unknown = 0
    for frame, (case, fields) in enumerate(zip(cases, rows, strict=True), 1):
        name, _, _ = case
        _, count, first_id = name.split("-")
        count9 = int(count.removeprefix("count9="))
        first_id = bytes.fromhex(first_id.removeprefix("id="))
        predicted_hmac = count9 != 0 and sum(byte != 0 for byte in first_id) >= 3
        hmac, count_field, *_ = fields
        # Count a row as evidence only if the reference reports the expected
        # candidate count location for its actually observed HMAC presence.
        # An empty/unexpected count is indeterminate, not evidence for plain.
        observed_hmac = bool(hmac)
        if count_field != str(60 if observed_hmac else count9).encode():
            unknown += 1
            print(f"#726 ID pattern indeterminate frame {frame}: {name}")
        elif predicted_hmac != observed_hmac:
            mismatches += 1
            print(
                f"#726 ID pattern counterexample frame {frame}: {name} "
                f"predicted_hmac={int(predicted_hmac)} observed_hmac={int(observed_hmac)}"
            )
        else:
            matches += 1
    print(
        f"#726 ID pattern candidate (nonzero count and >=3 nonzero ID octets): "
        f"{matches} matches, {mismatches} counterexamples, {unknown} indeterminate "
        f"of {len(cases)}; diagnostic only"
    )


def layout_holdout_capture():
    """New artificial inputs, not fitted to the earlier edge-prefix matrix."""
    data = bytearray(struct.pack("<IHH4I", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
    rows = []

    def add(kind, count9, first_id, count37, length, captured=None):
        # Independent key ID, session ID, tail, lengths and alternate count.
        payload = bytearray(bytes.fromhex("3da9f1276bde845310"))
        payload.extend(bytes([count9]) + first_id)
        payload.extend(bytes((17 * i + 29) % 256 for i in range(14, 83)))
        payload[37] = count37
        payload = payload[:length]
        captured = length if captured is None else captured
        name = f"{kind}-count9={count9}-id={first_id.hex()}-count37={count37}"
        data.extend(packet(True, 34000 + len(rows), 1194, payload, captured))
        rows.append((name, captured, length))

    for count9 in (0, 3, 128, 254):
        for mask in range(8):
            for last in (0, 0x5A):
                first_id = bytes(
                    value if mask & (1 << i) else 0 for i, value in enumerate((0x23, 0xB6, 0x49))
                ) + bytes([last])
                for count37 in (0, 7):
                    for length in (43, 83):
                        add("full", count9, first_id, count37, length)

    # Excluded from the full-length candidate score: report raw fields
    # for equivalent short complete-wire packets and truncated snapshots.
    for count9 in (0, 3):
        for first_id in (bytes.fromhex("2300495a"), bytes.fromhex("0000495a")):
            for cut in (14, 37, 38, 42):
                add("boundary", count9, first_id, 7, cut)
                add("boundary", count9, first_id, 7, 83, cut)
    return bytes(data), rows


def snapshot_cases():
    """Exact 4.6.4 exception selections of the measured opcode-7 snapshots.

    The expected malformed frame IDs are from the logged control matrix,
    not computed from the candidate ACK layout or read-order model.
    """
    for name, fixture, malformed in (
        ("artificial", boundary_capture, set()),
        ("control layout", control_layout_capture, {65, 76, 87}),
        ("layout selector", layout_selector_capture, set()),
        ("layout holdout", layout_holdout_capture, set()),
    ):
        data, rows = fixture()
        scope = {
            n
            for n, (label, cap, wire) in enumerate(rows, 1)
            if 9 <= cap < wire and wire >= 38 and (name != "artificial" or label >> 3 == 7)
        }
        yield name, data, len(rows), scope, malformed


def short_complete_cases():
    """Exact 4.6.4 exception IDs for complete opcode-7 payloads of 9–37 bytes.

    These selections include the measured 37-byte controls and are from
    reference output, not predictions by the structural model.
    """
    for name, fixture, malformed in (
        ("artificial", boundary_capture, set(range(19, 38, 2))),
        ("control layout", control_layout_capture, set()),
        ("layout selector", layout_selector_capture, {79, 81, 88, 90, 99, 103}),
        ("layout holdout", layout_holdout_capture, {273, 281}),
    ):
        data, rows = fixture()
        scope = {
            n
            for n, (label, cap, wire) in enumerate(rows, 1)
            if 9 <= cap == wire < 38 and (name != "artificial" or label >> 3 == 7)
        }
        yield name, data, len(rows), scope, malformed


def compare_layout_holdout(cases, rows):
    """Score the revised candidate on new complete inputs only."""
    matches = mismatches = unknown = boundaries = 0
    for frame, (case, fields) in enumerate(zip(cases, rows, strict=True), 1):
        name, _, _ = case
        kind, count, identity, alternate_count = name.split("-")
        if kind == "boundary":
            boundaries += 1
            continue
        count9 = int(count.removeprefix("count9="))
        first_id = bytes.fromhex(identity.removeprefix("id="))
        count37 = int(alternate_count.removeprefix("count37="))
        predicted_hmac = count9 != 0 and sum(byte != 0 for byte in first_id[:3]) >= 2
        hmac, count_field, *_ = fields
        observed_hmac = bool(hmac)
        if count_field != str(count37 if observed_hmac else count9).encode():
            unknown += 1
            print(f"#726 layout holdout indeterminate frame {frame}: {name}")
        elif predicted_hmac != observed_hmac:
            mismatches += 1
            print(
                f"#726 layout holdout counterexample frame {frame}: {name} "
                f"predicted_hmac={int(predicted_hmac)} observed_hmac={int(observed_hmac)}"
            )
        else:
            matches += 1
    print(
        "#726 layout holdout candidate (nonzero count and >=2 nonzero first-three ID octets): "
        f"{matches} matches, {mismatches} counterexamples, {unknown} indeterminate "
        f"of {len(cases) - boundaries}; {boundaries} boundary rows excluded; diagnostic only"
    )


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
        f"#726 OpenVPN artificial boundaries: {len(rows)} cases sha256={sha256(data).hexdigest()}"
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


def layout_rows(raw, count):
    """Keep every requested reference row, including empty field cells."""
    lines = raw.splitlines()
    if len(lines) != count:
        raise ValueError("missing or extra layout frame")
    rows = []
    for frame, line in enumerate(lines, 1):
        columns = line.split(b"\t")
        if (
            len(line) > OUTPUT_LIMIT
            or len(columns) != len(LAYOUT_FIELDS)
            or columns[0] != str(frame).encode()
        ):
            raise ValueError("invalid, unordered or oversized layout row")
        rows.append(columns[1:])
    return rows


def layout_evidence(env, data, cases, label):
    print(f"#726 OpenVPN {label}: {len(cases)} cases sha256={sha256(data).hexdigest()}")
    raw = reference_output(
        data,
        env,
        [
            "-Tfields",
            "-E",
            "occurrence=a",
            *[arg for field in LAYOUT_FIELDS for arg in ("-e", field)],
        ],
    )
    if raw is None:
        return
    try:
        rows = layout_rows(raw, len(cases))
        selections = []
        for expr in ("_ws.malformed", "_ws.short"):
            raw = reference_output(data, env, ["-Y", expr, "-Tfields", "-eframe.number"])
            if raw is None:
                return
            selections.append(selected_frames(raw, len(cases)))
    except ValueError as error:
        print(f"#726 OpenVPN {label} unavailable: {error}")
        return
    print(
        f"#726 OpenVPN {label} matrix: frame case captured reported malformed short "
        "hmac count elements remote_session_id message_id"
    )
    for frame, (case, columns) in enumerate(zip(cases, rows, strict=True), 1):
        name, captured, reported = case
        flags = " ".join(str(int(frame in selection)) for selection in selections)
        # repr preserves empty cells and escapes any unexpected control bytes.
        fields = " ".join(repr(value) for value in columns)
        print(f"   {frame} {name} {captured} {reported} {flags} {fields}")
    return rows


def control_layout_evidence(env):
    data, cases = control_layout_capture()
    layout_evidence(env, data, cases, "control layout")


def layout_selector_evidence(env):
    data, cases = layout_selector_capture()
    layout_evidence(env, data, cases, "layout selector")


def id_pattern_evidence(env):
    data, cases = id_pattern_capture()
    rows = layout_evidence(env, data, cases, "first-ID byte patterns")
    if rows is not None:
        compare_id_pattern(cases, rows)


def layout_holdout_evidence(env):
    data, cases = layout_holdout_capture()
    rows = layout_evidence(env, data, cases, "layout holdout")
    if rows is not None:
        compare_layout_holdout(cases, rows)


def observe(env):
    # Fixed synthetic source only, never an arbitrary user capture.
    env = dict(env, LC_ALL="C", TZ="UTC")
    print(f"#726 OpenVPN reference version {env['OXISHARK_COMPAT']}")
    data = (ROOT / "corpus/synthetic/edge_seed100.pcap").read_bytes()
    original_trees(data, env)
    boundary_evidence(env)
    control_layout_evidence(env)
    layout_selector_evidence(env)
    id_pattern_evidence(env)
    layout_holdout_evidence(env)

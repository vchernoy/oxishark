#!/usr/bin/env python3
"""Сверка флагов командной строки: одни аргументы -> tshark и oxishark -> побайтный stdout.

Что сравниваем: `-r -T fields -e -E -c -n -q` (шаги 1-3 и часть шага 4 из ROADMAP).
Каждый случай запускается на каждом файле подкаталога корпуса. tshark читает файл через stdin
(AppArmor), oxishark -- то через путь, то через stdin (`-r -`), по очереди.

Метрика: доля совпавших строк вывода (если вывод целиком совпал, все его строки совпали).
На `synthetic` и `loopback` ждём 100%. На `generated` расхождения возможны только из-за разбора
отдельных полей (они считаются в `compare`), а не из-за флагов, поэтому порог чуть ниже.

Случаи ошибок (мусорные аргументы, битые файлы) сравниваются по коду возврата и stdout.
Случаи, зависящие от версии tshark (особенности 4.2.2), запускаются только на ней.
"""

import concurrent.futures
import glob
import itertools
import os
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
OURS = f"{ROOT}/target/release/oxishark"
PINNED_TSHARK = "4.2.2"

F_BASIC = ["frame.number", "frame.len", "eth.src", "ip.src", "tcp.srcport"]
F_WIDE = [
    "frame.cap_len",
    "frame.time_epoch",
    "eth.type",
    "arp.opcode",
    "ip.ttl",
    "ip.flags",
    "ip.proto",
    "ip.dst",
    "ipv6.src",
    "icmp.type",
    "tcp.flags",
    "tcp.len",
    "udp.length",
    "udp.dstport",
]


# Разбор этапа 0 = tshark без пересборки (ip.defragment, TCP desegment): те же флаги даём обоим.
STAGE0 = list(
    itertools.chain.from_iterable(
        ("-o", f"{p}:FALSE")
        for p in (
            "tcp.desegment_tcp_streams",
            "ip.defragment",
            "tcp.analyze_sequence_numbers",
            "tcp.relative_sequence_numbers",
        )
    )
)


def fields(names):
    return ["-T", "fields", *itertools.chain.from_iterable(("-e", n) for n in names), *STAGE0]


# Случаи, где вывод должен совпасть байт в байт (на любой версии tshark 4.x).
CASES = [
    fields(["frame.number"]),
    fields(F_BASIC),
    fields(F_WIDE),
    fields(F_WIDE[::-1]),
    [
        "-Tfields",
        "-eframe.number",
        "-eip.src",
        "-Eheader=y",
        "-c2",
        *STAGE0,
    ],  # приклеенные аргументы
    fields(F_BASIC) + ["-E", "header=y"],
    fields(F_BASIC) + ["-E", "header=n"],
    fields(F_BASIC) + ["-E", "separator=,"],
    fields(F_BASIC) + ["-E", "separator=/s"],
    fields(F_BASIC) + ["-E", "separator=/t", "-E", "header=y"],
    fields(F_BASIC) + ["-E", "separator=;"],
    fields(F_BASIC) + ["-E", "separator=#"],
    fields(F_BASIC) + ["-E", "quote=d"],
    fields(F_BASIC) + ["-E", "quote=s", "-E", "header=y"],
    fields(F_BASIC) + ["-E", "quote=n"],
    fields(F_WIDE) + ["-E", "quote=d", "-E", "separator=,", "-E", "header=y"],
    fields(F_BASIC) + ["-E", "occurrence=f"],
    fields(F_BASIC) + ["-E", "occurrence=l"],
    fields(F_BASIC) + ["-E", "occurrence=a", "-E", "aggregator=;"],
    fields(F_BASIC) + ["-E", "aggregator=/s", "-E", "quote=d"],
    fields(F_BASIC) + ["-E", "bom=y"],
    fields(F_BASIC) + ["-E", "bom=y", "-E", "header=y", "-E", "quote=d"],
    fields(F_BASIC) + ["-c", "1"],
    fields(F_BASIC) + ["-c", "3", "-E", "header=y"],
    fields(F_BASIC) + ["-c", "1000000"],
    fields(F_BASIC) + ["-c", "2", "-c", "4"],  # побеждает последний
    fields(F_BASIC) + ["-n"],
    fields(F_BASIC) + ["-nn", "-c", "2"],
    fields(F_BASIC) + ["-c1", "-n"],
    ["-n", *fields(F_BASIC), "-E", "header=y", "-c", "5"],
    ["-q", "-n", *STAGE0],  # без -T: -q молчит
    ["-nq", "-o", "ip.defragment:false"],
]

# Только tshark 4.2.2 (эталон проекта): особенности, которые не обязаны держаться в других версиях.
QUIRKS_422 = [
    fields(F_BASIC)
    + ["-E", "separator=ab"],  # 4.2.2: берётся первый байт; 4.6 экранирует разделитель в значениях
    fields(["ip.src", "frame.number", "ip.src"]),  # повтор -e: заполняется только последний
    fields(["frame.number", "frame.number"]) + ["-E", "header=y"],
    fields(F_BASIC) + ["-E", "header=yes"],  # значение опции -E читается по первому символу
    fields(F_BASIC) + ["-E", "separator=/x"],  # неизвестный escape -> обратная косая
    fields(F_BASIC) + ["-E", "separator=/tz"],
    fields(F_BASIC) + ["-E", "aggregator=/t"],
    fields(F_BASIC) + ["-q"],  # -q не мешает выводу -T fields
    ["-q", "-c", "2", *fields(F_BASIC)],
    fields(F_BASIC) + ["-c", "+2"],
    fields(F_BASIC) + ["-c", "02"],
]

# Мусор: нам важен код возврата и пустой stdout (тексты ошибок у нас свои).
BAD_ARGS = [
    ["-T", "fields"],  # нет -e
    ["-e", "ip.src"],  # нет -T
    fields(["nosuch.field"]),
    fields(["ip.src", "nosuch.field"]),
    fields(["IP.SRC"]),
    ["-T", "bogus", "-e", "ip.src"],
    ["-T", "Fields", "-e", "ip.src"],
    ["-T"],
    ["-e"],
    fields(["ip.src"]) + ["-E"],
    fields(["ip.src"]) + ["-E", "header=x"],
    fields(["ip.src"]) + ["-E", "header=Y"],
    fields(["ip.src"]) + ["-E", "header="],
    fields(["ip.src"]) + ["-E", "separator="],
    fields(["ip.src"]) + ["-E", "quote=x"],
    fields(["ip.src"]) + ["-E", "occurrence=x"],
    fields(["ip.src"]) + ["-E", "aggregator="],
    fields(["ip.src"]) + ["-E", "bogus=y"],
    fields(["ip.src"]) + ["-E", "noequals"],
    fields(["ip.src"]) + ["-c", "0"],
    fields(["ip.src"]) + ["-c", "-1"],
    fields(["ip.src"]) + ["-c", "abc"],
    fields(["ip.src"]) + ["-c", "1e1"],
    fields(["ip.src"]) + ["-c", "0x2"],
    fields(["ip.src"]) + ["-c"],
    fields(["ip.src"]) + ["-c1q"],
    fields(["ip.src"]) + ["-Z"],
    fields(["ip.src"]) + ["--bogus"],
]


# То же, но только на tshark 4.2.2: в других версиях разбор имён полей и текст ошибок менялся
# (например, синтаксис `поле#N` для номера вхождения).
BAD_ARGS_422 = [
    fields(["ip.src "]),
    fields(["ip.src,ip.dst"]),
    fields(["ip.src#1"]),
    fields([""]),
    fields(["ip.src"]) + ["-c", "99999999999999999999"],
    fields(["ip.src"]) + ["-c", "2147483648"],
]


def tshark_version():
    out = subprocess.run(["tshark", "-v"], capture_output=True, text=True, check=False).stdout
    return out.split()[2].rstrip(".") if out.startswith("TShark") else "?"


def run(cmd, data):
    r = subprocess.run(cmd, input=data, capture_output=True, check=False)
    return r.returncode, r.stdout


def ref(args, data):
    return run(["tshark", "-r", "-", *args], data)


def ours(args, data, path, via_stdin):
    if via_stdin:
        return run([OURS, "-r", "-", *args], data)
    return run([OURS, "-r", path, *args], b"")


def line_score(a, b):
    """(совпавших строк, всего строк) для двух выводов."""
    la, lb = a.split(b"\n"), b.split(b"\n")
    total = max(len(la), len(lb))
    same = sum(x == y for x, y in zip(la, lb, strict=False))
    return same, total


def excerpt(b):
    return repr(b[:120])


def truncated_files(src, tmp):
    """Обрезки реального файла: коды возврата tshark на битых данных."""
    data = Path(src).read_bytes()
    cuts = [0, 4, 10, 23, 24, 30, 24 + 16, 24 + 16 + 3, len(data) - 5]
    out = []
    for n in cuts:
        if 0 <= n < len(data):
            p = f"{tmp}/cut_{n}.pcap"
            Path(p).write_bytes(data[:n])
            out.append(p)
    return out


def main(subdir, minimum):
    if not os.path.exists(OURS):
        sys.exit("нет бинарника: cargo build --release")
    ver = tshark_version()
    files = sorted(
        glob.glob(f"{ROOT}/corpus/{subdir}/*.pcap") + glob.glob(f"{ROOT}/corpus/{subdir}/*.pcapng")
    )
    cases = CASES + (QUIRKS_422 if ver == PINNED_TSHARK else [])
    if ver != PINNED_TSHARK:
        print(f"tshark {ver} != {PINNED_TSHARK}: случаи, зависящие от версии, пропущены")
    jobs = []  # (имя, args, путь, данные, kind)
    for f in files:
        data = Path(f).read_bytes()
        jobs += [(os.path.basename(f), a, f, data, "out") for a in cases]
        bad = BAD_ARGS + (BAD_ARGS_422 if ver == PINNED_TSHARK else [])
        jobs += [(os.path.basename(f), a, f, data, "bad") for a in bad]
    with tempfile.TemporaryDirectory() as tmp:
        if subdir == "synthetic":
            # Битые и обрезанные входы: сравниваем код возврата и stdout.
            for p in truncated_files(f"{ROOT}/corpus/synthetic/tcp_http.pcap", tmp):
                d = Path(p).read_bytes()
                for a in (fields(F_BASIC), fields(F_BASIC) + ["-c", "1"]):
                    jobs.append((os.path.basename(p), a, p, d, "out"))
            junk = f"{tmp}/junk.bin"
            Path(junk).write_bytes(bytes(range(256)))
            jobs.append(("junk.bin", fields(["ip.src"]), junk, bytes(range(256)), "out"))
        jobs.append(("(нет файла)", [*fields(["ip.src"])], "/nonexistent/x.pcap", b"", "out"))

        def work(ix_job):
            ix, (name, args, path, data, kind) = ix_job
            exp = ref(args, data)
            got = ours(args, data, path, via_stdin=bool(ix % 2))
            if path == "/nonexistent/x.pcap":  # у tshark файла нет и через stdin: вызываем по пути
                exp = run(["tshark", "-r", path, *args], b"")
                got = run([OURS, "-r", path, *args], b"")
            return name, args, kind, exp, got

        with concurrent.futures.ThreadPoolExecutor(max_workers=os.cpu_count() or 4) as ex:
            results = list(ex.map(work, enumerate(jobs)))
    same = total = bad_rc = 0
    failures = []
    for name, args, kind, (erc, eout), (grc, gout) in results:
        if kind == "bad":
            ok = erc == grc and eout == gout == b""
            same += ok
            total += 1
            if not ok:
                failures.append((name, args, f"rc {erc} vs {grc}", excerpt(eout), excerpt(gout)))
            continue
        s, t = line_score(eout, gout)
        # Код возврата при обрыве посреди записи зависит от версии: 4.2.2 даёт 2, 4.6.4 даёт 14.
        rc_is_version_specific = name.startswith("cut_") and ver != PINNED_TSHARK
        if erc != grc and not rc_is_version_specific:
            bad_rc += 1
            failures.append((name, args, f"rc {erc} vs {grc}", "", ""))
        same += s
        total += t
        if s != t:
            failures.append((name, args, "stdout", excerpt(eout), excerpt(gout)))
    pct = 100 * same / max(total, 1)
    print(f"flags/{subdir}: {len(results)} запусков, tshark {ver}")
    print(
        f"совпало строк/случаев: {same}/{total} ({pct:.2f}%), расхождений кода возврата: {bad_rc}"
    )
    for name, args, what, e, g in failures[:30]:
        shown = " ".join(args)[:90]
        print(f"   {name}: {shown}: {what}\n      tshark {e[:100]}\n      ours   {g[:100]}")
    if bad_rc or pct < minimum:
        sys.exit(
            f"FAIL: flags/{subdir} {pct:.2f}% < порога {minimum}% или коды возврата расходятся"
        )


if __name__ == "__main__":
    main(sys.argv[1], float(sys.argv[2]))

"""Check docs/agents.md, the guide for AI agents, and its question set.

    python3 tools/agents/check.py                    # run the guide's and questions' commands
    python3 tools/agents/check.py --ask              # the questions without answers, for an agent
    python3 tools/agents/check.py --grade FILE.json  # its answers, {"<id>": "<answer>", ...}

Without options every `bash` block of the guide runs as it stands in a directory that holds the
captures of web/examples; a `text` block after it is its expected output. Then the command of each
question must print the recorded answer, and so must the same question to the server oxishark-mcp
and the reference command, which uses tshark (left out when it is not installed). Needs bash and jq.
"""

import argparse
import json
import os
import re
import shutil
import subprocess
import tempfile
import textwrap
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
BIN = Path(os.getenv("OXISHARK_BIN_DIR", ROOT / "target/release"))
GUIDE = ROOT / "docs/agents.md"
QUESTIONS = json.loads((Path(__file__).parent / "questions.json").read_text())
COMPARED = 5  # `text` blocks in the guide
BLOCK = re.compile(r"^( *)```(\w+)\n(.*?)^\1```$", re.M | re.S)


def run(command, cwd):
    """Standard output of a bash command that must succeed; the built programs come first."""
    env = dict(os.environ, PATH=f"{BIN}{os.pathsep}{os.environ['PATH']}", TZ="UTC")
    script = ["bash", "-e", "-o", "pipefail", "-c", command]
    done = subprocess.run(script, cwd=cwd, env=env, capture_output=True, text=True, check=False)
    if done.returncode:
        raise SystemExit(f"exit code {done.returncode}: {command}\n{done.stdout}{done.stderr}")
    return done.stdout


def fresh(parent, name):
    """A new directory with the example captures."""
    target = Path(parent, name)
    target.mkdir()
    for capture in (ROOT / "web/examples").glob("*.pcap"):
        shutil.copy(capture, target)
    return target


# Note: the guide shows the request URI on a response row (frame 38 of varied.pcap), as tshark
# 4.4 and later do; a local tshark 4.2 leaves it empty, so compare with 4.4 or later (CI: 4.6).
def guide_blocks(text):
    """Yield (command, expected output or None) for each `bash` block."""
    blocks = [(lang, textwrap.dedent(body)) for _, lang, body in BLOCK.findall(text)]
    for (lang, body), (next_lang, next_body) in zip(blocks, [*blocks[1:], ("", "")], strict=True):
        if lang == "bash":
            yield body, next_body if next_lang == "text" else None


def check_guide(cwd):
    compared = 0
    commands = list(guide_blocks(GUIDE.read_text()))
    for command, expected in commands:
        got = run(command, cwd)
        if not got.strip():
            raise SystemExit(f"{GUIDE.name}: no output from\n{command}")
        if expected is not None:
            compared += 1
            if got != expected:
                raise SystemExit(f"{GUIDE.name}: {command}\n{got}expected:\n{expected}")
    if compared != COMPARED:
        raise SystemExit(f"{GUIDE.name}: {compared} expected outputs, not {COMPARED}")
    print(f"{GUIDE.name}: {len(commands)} commands run, {compared} outputs equal")


def check_portable():
    """BSD `paste` (macOS) needs a file name: `paste -sd, -` works with both (#1004)."""
    for question in QUESTIONS:
        for key in ("command", "server", "reference"):
            if re.search(r"\bpaste -sd,(?! -)", question.get(key, "")):
                raise SystemExit(
                    f"{question['id']} ({key}): use `paste -sd, -`, BSD paste needs a file"
                )


def check_questions(parent):
    check_portable()
    tshark = shutil.which("tshark") is not None
    referenced = 0
    for question in QUESTIONS:
        cwd = fresh(parent, question["id"])
        commands = [question["command"], question["server"]]
        if tshark and "reference" in question:
            commands.append(question["reference"])
            referenced += 1
        for command in commands:
            got = run(command, cwd).strip()
            if got != question["answer"]:
                raise SystemExit(
                    f"{question['id']}: {command}\n{got}\nexpected: {question['answer']}"
                )
    print(
        f"questions: {len(QUESTIONS)} answers, all from oxishark-mcp too, {referenced} from tshark"
    )


def normal(answer):
    return re.sub(r"\s+", "", str(answer)).rstrip(".").lower()


def grade(path):
    answers = json.loads(Path(path).read_text())
    right = 0
    for question in QUESTIONS:
        got = answers.get(question["id"], "(none)")
        good = normal(got) == normal(question["answer"])
        right += good
        if not good:
            print(f"{question['id']}: {got}  (expected {question['answer']})")
    print(f"{right} of {len(QUESTIONS)} right")
    raise SystemExit(right != len(QUESTIONS))


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n", maxsplit=1)[0])
    parser.add_argument("--ask", action="store_true", help="print the questions without answers")
    parser.add_argument("--grade", metavar="FILE", help="compare an agent's answers")
    args = parser.parse_args()
    if args.ask:
        public = ("id", "capture", "question", "format")
        print(json.dumps([{key: q[key] for key in public} for q in QUESTIONS], indent=2))
    elif args.grade:
        grade(args.grade)
    else:
        for program in ("oxishark", "oxiwatch", "oxishark-mcp"):
            if not (BIN / program).is_file():
                raise SystemExit(f"{BIN / program} not found: cargo build --release")
        with tempfile.TemporaryDirectory() as parent:
            check_guide(fresh(parent, "guide"))
            check_questions(parent)


if __name__ == "__main__":
    main()

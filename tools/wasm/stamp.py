#!/usr/bin/env python3
"""Cache-busting for the deployed web/ directory: usage `stamp.py web <version>`.

GitHub Pages serves every file with a max-age of 10 minutes to 4 hours. A browser that holds
an old app.js or wasm glue next to a new .wasm (or the other way round) fails with errors such
as "import function ...__wbindgen_throw... must be callable". Appending ?v=<version> to every
internal reference makes all files of one deploy change URL together.

Run it on the CI copy only (pages.yml); the committed sources stay unstamped.
"""

import pathlib
import sys


def sub(path: pathlib.Path, pairs: list[tuple[str, str]]) -> None:
    text = path.read_text(encoding="utf-8")
    for old, new in pairs:
        if text.count(old) != 1:
            sys.exit(f"{path}: expected exactly one occurrence of {old!r}, found {text.count(old)}")
        text = text.replace(old, new)
    path.write_text(text, encoding="utf-8")


def main() -> None:
    root, v = pathlib.Path(sys.argv[1]), sys.argv[2][:12]
    q = f"?v={v}"
    wasm = f"./pkg/oxishark_wasm_bg.wasm{q}"
    sub(
        root / "index.html",
        [
            ('href="style.css"', f'href="style.css{q}"'),
            ('src="app.js"', f'src="app.js{q}"'),
        ],
    )
    sub(
        root / "app.js",
        [
            ('from "./store.js"', f'from "./store.js{q}"'),
            ('from "./complete.js"', f'from "./complete.js{q}"'),
            ('new Worker("worker.js"', f'new Worker("worker.js{q}"'),
            ("fetch(`examples/${name}`)", f"fetch(`examples/${{name}}{q}`)"),
        ],
    )
    sub(
        root / "worker.js",
        [
            ('from "./pkg/oxishark_wasm.js"', f'from "./pkg/oxishark_wasm.js{q}"'),
            ('from "./store.js"', f'from "./store.js{q}"'),
            ("init()", f"init({{ module_or_path: new URL({wasm!r}, import.meta.url) }})"),
        ],
    )
    print(f"stamped {root} with {v}")


if __name__ == "__main__":
    main()

# Security Policy

OxiShark, OxiWatch, and `oxishark-mcp` parse untrusted packet captures and log
files. Security reports involving parser crashes, panics, unbounded memory or
CPU use, path confinement issues, or unintended data exposure are welcome.

## Supported Versions

Security fixes are applied to `main` and shipped in the next release. Please
report against the latest official release or current `main`:

| Version | Supported |
| --- | --- |
| Latest official release and `main` | Yes |
| Older `0.x` releases | No (please upgrade) |

## Verify a Release

Files of the official releases from 0.3.2 on (and of the pre-releases from 0.3.1-rc.1 on) carry a build provenance attestation, a signature that names the
workflow and the commit they were built from. [Releasing](docs/releasing.md#check-where-a-file-comes-from)
has the command that checks it.

## Reporting a Vulnerability

**Do not open a public GitHub issue with exploit details or private packet
captures.**

Use GitHub's private vulnerability reporting for this repository:

- Open the repository **Security** tab → **Advisories** → **Report a vulnerability**:
  <https://github.com/vchernoy/oxishark/security/advisories/new>

Include in your report:

- The affected component (`oxishark`, `oxiwatch`, `oxishark-mcp`, or the browser analyzer) and version or commit SHA.
- A minimal synthetic or redacted reproduction (hex dump, command, or filter expression). Do not attach private captures containing sensitive traffic.
- Impact and steps to reproduce.

If private vulnerability reporting is not available, open a minimal public
issue asking the maintainer for a private contact channel without disclosing
the vulnerability details.

## Scope Notes

- **Memory safety & parser hardening:** The workspace forbids `unsafe` code in
  handwritten Rust (`oxishark-wasm` uses `deny` because `#[wasm_bindgen]`
  expands to macro-generated glue). Panics, out-of-bounds indexing, or
  unbounded allocations on crafted input are treated as bugs.
- **Third-party libraries:** Decompression relies on `flate2`, `lz4_flex`,
  `brotli-decompressor`, and bundled `libzstd` (`zstd` crate, which is C code).
  The browser build also depends on `wasm-bindgen`.
- **Browser privacy:** The web analyzer processes captures locally in the
  browser; see [docs/privacy.md](docs/privacy.md) and
  [docs/wasm.md](docs/wasm.md) for local storage and offline verification.
- **`oxishark-mcp`:** Read-only access is confined to `--root`, but packet
  contents returned to an MCP client may be sent to a cloud language model and
  may contain prompt-injection text. See [docs/mcp.md](docs/mcp.md) for its
  threat model and limits.
- **Live capture:** OxiShark does not implement its own capture engine and
  delegates interface capture to `dumpcap` or `tcpdump`. Vulnerabilities in
  those tools should be reported to their respective upstream projects.
- **Public fuzzing crashes:** Minimized crashes from non-sensitive inputs are
  tracked as described in [CONTRIBUTING.md](CONTRIBUTING.md#fuzzing).

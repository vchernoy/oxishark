# Check a field extraction before switching

Run `make migration-check` at the repository root with Rust, tshark and Bash
installed. It builds the release binary and executes the example below from
this page. To try it manually after `cargo build --release`, paste this block
into Bash at the same location.

```bash
(
  set -eu
  work=$(mktemp -d)
  echo "Results in $work"
  args=(-r corpus/synthetic/tcp_http.pcap -Y 'http.request.method == "GET"'
        -T fields -e frame.number -e ip.src -e http.request.uri -E header=y)
  tshark "${args[@]}" > "$work/tshark.tsv"
  target/release/oxishark "${args[@]}" > "$work/oxishark.tsv"
  test "$(wc -l < "$work/tshark.tsv")" -eq 2
  diff -u "$work/tshark.tsv" "$work/oxishark.tsv"
  cat "$work/oxishark.tsv"
)
```

Expect a header and one GET request for `/index.html` in frame 4. An empty
diff means these selected columns and rows match byte for byte on this input.
Repeat with a representative capture and your own filter and fields.

For timing, run the following in Bash. On Linux, install GNU time if
`/usr/bin/time` is missing. On macOS the system time utility accepts `-l`.

```bash
(
  set -eu
  case $(uname -s) in
    Darwin) opt=-l ;;
    Linux) opt=-v ;;
    *) exit 1 ;;
  esac
  for tool in tshark target/release/oxishark; do
    echo "$tool"
    /usr/bin/time "$opt" "$tool" -r corpus/synthetic/tcp_http.pcap \
      -Y 'http.request.method == "GET"' -T fields \
      -e frame.number -e ip.src -e http.request.uri -E header=y > /dev/null
  done
)
```

Compare elapsed wall time (`real` on macOS) and maximum resident set size
(KiB on Linux, bytes on macOS). Startup dominates this five-frame file.
See the [benchmarks](benchmarks.md) for repeated runs on larger captures.

If output differs, check the [compatibility matrix](compatibility.md) with its
known differences and [version-specific behavior](tshark-behaviour.md). For a
very large capture, check that its [TCP history fitted](tcp-history.md).
[Report an unexplained difference](https://github.com/vchernoy/oxishark/issues/new)
with both versions, both commands, the diff and a minimal, sanitized capture.

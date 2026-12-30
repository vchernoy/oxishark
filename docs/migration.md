# Check a field extraction before switching

Run `make migration-check` at the repository root with Rust, tshark and Bash
installed. It builds the release binary and executes the examples below from
this page (the same block runs in `make oracle` after its build). To try it
manually after `cargo build --release`, paste this block into Bash at the
same location.

```bash
(
  set -eu
  work=$(mktemp -d)
  echo "Results in $work"
  reference=$(tshark --version)
  version=$(printf '%s\n' "$reference" | awk 'NR == 1 && $1 == "TShark" { sub(/[.]$/, "", $3); print $3 }')
  test -n "$version"
  if [ "$version" != "${EXPECTED_TSHARK_VERSION:-$version}" ]; then
    echo "Unexpected tshark version: $version" >&2
    exit 1
  fi
  printf '%s\n' "$reference" | sed -n '1p'
  target/release/oxishark --version
  export OXISHARK_COMPAT="$version"
  # The second fixture interleaves two conversations; neither may be evicted.
  export OXISHARK_MAX_FLOWS=2

  check() {
    name=$1
    capture=$2
    shift 2
    tshark -n -r - "$@" < "$capture" > "$work/$name.tshark.tsv"
    target/release/oxishark -n -r - "$@" < "$capture" > "$work/$name.oxishark.tsv"
    diff -u "$work/$name.expected.tsv" "$work/$name.tshark.tsv"
    diff -u "$work/$name.expected.tsv" "$work/$name.oxishark.tsv"
    cat "$work/$name.oxishark.tsv"
  }

  printf 'frame.number\tip.src\thttp.request.method\thttp.request.uri\n4\t10.0.0.5\tGET\t/index.html\n' \
    > "$work/basic.expected.tsv"
  check basic corpus/synthetic/tcp_http.pcap -Y 'http.request.method == "GET"' \
    -T fields -e frame.number -e ip.src -e http.request.method -e http.request.uri -E header=y

  printf 'frame.number\thttp.request.method\thttp.host\thttp.request.uri\n8\tGET\ta.example\t/report\n' \
    > "$work/split.expected.tsv"
  check split docs/samples/tcp_eviction.pcap -Y 'http.request.method == "GET"' \
    -T fields -e frame.number -e http.request.method -e http.host -e http.request.uri -E header=y
)
```

The first query must produce one GET for `/index.html` from `10.0.0.5` in
frame 4. The second must produce one GET for `/report` at `a.example` in
frame 8, when the request split across frames 4 and 8 becomes complete.
Both programs must match each expected header and row byte for byte, so
two empty or equally wrong results cannot pass. Both tools read the same
file through standard input (a single-pass query); this also works when
the reference process cannot open a sandboxed checkout path directly.
The split request can be
lost with room for only one conversation; see [TCP history](tcp-history.md).

The block prints the actual reference version and selects the corresponding
OxiShark compatibility profile. To reproduce with exactly TShark 4.6.4,
install that binary and run `EXPECTED_TSHARK_VERSION=4.6.4 make migration-check`.
The version requirement fails before running the queries if another version
is installed. The expected rows are fixture-specific, not a claim of
complete HTTP parity. Repeat with a representative capture and your own
filter and fields.

For timing, first complete the correctness check above. Run the following
in Bash with `OXISHARK_COMPAT` set to the exact reference version printed
above. On Linux, install GNU time if `/usr/bin/time` is missing. On macOS
the system time utility accepts `-l`.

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
    /usr/bin/time "$opt" "$tool" -n -r - \
      -Y 'http.request.method == "GET"' -T fields \
      -e frame.number -e ip.src -e http.request.method -e http.request.uri -E header=y \
      < corpus/synthetic/tcp_http.pcap > /dev/null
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

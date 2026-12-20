# Developer entry points. `make ci` runs what CI runs.
.PHONY: wasm wasm-check all fmt fmt-check lint test doc deny corpus oracle bench bench-mem bench-mawi ci clean

all: ci

fmt:
	cargo fmt --all
	ruff format tools

fmt-check:
	cargo fmt --all --check
	ruff format --check tools

lint:
	cargo clippy --workspace --all-targets -- -D warnings
	ruff check tools

test:
	cargo test --workspace

doc:
	RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps

deny:
	cargo deny check

# Regenerable test data (not committed): seeded random captures and the 2 MB HTTP capture.
corpus:
	python3 tools/corpus/gen_random.py corpus/generated 1
	python3 tools/corpus/gen_random.py corpus/generated 2
	python3 tools/corpus/capture_loopback.py corpus/loopback http_big

# Compare against tshark. Thresholds only ratchet up: raise them when agreement improves.
oracle:
	cargo build --release
	python3 tools/oracle/run_all.py selftest
	python3 tools/oracle/run_all.py compare synthetic --min 100
	python3 tools/oracle/run_all.py compare loopback --min 100
	@# Flags (-r -T fields -e -E -c -n -q): same arguments to tshark and oxishark, stdout byte for byte.
	python3 tools/oracle/run_all.py flags synthetic --min 100
	python3 tools/oracle/run_all.py flags loopback --min 100
	@# generated (random + nested ICMP errors + DNS + HTTP): 99.99% on tshark 4.2.2, 99.94% on 4.6.10 (CI has
	@# 4.6.x): the versions differ on TCP cut at 14-15 bytes, errors quoted inside errors, and a few
	@# DNS records with bad lengths.
	@# Threshold is the floor across both versions.
	@if [ -d corpus/generated ]; then python3 tools/oracle/run_all.py compare generated --min 99.9; fi
	@# flags on generated: line agreement differs only by single dissected cells, not flag handling.
	@if [ -d corpus/generated ]; then python3 tools/oracle/run_all.py flags generated --min 99.5; fi
	@# Display filters (-Y): the set of frames that pass, tshark -Y vs oxishark -Y (see tools/oracle/filters.py).
	@# ~230 fixed expressions per corpus, then seeded random ones; cases the dissector gets wrong are
	@# listed as known gaps with their issue number and kept out of the count, never skipped silently.
	python3 tools/oracle/filters.py unsupported
	python3 tools/oracle/filters.py fixed synthetic 100
	python3 tools/oracle/filters.py fixed loopback 100
	@if [ -d corpus/generated ]; then python3 tools/oracle/filters.py fixed generated 100; fi
	@if [ -d corpus/generated ]; then python3 tools/oracle/filters.py fuzz 20 1 100; fi

# Benchmarks vs tshark (slow and noisy, not run in CI). Generated captures go to bench-data/ (ignored).
bench:
	cargo build --release
	python3 tools/bench/bench.py speed

bench-mem:
	cargo build --release
	python3 tools/bench/bench.py mem

# Real traffic: first 100 MB of a pinned MAWI trace (downloaded, SHA-256 checked, not committed).
bench-mawi:
	cargo build --release
	python3 tools/bench/bench.py speed --mawi 100
	python3 tools/bench/bench.py mem --mawi 100

# Browser build (needs `rustup target add wasm32-unknown-unknown` and a matching wasm-bindgen-cli,
# see tools/wasm/build.sh). Not part of `ci`: CI runs it as its own job.
wasm:
	tools/wasm/build.sh

wasm-check: wasm
	cargo build --release
	node tools/wasm/check.mjs

ci: fmt-check lint test doc deny oracle

clean:
	cargo clean

# Fuzzing (cargo-fuzz + nightly, outside the main workspace). FUZZ_TIME is seconds per target.
FUZZ_TIME ?= 45
FUZZ_TARGETS = read_capture dissect_frame cli_table filter_parse

.PHONY: fuzz-seed fuzz-smoke
# Seed corpora are copied from corpus/ (not committed twice) into the gitignored fuzz/corpus/.
fuzz-seed:
	@for t in $(FUZZ_TARGETS); do mkdir -p fuzz/corpus/$$t; \
	  find corpus -type f \( -name '*.pcap' -o -name '*.pcapng' \) -exec cp {} fuzz/corpus/$$t/ \; ; done

fuzz-smoke: fuzz-seed
	@for t in $(FUZZ_TARGETS); do \
	  cargo +nightly fuzz run $$t -- -max_total_time=$(FUZZ_TIME) -dict=fuzz/dictionary.dict -rss_limit_mb=2048 || exit 1; done

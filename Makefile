# Developer entry points. `make ci` runs what CI runs.
.PHONY: all fmt fmt-check lint test doc deny corpus oracle bench bench-mem bench-mawi ci clean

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
	@# generated (random + nested ICMP errors): 99.99% on tshark 4.2.2, 99.94% on 4.6.10 (CI has 4.6.x):
	@# the versions differ on TCP cut at 14-15 bytes and on errors quoted inside errors.
	@# Threshold is the floor across both versions.
	@if [ -d corpus/generated ]; then python3 tools/oracle/run_all.py compare generated --min 99.9; fi
	@# flags on generated: line agreement differs only by single dissected cells, not flag handling.
	@if [ -d corpus/generated ]; then python3 tools/oracle/run_all.py flags generated --min 99.5; fi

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

ci: fmt-check lint test doc deny oracle

clean:
	cargo clean

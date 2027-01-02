# Developer entry points. `make ci` runs what CI runs.
.PHONY: wasm wasm-check all fmt fmt-check lint test doc deny corpus oracle oracle-metrics oracle-versions bench bench-mem bench-mawi bench-repro perf-check profile ci clean

all: ci

.PHONY: migration-check migration-check-built
migration-check:
	cargo build --release
	$(MAKE) migration-check-built

# Validate the exact documented commands with an already-built release binary.
migration-check-built:
	@awk '/^```bash$$/ { block++; next } /^```$$/ && block { exit } block { print } END { if (!block) exit 1 }' docs/migration.md > target/migration.sh
	bash target/migration.sh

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
	python3 tools/corpus/gen_tcp_cases.py corpus/tcp_cases

# Compare against tshark. Thresholds only ratchet up: raise them when agreement improves.
# CI runs these commands several at a time and in another order (tools/ci/oracle.py): after the build
# none may need another one or write a file that another one uses.
oracle:
	cargo build --release
	$(MAKE) migration-check-built
	python3 tools/oracle/run_all.py selftest
	python3 tools/oracle/decode_as.py
	python3 tools/oracle/udp_fragments.py
	python3 tools/oracle/ip_defrag.py
	python3 tools/oracle/ah.py
	python3 tools/oracle/ah_chain.py
	python3 tools/oracle/ah_fragments.py
	python3 tools/oracle/ip_payloads.py
	python3 tools/oracle/ipv6_extensions.py
	python3 tools/oracle/esp.py
	python3 tools/oracle/igmp.py
	python3 tools/oracle/icmp.py
	python3 tools/oracle/presence.py
	python3 tools/oracle/filter_emitted.py
	python3 tools/oracle/vrrp.py
	python3 tools/oracle/dhcp.py
	python3 tools/oracle/dhcpv6.py
	python3 tools/oracle/lldp.py
	python3 tools/oracle/mpls.py
	python3 tools/oracle/link_fields.py
	python3 tools/oracle/tcp_fields.py
	python3 tools/oracle/dccp.py
	python3 tools/oracle/ospf.py
	python3 tools/oracle/sctp.py
	python3 tools/oracle/ntp.py
	python3 tools/oracle/captured_dns.py
	python3 tools/oracle/service_names.py
	python3 tools/oracle/name_resolution.py
	python3 tools/oracle/name_blocks.py
	python3 tools/oracle/ssdp.py
	python3 tools/oracle/reports.py
	python3 tools/oracle/pipe_stop.py
	@# Live capture on loopback; without the right to capture it is skipped, or fails with OXISHARK_REQUIRE_CAPTURE=1 (#51).
	python3 tools/oracle/live.py
	@# Known attacks played into oxiwatch: every alert, none too many, how soon, at any speed, for hours (#875).
	python3 -m unittest discover -s tools/replay -p 'test_*.py'
	python3 tools/replay/check.py
	python3 tools/oracle/preferences.py
	python3 tools/oracle/log_level.py
	python3 -m unittest discover -s tools/oracle -p 'test_metrics.py'
	python3 -m unittest discover -s tools/oracle -p 'test_matrix.py'
	python3 -m unittest discover -s tools/oracle -p 'test_presence.py'
	python3 -m unittest discover -s tools/oracle -p 'test_reports.py'
	python3 -m unittest discover -s tools/oracle -p 'test_protocol_coverage.py'
	python3 -m unittest discover -s tools/oracle -p 'test_heldout.py'
	python3 -m unittest discover -s tools/oracle -p 'test_private_holdout.py'
	python3 -m unittest discover -s tools -p 'test_compare_capture.py'
	python3 -m unittest discover -s tools/bench -p 'test_repro.py'
	python3 -m unittest discover -s tools/bench -p 'test_regress.py'
	python3 -m unittest discover -s tools/bench -p 'test_release_candidate.py'
	python3 tools/oracle/versions.py --check-metrics
	python3 tools/oracle/run_all.py compare synthetic --min 100
	python3 tools/oracle/run_all.py compare loopback --min 100
	@# Conversation mode: tcp.stream, relative seq/ack, tcp.analysis.* (sequence analysis on, as tshark's defaults).
	python3 tools/oracle/run_all.py compare synthetic --mode flows --min 100
	python3 tools/oracle/run_all.py compare loopback --mode flows --min 100
	@# Flags (-r -T fields -e -E -c -n -q): same arguments to tshark and oxishark, stdout byte for byte.
	python3 tools/oracle/run_all.py flags synthetic --min 100
	python3 tools/oracle/tunnels.py
	python3 tools/oracle/ipv4_extensions.py
	python3 tools/oracle/bridges.py
	python3 tools/oracle/radio_hierarchy.py
	python3 tools/oracle/save.py
	python3 tools/oracle/copy_blocks.py
	python3 tools/oracle/lz4_input.py
	python3 tools/oracle/first_dns.py
	python3 tools/oracle/readme_examples.py
	python3 tools/oracle/packet_command.py
	python3 tools/agents/check.py
	python3 tools/agents/packets.py
	python3 tools/oracle/dns_hierarchy.py
	python3 tools/oracle/hex_dump.py
	python3 tools/oracle/text_summary.py
	@# The packet list: every line without the mark [oxishark] equals tshark's (#61).
	python3 tools/oracle/packet_list.py
	@# frame.protocols: every value without the mark [oxishark] equals tshark's (#1241).
	python3 tools/oracle/frame_protocols.py
	python3 tools/oracle/packet_blocks.py
	python3 tools/oracle/snoop.py
	python3 tools/oracle/read_format.py
	python3 tools/oracle/reader_faults.py
	python3 tools/oracle/summary.py
	python3 tools/oracle/eviction.py
	python3 tools/oracle/run_all.py flags loopback --min 100
	@# generated (random + edge cases + nested ICMP errors + DNS + HTTP): 100% on tshark 4.2.2 and 4.6.10
	@# (CI has 4.6.x). oxishark imitates the release it is compared with (OXISHARK_COMPAT, set by the
	@# oracle from `tshark -v`), so the threshold is the same on both.
	@if [ -d corpus/generated ]; then python3 tools/oracle/run_all.py compare generated --min 100; fi
	@if [ -d corpus/generated ]; then python3 tools/oracle/run_all.py compare generated --mode flows --min 100; fi
	@if [ -d corpus/generated ]; then python3 tools/oracle/run_all.py flags generated --min 100; fi
	@# TCP reassembly (HTTP over several segments): realistic conversations, the edge corpus (pipelined
	@# messages, loss, reordering, tiny segments) and random HTTP segments (#86, #87, #88, #93).
	@if [ -d corpus/reasm ]; then python3 tools/oracle/run_all.py compare reasm --mode reasm --min 100; fi
	@if [ -d corpus/reasm_edge ]; then python3 tools/oracle/run_all.py compare reasm_edge --mode reasm --min 100; fi
	@# Of the random captures one TLS segment differs (a keep-alive probe with a byte that comes later).
	@if [ -d corpus/generated ]; then python3 tools/oracle/run_all.py compare generated --mode reasm --min 99.99; fi
	@# TLS records split over several segments, with reassembly (#566): frames, fields and hierarchy.
	python3 tools/oracle/run_all.py compare tls_reasm --mode reasm --min 100
	python3 tools/oracle/run_all.py compare tls_reasm --mode flows --min 100
	python3 tools/oracle/tls_protocols.py
	@# Lost, late, repeated and tiny segments inside TLS records (#819, #820, #823), generated.
	python3 tools/oracle/tls_segments.py
	@# TLS records that the capture cuts at any byte, and resumed sessions (#1290, #1292), generated.
	python3 tools/oracle/tls_cuts.py
	@# Expert items and exceptions of IPv6, HTTP, SSDP, TCP, ICMPv6 and UDP (#726), generated.
	python3 tools/oracle/malformed_items.py
	@# tcp.reassembled_in on earlier segments with -2 (#89).
	python3 -m unittest discover -s tools/oracle -p 'test_tcp_reassembled_in.py'
	python3 tools/oracle/tcp_reassembled_in.py
	@# Protocol detection (#32): HTTP and DNS where tshark picks them by heuristics and conversation, on
	@# ports of other dissectors and free ones, with and without reassembly (the two seeds of the corpus).
	@if [ -d corpus/detect ]; then python3 tools/oracle/run_all.py compare detect --mode flows --min 100; fi
	@if [ -d corpus/detect ]; then python3 tools/oracle/run_all.py compare detect --mode reasm --min 100; fi
	@# Hand-shaped TCP cases (tools/corpus/gen_tcp_cases.py): spurious retransmissions and FIN-ended responses (#349).
	python3 tools/oracle/run_all.py compare tcp_cases --mode flows --min 100
	python3 tools/oracle/run_all.py compare tcp_cases --mode reasm --min 100
	@# Segments that overlap the previous one by one or a few bytes, with reassembly (#202).
	@if [ -d corpus/overlap ]; then python3 tools/oracle/run_all.py compare overlap --mode reasm --min 100; fi
	@# HART-IP on port 5094 next to HTTP, with and without reassembly (#98, #209).
	@if [ -d corpus/hart ]; then python3 tools/oracle/run_all.py compare hart --mode flows --min 100; fi
	@if [ -d corpus/hart ]; then python3 tools/oracle/run_all.py compare hart --mode reasm --min 100; fi
	@# TCP ports that take a segment by its payload (500, 199; #210), with and without reassembly.
	@if [ -d corpus/payload_ports ]; then python3 tools/oracle/run_all.py compare payload_ports --mode flows --min 100; fi
	@if [ -d corpus/payload_ports ]; then python3 tools/oracle/run_all.py compare payload_ports --mode reasm --min 100; fi
	@# HTTP header ends and FIN placement, spurious retransmissions, chunked bodies of any size (#556, #557).
	@if [ -d corpus/http_header ]; then python3 tools/oracle/run_all.py compare http_header --mode flows --min 100; fi
	@if [ -d corpus/http_header ]; then python3 tools/oracle/run_all.py compare http_header --mode reasm --min 100; fi
	@# HTTP streams cut into segments anywhere, and what is inside CONNECT tunnels (#853, #854, #304).
	@if [ -d corpus/http_cuts ]; then python3 tools/oracle/run_all.py compare http_cuts --mode flows --min 100; fi
	@if [ -d corpus/http_cuts ]; then python3 tools/oracle/run_all.py compare http_cuts --mode reasm --min 100; fi
	@# Statistics (-z conv,* and endpoints,*): the tables byte for byte, tshark vs oxishark (tools/oracle/stats.py).
	@# IP defragmentation is off on both sides (not implemented, see docs/tshark-behaviour.md).
	python3 tools/oracle/quoted.py
	@# UDP datagrams that the capture cuts inside their data: short frames and hierarchy (#1355).
	python3 tools/oracle/udp_cuts.py
	python3 tools/oracle/hierarchy.py
	@# Control characters, quotes and backslashes in text fields: fields, JSON, EK and filters (#1262).
	python3 tools/oracle/text_values.py
	python3 tools/oracle/icmp_srt.py
	python3 tools/oracle/icmp_pairs.py
	python3 tools/oracle/run_all.py stats synthetic --min 100
	python3 tools/oracle/run_all.py stats loopback --min 100
	@if [ -d corpus/reasm ]; then python3 tools/oracle/run_all.py stats reasm --min 100; fi
	@if [ -d corpus/reasm_edge ]; then python3 tools/oracle/run_all.py stats reasm_edge --min 100; fi
	@if [ -d corpus/generated ]; then python3 tools/oracle/run_all.py stats generated --min 100; fi
	@# Display filters (-Y): the set of frames that pass, tshark -Y vs oxishark -Y (see tools/oracle/filters.py).
	@# ~230 fixed expressions per corpus, then seeded random ones; cases the dissector gets wrong are
	@# listed as known gaps with their issue number and kept out of the count, never skipped silently.
	python3 -m unittest discover -s tools/oracle -p 'test_filters.py'
	python3 tools/oracle/filters.py all
	python3 tools/oracle/filter_layers.py
	python3 tools/oracle/filter_addresses.py
	python3 tools/oracle/filter_numbers.py
	python3 tools/oracle/json_output.py
	python3 tools/oracle/pdml.py
	python3 tools/oracle/xml_text.py
	python3 tools/oracle/raw_json.py
	python3 tools/oracle/record_fields.py
	python3 tools/oracle/read_filter.py
	python3 tools/oracle/isb.py
	python3 tools/oracle/packet_fcs.py
	python3 tools/oracle/time_fields.py
	@# Dates in display filters, with and without a zone (#1241).
	python3 tools/oracle/dates.py
	python3 tools/oracle/full_uri.py
	python3 tools/oracle/dns_flags.py
	python3 tools/oracle/dns_records.py
	python3 tools/oracle/link_aggregates.py
	python3 tools/oracle/long_io.py
	python3 tools/oracle/io_dot.py
	python3 tools/oracle/table_times.py
	python3 tools/oracle/follow_udp.py
	python3 tools/oracle/follow_tcp.py
	python3 tools/oracle/export_objects.py

# oxishark against several tshark versions (issue #37; slow, downloads ~40 MB, not in `make ci`).
# Needs `make corpus` for the generated corpus. Writes docs/tshark-versions.md and target/oracle/versions.json.
oracle-metrics:
	cargo build --release
	python3 tools/oracle/versions.py --metrics-only

oracle-versions:
	cargo build --release
	python3 -I tools/oracle/fetch_tshark.py
	python3 tools/oracle/versions.py --md docs/tshark-versions.md

# The compatibility matrix, docs/compatibility.md (#330): parsing, filters, fields, JSON and
# reassembly on the same tshark versions. Slow, not in `make ci`.
.PHONY: matrix-corpus oracle-matrix
matrix-corpus:
	python3 tools/corpus/prepare_matrix.py

oracle-matrix: matrix-corpus
	cargo build --release
	python3 -I tools/oracle/fetch_tshark.py
	python3 tools/oracle/matrix.py --corpus-manifest target/oracle/matrix-corpus.json --md docs/compatibility.md

# Benchmarks vs tshark (slow and noisy, not run in CI). Generated captures go to bench-data/ (ignored).
bench:
	cargo build --release
	python3 tools/bench/bench.py speed

# Reproducible comparison with tshark: same output, TCP sessions on and off (docs/benchmarks.md).
bench-repro:
	cargo build --release
	python3 tools/bench/repro.py

bench-mem:
	cargo build --release
	python3 tools/bench/bench.py mem
	@# Many concurrent TCP conversations: the memory of the conversation table, bounded and not.
	python3 tools/bench/bench.py flows
	@# The same with TCP reassembly: every conversation is a chunked HTTP message that never ends.
	python3 tools/bench/bench.py flows --http --flows 1000,100000

# Real traffic: first 100 MB of a pinned MAWI trace (downloaded, SHA-256 checked, not committed).
bench-mawi:
	cargo build --release
	python3 tools/bench/bench.py speed --mawi 100
	python3 tools/bench/bench.py mem --mawi 100

# Deterministic performance check (needs valgrind): instruction and allocation counts, no wall time.
# Baselines live on the perf-data branch (see docs/benchmarks.md); compare with `make perf-check BASE=old.json`.
perf-check:
	cargo build --release
	python3 tools/bench/regress.py measure --out bench-data/perf-new.json
	@if [ -n "$(BASE)" ]; then python3 tools/bench/regress.py compare $(BASE) bench-data/perf-new.json; fi

# Profiles (valgrind): callgrind and dhat of the standard workloads, see docs/profiling.md.
profile:
	CARGO_PROFILE_RELEASE_DEBUG=true cargo build --release --target-dir target-prof
	python3 tools/bench/profile.py

# Browser build (needs `rustup target add wasm32-unknown-unknown` and a matching wasm-bindgen-cli,
# see tools/wasm/build.sh). Not part of `ci`: CI runs it as its own job.
wasm:
	tools/wasm/build.sh

wasm-check: wasm
	cargo build --release
	node tools/wasm/check.mjs
	node tools/wasm/hostile.mjs

.PHONY: ci-checks
ci-checks:
	python3 -m unittest discover -s tools/ci

ci: ci-checks markers fmt-check lint test doc deny oracle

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

.PHONY: markers
markers:
	tools/check_conflict_markers.sh

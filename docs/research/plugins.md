# Dissector extensions

Research for #13. No plugin interface or loader is promised.

Since this was written, #613 chose WebAssembly and ruled Lua out. The Lua parts below are kept as research only.

## Decision

Keep the default CLI, core and browser build self-contained. When two independent
dissectors need the same extension points, try a reviewed workspace crate first.
If users need to install third-party binaries without rebuilding, prototype a
separately distributed Wasm runner. Lua is ruled out (#613). Defer native dynamic loading because it gives an extension
the privileges of the analyzer.

These are planning estimates in engineer-weeks for one developer familiar with
the parser. The prototype covers one stateless UDP protocol on Linux. The total
includes packaging, documentation, malformed input tests, CI and a second
protocol. Browser distribution, stream state and full Lua compatibility are
outside the estimates. Performance expectations below are hypotheses.

| Approach | Prototype | Total | User workflow | Expected dominant cost |
| --- | ---: | ---: | --- | --- |
| Reviewed Rust crate | 1 | 2–4 | Rebuild the application | Dispatch and collecting fields |
| Native dynamic library | 2–4 | 8–12 | Install a matching platform binary | Boundary checks and callbacks |
| Wasm module | 2–4 | 6–10 | Install one portable guest plus a runner | Compilation, copying and metering |
| Lua subset (ruled out) | 3–5 | 12–20 | Load a script against a pinned API | Interpreter, userdata and tree allocations |

## One small contract to test

Use a manifest with an interface version, unique protocol and field names,
types, size limits and a UDP port selector. Reject unknown required features,
duplicate names and ambiguous registrations at load time. Keep built-ins in
control of dispatch. Only explicitly enabled extensions receive payload bytes.
Never discover executable files relative to a capture.

Give a handler a bounded payload view, reported length and direction. A result
can decline, report truncation or return ordered, repeated typed fields with
byte ranges relative to the payload. Validate IDs, types, string lengths,
nesting depth, total output and checked range ends against captured bytes.
Discard partial results on failure and report the frame and extension ID.
The host owns filtering, formatting and statistics. Keep references local to
one call. Do not expose internal Rust layouts or grant capture-wide access.

### Reviewed crates

An in-tree crate can borrow slices, use checked access and share the existing
test matrix. Put the contract in a small leaf crate if a dependency cycle
would arise. The host registers implementations at build time. This adds
no external dependency and preserves the workspace ban on unsafe code. Require
workspace lint inheritance and review the entire build, including build scripts.
Safe Rust still permits file access, hangs and excessive allocation. Only trusted
code qualifies. Updates require rebuilding each target, including browser Wasm.

### Native libraries

A versioned C function table can support other languages. Specify calling
convention, integer widths, structure sizes, ownership, error codes and panic
containment. Keep buffers caller-owned. Pin the library for the process lifetime
so callbacks never outlive it. Ship per platform and architecture.

For Rust participants, [abi_stable](https://docs.rs/abi_stable/) offers checked
layout metadata and extensible prefix types. Its Rust conventions add a crate
dependency and require agreement on compatible types. A plain C consumer still
needs an explicit C contract. Neither option validates arbitrary pointers or
prevents a plugin from corrupting process memory. Loading and calling foreign
code requires trusted unsafe machinery even behind a safe wrapper. Moving it to
a dependency leaves that trust intact. An isolated helper with OS restrictions
would also introduce IPC and separate packaging.

### WebAssembly

Compare [Wasmtime](https://docs.wasmtime.dev/security.html) and
[Wasmer](https://docs.rs/wasmer/) in an optional host outside the default build.
Both bring external runtime code and a trusted native execution layer. Start
with Wasmtime for its documented [fuel and interruption controls](https://docs.wasmtime.dev/api/wasmtime/struct.Config.html).
Verify the chosen runtime version, supported targets, license, update policy
and compiler requirements separately from the core MSRV.

Allow only the declared interface. Disable WASI and inherited handles. Cap
module size, compilation time, instances, linear memory, tables and stack.
Use per-call fuel plus a wall deadline and bound host work separately. Limit
the runner process as well. Validate all guest offsets and copy results before
reentry. Discard trapped instances and reset state between captures. The guest
can still leak supplied bytes through output, so treat results as sensitive.
Measure cold load separately from warm calls. Batch small datagrams only if
copying dominates and per-frame budgets and error attribution survive.

### Lua compatibility (ruled out)

Use the public [Lua API manual](https://www.wireshark.org/docs/wsdg_html_chunked/wsluarm_modules.html)
as a vocabulary reference. [mlua](https://docs.rs/mlua/) embeds an interpreter.
It supplies bindings, while the host must reproduce packet API semantics.
Pin one Lua version. Keep the runtime and native dependencies in an optional
restricted process. Disable filesystem, OS, package loading, debug access and
native modules. Restrict input to text. Set allocator limits, instruction hooks,
a process deadline and bounded host callbacks.

Target a port-bound datagram decoder that reads a header and displays fields.

| Step | First compatibility surface |
| --- | --- |
| Declare | Proto, Proto.fields, ProtoField unsigned integers, strings, bytes, display bases, masks and value maps |
| Register | Proto.dissector and DissectorTable.get for udp.port with add |
| Read | Tvb captured and reported lengths, TvbRange slicing, uint, le_uint, string and bytes |
| Annotate | TreeItem.add and add_le, subtrees, append_text, pinfo ports and protocol and info columns |

Reject unsupported registrations explicitly. Defer heuristic dispatch, other
dissector calls, preferences, postdissectors, taps, GUI, reassembly and global
conversation state. A script relying on any of these may require a rewrite.
There is no measured plugin coverage percentage. Ask users for API inventories
and expected outputs, then test independently authored fixtures for each
requested pattern. Count a pattern only when registration, field order, values
and malformed cases agree. Publish the denominator before claiming broad coverage.

## Gates before adoption

Compare the same decoder built in and behind each candidate interface. Run
valid packets, every truncated prefix, oversized output, duplicate registrations
and invalid ranges. Exercise loops, traps and memory exhaustion in isolated
runners. Verify later frames remain usable. Require exact oracle agreement for
declared fields where an independent reference exists and golden results for
private protocols. Preserve all existing CI thresholds. Measure startup, packets
per second, peak RSS and tail latency for small and large datagrams, including
disabled extensions. Revisit the decision only with measured costs, real user
demand and explicit approval for any new dependency boundary.

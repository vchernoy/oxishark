# Third-Party Notices

This repository is dual-licensed under `MIT OR Apache-2.0` (see
[`LICENSE-MIT`](LICENSE-MIT) and [`LICENSE-APACHE`](LICENSE-APACHE)).

## Wireshark and TShark (no code used)

Wireshark and TShark are registered trademarks of the Wireshark Foundation.
`oxishark` is an independent project, not affiliated with or endorsed by them.

`oxishark` is a clean-room, behaviour-compatible implementation, implemented
without reading Wireshark source. It is written
from public documentation (RFCs and other specifications, the Wireshark and
TShark user manuals and man pages, the field reference) and from observing the
output of the `tshark` binary. The project's rule for contributors and agents is that Wireshark and
TShark source code is not read. Agents that write this code are instructed never
to read it and to use only its documentation and observed output; we cannot rule
out what the training data of the models contained. None of it is included. Field names and output formats are reproduced for
compatibility. The rule is in [`CLAUDE.md`](CLAUDE.md) and
[`CONTRIBUTING.md`](CONTRIBUTING.md).

## Zeek (BSD-3-Clause)

`oxiwatch` is an independent project. It is not part of the Zeek Project, nor
affiliated with it or endorsed by it.

Where Zeek's public documentation is silent, `oxiwatch` consulted parts of Zeek
9.0.2 (under its BSD-3-Clause license below) to reimplement compatible
behavior, defaults, and detection rules. No Zeek source code is copied verbatim,
and the specific files consulted are documented in
[`docs/oxiwatch.md`](docs/oxiwatch.md) and the corresponding `crates/oxiwatch/src/`
module comments.

The Wireshark/TShark side (`oxishark`) remains strictly clean-room: no
Wireshark or TShark source code is read.

### Zeek `COPYING` (`v9.0.2`)

Copyright (c) 1995-now, The Regents of the University of California
through the Lawrence Berkeley National Laboratory and the
International Computer Science Institute. All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are met:

(1) Redistributions of source code must retain the above copyright
    notice, this list of conditions and the following disclaimer.

(2) Redistributions in binary form must reproduce the above copyright
    notice, this list of conditions and the following disclaimer in the
    documentation and/or other materials provided with the distribution.

(3) Neither the name of the University of California, Lawrence Berkeley
    National Laboratory, U.S. Dept. of Energy, International Computer
    Science Institute, nor the names of contributors may be used to endorse
    or promote products derived from this software without specific prior
    written permission.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
ARE DISCLAIMED.  IN NO EVENT SHALL THE COPYRIGHT OWNER OR CONTRIBUTORS BE
LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
POSSIBILITY OF SUCH DAMAGE.

Note that some files in the distribution may carry their own copyright
notices.

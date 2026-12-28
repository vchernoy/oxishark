# Capture privacy

The analyzer reads your file in this browser. It does not upload the capture,
packet contents, file name or filter text. Loading the page or following a
documentation link requests public site files. Following a GitHub link takes
you to another site.

## Hosting

The hosted page at oxishark.org is published with GitHub Pages and served
through Cloudflare. Like any web host, they can log standard request data,
such as your IP address, the requested address, the time and the browser's
user agent, when you load the page or its files. These requests never
include a capture, packet contents, a file name or filter text.

The page loads no analytics or other third-party scripts. The site owner has
turned off the automatic injection of Cloudflare Web Analytics for this host, and
the page's Content Security Policy allows scripts only from the site itself, so a
script inserted by a proxy would be blocked before it ran. The
[downloadable HTML](wasm.md#verify-local-processing) avoids the host
entirely once saved.

Captures, coloring rules and column choices that the page kept in your browser under the earlier
address (vchernoy.xyz/oxishark) are not carried over to oxishark.org: browsers keep stored data
separately for each site address. Open the capture again; the old data can be cleared in the
browser's site-data settings for vchernoy.xyz. Nothing was ever sent to a server.

## What stays on this device

The hosted page caches the application for offline use. The browser can also
use private storage (OPFS) for packet bytes while a capture is open. With
**Keep a local copy of the capture for my next visit** checked, the browser can retain a copy and its index
in site storage, using IndexedDB as a fallback. Anyone using this browser
profile may be able to reopen it. See [storage limits](wasm.md#large-files-and-browser-storage-opfs).

Your **coloring rules** (the display filters you highlight and their colors) are saved in this browser's
local storage only. They are never sent anywhere, and they are not part of a stored capture. Clearing site
data removes them; so does deleting every rule in the editor. See [coloring rules](wasm.md#coloring-rules-user-rules-like-wiresharks-coloring-rules).

Your **table columns and time format** choice (preset, field names and time format, including the last custom list) is likewise kept in this browser's
local storage only, never sent anywhere and not part of a stored capture. Reset clears custom columns. Clearing site data also resets the preset.
See [table columns](wasm.md#table-columns-and-time-format-225).

Capture retention is off by default. Leave **Keep a local copy of the capture for my next visit** unchecked for sensitive captures. Close
the capture when finished. For a saved capture, use **forget** or **close
and delete stored data**. Close other tabs using it first. Clearing site
data in the browser removes all captures saved by this site and its offline
cache. Downloaded files and the original capture remain on disk.

## Check for yourself

1. Open the analyzer and wait for the offline indicator.
2. In Developer Tools, open Network, clear the log and select Offline.
3. Open a local capture, scroll the table and try a filter such as `dns`.
4. Select a packet, click an underlined value and inspect **Frame bytes**.
   Use a non-sensitive example to test the copy buttons. These operations
   should produce no network requests.

Copying moves the displayed bytes to your system clipboard. They can include
payload data. Other applications, clipboard history or clipboard sync may
retain a copy outside the browser. Closing a capture does not clear it.

The downloadable HTML runs from disk in memory without saving captures for
the next visit. See the [verification instructions](wasm.md#verify-local-processing)
and [privacy tracking issue](https://github.com/vchernoy/oxishark/issues/62).

Choosing Light or Dark saves only that preference in local storage (`oxishark.theme`). The Resolve names choice is kept the same way (`oxishark.names`); the names come from tables in the page and from the capture, never from the network. System removes it. Copy value writes the selected field to the system clipboard only on request.

Named layouts (`oxishark.layouts.v1`) include the name you enter, field names, widths, time format, row density and inspector settings. Choose names that do not disclose sensitive information. The browser stores them separately from captures. Delete a layout under View → Columns. When local storage is blocked, changes last only in the current tab.

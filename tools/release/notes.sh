#!/usr/bin/env bash
# Print the notes of a GitHub release: what changed (docs/release-notes/X.Y.Z.md, if it exists),
# then the install block. A pre-release shows the file of the version it leads to.
# Usage: notes.sh TAG PRERELEASE COMMIT   (PRERELEASE is true or false)
# The official commands are the same as in the README; a pre-release pins its own version,
# because the "latest" links and the installers' default point at the last official release.
set -euo pipefail
tag=$1
prerelease=$2
commit=$3
version=${tag#v}
repo=https://github.com/vchernoy/oxishark
changes=$(dirname "$0")/../../docs/release-notes/${version%%-*}.md

if [ -s "$changes" ]; then
  cat "$changes"
  # The first \n is for a file without a final newline: `---` right under text makes it a heading.
  printf '\n\n---\n\n'
fi

if [ "$prerelease" = true ]; then
  cat <<NOTES
## Install

This is a pre-release for testing. To install exactly this version:

Linux and macOS (installs \`oxishark\`, \`oxiwatch\` and \`oxishark-mcp\` into \`~/.local/bin\` after checking the SHA-256):

\`\`\`sh
curl -fsSL $repo/releases/download/$tag/install.sh | OXISHARK_VERSION=$version sh
\`\`\`

Windows (PowerShell, no admin rights; installs all three programs into \`%LOCALAPPDATA%\\oxishark\\bin\` and adds it to your user \`PATH\`):

\`\`\`powershell
\$env:OXISHARK_VERSION = '$version'; irm $repo/releases/download/$tag/install.ps1 | iex
\`\`\`

Homebrew (\`brew install vchernoy/oxishark/oxishark\`) is updated with official releases only.

Archives for each platform and \`SHA256SUMS\` are under **Assets** at the bottom of this page.
NOTES
else
  cat <<NOTES
## Install

Linux and macOS (installs \`oxishark\`, \`oxiwatch\` and \`oxishark-mcp\` into \`~/.local/bin\` after checking the SHA-256):

\`\`\`sh
curl -fsSL $repo/releases/latest/download/install.sh | sh
\`\`\`

Windows (PowerShell, no admin rights; installs all three programs into \`%LOCALAPPDATA%\\oxishark\\bin\` and adds it to your user \`PATH\`):

\`\`\`powershell
irm $repo/releases/latest/download/install.ps1 | iex
\`\`\`

Homebrew on macOS or Linux:

\`\`\`sh
brew install vchernoy/oxishark/oxishark
\`\`\`

Archives for each platform and \`SHA256SUMS\` are under **Assets** at the bottom of this page.
NOTES
fi
echo
echo "Built from commit [\`${commit:0:12}\`]($repo/commit/$commit), which all three programs print with \`--version\`."
echo
echo "To check that a downloaded file was built from it: \`gh attestation verify FILE --repo vchernoy/oxishark\` ([how](https://github.com/vchernoy/oxishark/blob/main/docs/releasing.md#check-where-a-file-comes-from))."
echo
echo "---"
echo

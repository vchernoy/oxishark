. "$PSScriptRoot\lib.ps1"
New-Item -ItemType Directory -Force "$HOME\captures" | Out-Null; Copy-Item "$env:GITHUB_WORKSPACE\web\examples\portscan.pcap" "$HOME\captures\"
cmd /c "cargo install --locked --git https://github.com/vchernoy/oxishark oxishark-mcp 2>&1" | Select-Object -Last 2
cmd /c 'npm install -g --silent @anthropic-ai/claude-code 2>&1' | Out-Null
Get-Command claude -All | Select-Object -ExpandProperty Source
$here = Get-Location
Try-It "claude mcp add quoted '--' oxishark-mcp --root `$HOME\captures"
Try-It "claude mcp add quoted_tilde '--' oxishark-mcp --root ~/captures"
Try-It "claude.cmd mcp add viacmd -- oxishark-mcp --root `$HOME\captures"
Try-It 'cmd /c "claude mcp add incmd -- oxishark-mcp --root %USERPROFILE%\captures"'
Try-It "& `"$env:ProgramFiles\Git\bin\bash.exe`" -c 'claude mcp add gitbash -- oxishark-mcp --root ~/captures'"
Try-It 'claude mcp list'
Say 'pwsh 7'; pwsh -NoProfile -Command "oxishark-mcp --root ~/captures call list_captures '{}'; claude.cmd mcp add seven -- oxishark-mcp --root ~/captures; claude.cmd mcp list" 2>&1 | ForEach-Object { "$_" }
exit 0

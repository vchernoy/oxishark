. "$PSScriptRoot\lib.ps1"
$repo = $env:GITHUB_WORKSPACE; $W = Join-Path $env:RUNNER_TEMP 'src'; New-Item -ItemType Directory -Force $W | Out-Null; Set-Location $W
rustc --version
h 'crates.io'; $t = Get-Date; cmd /c "cargo install --root $W\rel oxishark oxiwatch 2>&1" | Select-Object -Last 5; "took $(((Get-Date) - $t).TotalSeconds) s"
r "& $W\rel\bin\oxishark.exe --version"
h 'main'; $t = Get-Date; cmd /c "cargo install --root $W\main --locked --git https://github.com/vchernoy/oxishark oxishark oxiwatch oxishark-mcp 2>&1" | Select-Object -Last 5; "took $(((Get-Date) - $t).TotalSeconds) s"
$env:Path = "$W\main\bin;$env:Path"; r 'oxishark --version'; r 'oxishark-mcp --version'
h 'guide for agents in Git Bash (main)'; r "python `"$PSScriptRoot\guide_blocks.py`" `"$repo`" `"$env:ProgramFiles\Git\bin\bash.exe`""
h 'MCP server'
New-Item -ItemType Directory -Force "$HOME\captures" | Out-Null; Copy-Item "$repo\web\examples\portscan.pcap" "$HOME\captures\"
r "oxishark-mcp --root `$HOME\captures call list_captures '{}'"
r 'oxishark-mcp --root ~/captures call list_captures "{}"'
r "python -I `"$PSScriptRoot\mcp_client.py`" oxishark-mcp --root `"$HOME\captures`""
cmd /c 'npm install -g --silent @anthropic-ai/claude-code 2>&1' | Out-Null; r 'claude --version'
r 'claude mcp add captures -- oxishark-mcp --root ~/captures'
r 'claude mcp add full -- oxishark-mcp --root $HOME\captures'
r 'claude mcp list'; r 'claude mcp get captures'
Write-Host 'in pwsh 7:'; Set-Location $HOME
pwsh -NoProfile -Command "claude mcp add captures7 -- oxishark-mcp --root ~/captures; claude mcp list; oxishark-mcp --root ~/captures call list_captures '{}'" 2>&1 | ForEach-Object { "$_" }
exit 0

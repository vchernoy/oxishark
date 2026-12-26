# Runs the commands of docs/mcp.md as they stand there.
$ErrorActionPreference = 'Continue'
"PowerShell $($PSVersionTable.PSVersion)"
(Get-Command claude).Source
$page = Get-Content -Raw "$env:GITHUB_WORKSPACE\docs\mcp.md"
$ps = [regex]::Match($page, '(?s)```powershell\r?\n(.*?)\r?\n```').Groups[1].Value
$cmd = [regex]::Match($page, '`(claude mcp add captures -- [^`]*%USERPROFILE%[^`]*)`').Groups[1].Value
foreach ($run in @($ps, "cmd /c '$cmd'", "claude mcp add captures -- oxishark-mcp --root ~/captures")) {
  "`nPS> $run"
  Invoke-Expression "$run 2>&1" | ForEach-Object { "$_" }
  claude mcp get captures 2>&1 | ForEach-Object { "$_" }
  claude mcp remove captures 2>&1 | ForEach-Object { "$_" }
}
exit 0

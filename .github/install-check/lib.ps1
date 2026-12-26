function Say($t) { Write-Host "`n######## $t" }
# Show a command line, run it in this shell, cut the output, print the exit code.
function Try-It([string]$c) {
  Write-Host "PS> $c"; $global:LASTEXITCODE = 0
  $old = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
  try { $o = (Invoke-Expression "$c 2>&1" | ForEach-Object { "$_" }) -join "`n" } catch { $o = "EXCEPTION: $_" }
  $ErrorActionPreference = $old
  Write-Host $o.Substring(0, [Math]::Min(3000, $o.Length)); Write-Host "[rc=$LASTEXITCODE]"
}

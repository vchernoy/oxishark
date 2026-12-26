irm https://github.com/vchernoy/oxishark/releases/latest/download/install.ps1 | iex
choco install wireshark -y --no-progress 2>&1 | Select-Object -Last 2
python -I "$PSScriptRoot\live_windows.py" $env:GITHUB_WORKSPACE
exit 0

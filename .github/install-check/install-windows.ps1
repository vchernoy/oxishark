. "$PSScriptRoot\lib.ps1"
h 'system'; $PSVersionTable.PSVersion.ToString(); (Get-CimInstance Win32_OperatingSystem).Caption; $env:PROCESSOR_ARCHITECTURE
$W = Join-Path $env:RUNNER_TEMP 'new'; New-Item -ItemType Directory -Force $W | Out-Null; Set-Location $W
h 'README quick start'
irm https://github.com/vchernoy/oxishark/releases/latest/download/install.ps1 | iex
curl.exe -fsSLO https://raw.githubusercontent.com/vchernoy/oxishark/main/docs/samples/dns_basic.pcap
r 'oxishark -r dns_basic.pcap -Y dns -T fields -e frame.number -e dns.qry.name'
curl.exe -fsSLO https://raw.githubusercontent.com/vchernoy/oxishark/main/web/examples/reassembly.pcap
r 'oxishark -r reassembly.pcap -Y http.request.method -T fields -e frame.number -e tcp.segment -e http.request.method -e http.request.uri'
r 'oxishark --version'; r 'oxiwatch --version'; r 'oxiwatch -r reassembly.pcap -d logs --json'; r 'Get-ChildItem logs | Select-Object Name, Length | Out-String'
r "oxishark -r reassembly.pcap -Y 'http.host contains `"e`"' -T fields -e frame.number -e http.host"
r 'oxishark -r reassembly.pcap -q -z conv,tcp'
h 'a new terminal: PATH from the registry, cmd.exe'
$p = [Environment]::GetEnvironmentVariable('Path', 'Machine') + ';' + [Environment]::GetEnvironmentVariable('Path', 'User')
$keep = $env:Path; $env:Path = $p; r 'cmd.exe /c "oxishark --version & oxiwatch --version"'; $env:Path = $keep
h 'Authenticode and mark of the web'; r '(Get-AuthenticodeSignature (Get-Command oxishark).Source).Status'
h 'live capture without Wireshark'
r 'oxishark -D'; r 'oxiwatch -D'; r 'oxishark -i 1 -c 1 -T fields -e frame.number'
h 'Wireshark without Npcap (Chocolatey cannot install Npcap)'
choco install wireshark -y --no-progress 2>&1 | Select-Object -Last 6
r 'Get-ChildItem "$env:ProgramFiles\Wireshark\*cap.exe" | Select-Object Name | Out-String'
r 'Get-Service npcap'
r 'oxishark -D'; r 'oxiwatch -D'; r 'oxishark -L -i 1'
r 'oxishark -i 1 -c 1 -T fields -e frame.number'; r 'oxiwatch -i 1 -c 1 -d l1'; r 'oxishark -i Ethernet -c 1 -T fields -e frame.number'
r '& "$env:ProgramFiles\Wireshark\dumpcap.exe" -D'; r '& "$env:ProgramFiles\Wireshark\tshark.exe" -i 1 -c 1'
h 'live path through dumpcap, packets from a named pipe'
r "python -I `"$PSScriptRoot\live_windows.py`" `"$env:GITHUB_WORKSPACE`""
exit 0

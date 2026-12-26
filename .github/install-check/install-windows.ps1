. "$PSScriptRoot\lib.ps1"
Say 'system'; $PSVersionTable.PSVersion.ToString(); (Get-CimInstance Win32_OperatingSystem).Caption; $env:PROCESSOR_ARCHITECTURE
$W = Join-Path $env:RUNNER_TEMP 'new'; New-Item -ItemType Directory -Force $W | Out-Null; Set-Location $W
Say 'README quick start'
irm https://github.com/vchernoy/oxishark/releases/latest/download/install.ps1 | iex
curl.exe -fsSLO https://raw.githubusercontent.com/vchernoy/oxishark/main/docs/samples/dns_basic.pcap
Try-It 'oxishark -r dns_basic.pcap -Y dns -T fields -e frame.number -e dns.qry.name'
curl.exe -fsSLO https://raw.githubusercontent.com/vchernoy/oxishark/main/web/examples/reassembly.pcap
Try-It 'oxishark -r reassembly.pcap -Y http.request.method -T fields -e frame.number -e tcp.segment -e http.request.method -e http.request.uri'
Try-It 'oxishark --version'; Try-It 'oxiwatch --version'; Try-It 'oxiwatch -r reassembly.pcap -d logs --json'; Try-It 'Get-ChildItem logs | Select-Object Name, Length | Out-String'
Try-It "oxishark -r reassembly.pcap -Y 'http.host contains `"e`"' -T fields -e frame.number -e http.host"
Try-It 'oxishark -r reassembly.pcap -q -z conv,tcp'
Say 'a new terminal: PATH from the registry, cmd.exe'
$p = [Environment]::GetEnvironmentVariable('Path', 'Machine') + ';' + [Environment]::GetEnvironmentVariable('Path', 'User')
$keep = $env:Path; $env:Path = $p; Try-It 'cmd.exe /c "oxishark --version & oxiwatch --version"'; $env:Path = $keep
Say 'Authenticode and mark of the web'; Try-It '(Get-AuthenticodeSignature (Get-Command oxishark).Source).Status'
Say 'live capture without Wireshark'
Try-It 'oxishark -D'; Try-It 'oxiwatch -D'; Try-It 'oxishark -i 1 -c 1 -T fields -e frame.number'
Say 'Wireshark without Npcap (Chocolatey cannot install Npcap)'
choco install wireshark -y --no-progress 2>&1 | Select-Object -Last 6
Try-It 'Get-ChildItem "$env:ProgramFiles\Wireshark\*cap.exe" | Select-Object Name | Out-String'
Try-It 'Get-Service npcap'
Try-It 'oxishark -D'; Try-It 'oxiwatch -D'; Try-It 'oxishark -L -i 1'
Try-It 'oxishark -i 1 -c 1 -T fields -e frame.number'; Try-It 'oxiwatch -i 1 -c 1 -d l1'; Try-It 'oxishark -i Ethernet -c 1 -T fields -e frame.number'
Try-It '& "$env:ProgramFiles\Wireshark\dumpcap.exe" -D'; Try-It '& "$env:ProgramFiles\Wireshark\tshark.exe" -i 1 -c 1'
Say 'live path through dumpcap, packets from a named pipe'
Try-It "python -I `"$PSScriptRoot\live_windows.py`" `"$env:GITHUB_WORKSPACE`""
exit 0

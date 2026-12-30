# Install the oxishark, oxiwatch and oxishark-mcp command-line programs on Windows from a GitHub
# release, without admin rights.
#
#   irm https://github.com/vchernoy/oxishark/releases/latest/download/install.ps1 | iex
#
# Picks the x64 or ARM64 build, downloads it with SHA256SUMS from the release, checks the
# SHA-256, installs the programs it holds into %LOCALAPPDATA%\oxishark\bin and adds that folder
# to the user PATH (older releases lack oxiwatch.exe and/or oxishark-mcp.exe).
# Works in Windows PowerShell 5.1 and PowerShell 7. Settings, all optional:
#
#   $env:OXISHARK_VERSION        release to install, for example 0.1.0 (default: the latest)
#   $env:OXISHARK_INSTALL_DIR    where to put the programs (default: %LOCALAPPDATA%\oxishark\bin)
#   $env:OXISHARK_DOWNLOAD_BASE  URL of the directory that holds the archives (default: release)
#   $env:OXISHARK_NO_MODIFY_PATH set to 1 to leave the user PATH unchanged

& {
    $ErrorActionPreference = 'Stop'
    $ProgressPreference = 'SilentlyContinue'
    # Windows PowerShell 5.1 may default to TLS 1.0, which GitHub refuses.
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

    $repo = 'https://github.com/vchernoy/oxishark'

    # The native CPU, also when this PowerShell runs as x64 under emulation on ARM64.
    $native = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Environment' -ErrorAction SilentlyContinue).PROCESSOR_ARCHITECTURE
    if (-not $native) { $native = $env:PROCESSOR_ARCHITEW6432 }
    if (-not $native) { $native = $env:PROCESSOR_ARCHITECTURE }
    switch ($native) {
        'AMD64' { $target = 'x86_64-pc-windows-msvc' }
        'ARM64' { $target = 'aarch64-pc-windows-msvc' }
        default { throw "oxishark installer: unsupported CPU '$native' (64-bit x64 or ARM64 Windows is needed)" }
    }
    $archive = "oxishark-$target.zip"

    if ($env:OXISHARK_DOWNLOAD_BASE) {
        $base = $env:OXISHARK_DOWNLOAD_BASE.TrimEnd('/')
    } elseif ($env:OXISHARK_VERSION) {
        $base = "$repo/releases/download/v$($env:OXISHARK_VERSION.TrimStart('v'))"
    } else {
        $base = "$repo/releases/latest/download"
    }
    if ($env:OXISHARK_INSTALL_DIR) {
        $dir = $env:OXISHARK_INSTALL_DIR
    } else {
        $dir = Join-Path $env:LOCALAPPDATA 'oxishark\bin'
    }

    $tmp = Join-Path ([IO.Path]::GetTempPath()) ("oxishark-" + [Guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $tmp | Out-Null
    try {
        Write-Host "oxishark installer: downloading $archive from $base"
        Invoke-WebRequest -UseBasicParsing -Uri "$base/$archive" -OutFile (Join-Path $tmp $archive)
        Invoke-WebRequest -UseBasicParsing -Uri "$base/SHA256SUMS" -OutFile (Join-Path $tmp 'SHA256SUMS')

        $expected = $null
        foreach ($line in Get-Content (Join-Path $tmp 'SHA256SUMS')) {
            $fields = $line -split '\s+', 2
            if ($fields.Count -eq 2 -and $fields[1].TrimStart('*') -eq $archive) { $expected = $fields[0].ToLowerInvariant() }
        }
        if (-not $expected) { throw "oxishark installer: SHA256SUMS has no entry for $archive" }
        $actual = (Get-FileHash -Algorithm SHA256 -Path (Join-Path $tmp $archive)).Hash.ToLowerInvariant()
        if ($actual -ne $expected) {
            throw "oxishark installer: checksum mismatch for $archive (expected $expected, got $actual)"
        }

        $unpacked = Join-Path $tmp 'unpacked'
        Expand-Archive -Path (Join-Path $tmp $archive) -DestinationPath $unpacked
        New-Item -ItemType Directory -Force -Path $dir | Out-Null
        # Older releases omit oxiwatch.exe (<= 0.0.2) and/or oxishark-mcp.exe (<= 0.2.0).
        $programs = @('oxishark.exe')
        if (Test-Path (Join-Path $unpacked 'oxiwatch.exe')) { $programs += 'oxiwatch.exe' }
        if (Test-Path (Join-Path $unpacked 'oxishark-mcp.exe')) { $programs += 'oxishark-mcp.exe' }
        foreach ($program in $programs) {
            Copy-Item -Force (Join-Path $unpacked $program) (Join-Path $dir $program)
        }
    } finally {
        Remove-Item -Recurse -Force $tmp -ErrorAction SilentlyContinue
    }

    foreach ($program in $programs) {
        $exe = Join-Path $dir $program
        $version = & $exe --version
        if ($LASTEXITCODE -ne 0) { throw "oxishark installer: $exe does not run" }
        Write-Host "oxishark installer: installed $version to $exe"
    }
    if ($programs -notcontains 'oxiwatch.exe') {
        Write-Host 'oxishark installer: this release has no oxiwatch (releases after 0.0.2 do)'
        if (Test-Path (Join-Path $dir 'oxiwatch.exe')) {
            Write-Host "oxishark installer: the oxiwatch.exe already in $dir was left unchanged"
        }
    }
    if ($programs -notcontains 'oxishark-mcp.exe') {
        Write-Host 'oxishark installer: this release has no oxishark-mcp'
        if (Test-Path (Join-Path $dir 'oxishark-mcp.exe')) {
            Write-Host "oxishark installer: the oxishark-mcp.exe already in $dir was left unchanged"
        }
    }

    if ($env:OXISHARK_NO_MODIFY_PATH -ne '1') {
        $userPath = [Environment]::GetEnvironmentVariable('Path', 'User')
        $entries = @()
        if ($userPath) { $entries = $userPath -split ';' | Where-Object { $_ } }
        if ($entries -notcontains $dir) {
            [Environment]::SetEnvironmentVariable('Path', (($entries + $dir) -join ';'), 'User')
            Write-Host "oxishark installer: added $dir to your user PATH; open a new terminal to use it"
        }
        if (($env:Path -split ';') -notcontains $dir) { $env:Path = "$env:Path;$dir" }
    }
}

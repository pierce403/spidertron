#Requires -Version 5.1
# Downloads only the published Spidertron Windows release ZIP, verifies its SHA-256
# checksum, validates the binaries, and installs per-user without administrator rights.
$ErrorActionPreference = 'Stop'
try {
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12 -bor [Net.SecurityProtocolType]::Tls13
} catch {
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
}

function Fail([string]$Message) {
    Write-Error "spidertron: $Message"
    exit 1
}

$archName = $null
try {
    $archName = [System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString().ToLowerInvariant()
} catch {
    $archName = $env:PROCESSOR_ARCHITECTURE.ToLowerInvariant()
}

switch ($archName) {
    'x64'   { $target = 'windows-x86_64' }
    'amd64' { $target = 'windows-x86_64' }
    'arm64' { $target = 'windows-aarch64' }
    default { Fail "Supported Windows targets: x86_64 and ARM64; detected '$archName'." }
}

$installDir = if ($env:SPIDERTRON_INSTALL_DIR) {
    $env:SPIDERTRON_INSTALL_DIR
} else {
    Join-Path $env:LOCALAPPDATA 'Spidertron\bin'
}
if (-not [System.IO.Path]::IsPathRooted($installDir)) {
    Fail 'Install directory must be an absolute path.'
}

$asset = "spidertron-$target.zip"
$base = 'https://github.com/pierce403/spidertron/releases/latest/download'
$scratch = Join-Path ([System.IO.Path]::GetTempPath()) ("spidertron-install-" + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $scratch -Force | Out-Null

try {
    $archivePath = Join-Path $scratch $asset
    $checksumPath = Join-Path $scratch "$asset.sha256"

    Invoke-WebRequest -Uri "$base/$asset" -OutFile $archivePath -UseBasicParsing
    Invoke-WebRequest -Uri "$base/$asset.sha256" -OutFile $checksumPath -UseBasicParsing

    $checksumText = (Get-Content -LiteralPath $checksumPath -Raw).Trim()
    $parts = $checksumText -split '\s+'
    if ($parts.Count -ne 2 -or $parts[1] -ne $asset -or $parts[0] -notmatch '^[0-9a-fA-F]{64}$') {
        Fail 'Invalid release checksum file format.'
    }

    $actualHash = (Get-FileHash -LiteralPath $archivePath -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($actualHash -ne $parts[0].ToLowerInvariant()) {
        Fail 'Release SHA-256 mismatch; existing installation unchanged.'
    }

    $extractDir = Join-Path $scratch 'extract'
    Expand-Archive -LiteralPath $archivePath -DestinationPath $extractDir -Force
    $payload = Join-Path $extractDir "spidertron-$target"

    $verCli = (& (Join-Path $payload 'spidertron.exe') --version | Out-String).Trim()
    $verDaemon = (& (Join-Path $payload 'spidertrond.exe') --version | Out-String).Trim()
    $verDesktop = (& (Join-Path $payload 'spidertron-desktop.exe') --version | Out-String).Trim()

    if ($verCli -notmatch '^spidertron ([0-9]+\.[0-9]+\.[0-9]+)$') {
        Fail "Unexpected spidertron CLI version string: $verCli"
    }
    $version = $Matches[1]
    if ($verDaemon -ne "spidertrond $version") {
        Fail "Mismatched daemon version: $verDaemon"
    }
    if ($verDesktop -ne "spidertron-desktop $version") {
        Fail "Mismatched desktop version: $verDesktop"
    }

    New-Item -ItemType Directory -Path $installDir -Force | Out-Null

    $bins = @('spidertron.exe', 'spidertrond.exe', 'spidertron-desktop.exe')
    $pidTag = $PID
    foreach ($bin in $bins) {
        $src = Join-Path $payload $bin
        $dest = Join-Path $installDir $bin
        $staged = Join-Path $installDir ".spidertron-stage-$pidTag-$bin"
        Copy-Item -LiteralPath $src -Destination $staged -Force
        if (Test-Path -LiteralPath $dest) {
            $old = Join-Path $installDir ".spidertron-old-$pidTag-$bin"
            Move-Item -LiteralPath $dest -Destination $old -Force
            Move-Item -LiteralPath $staged -Destination $dest -Force
            Remove-Item -LiteralPath $old -Force -ErrorAction SilentlyContinue
        } else {
            Move-Item -LiteralPath $staged -Destination $dest -Force
        }
    }

    foreach ($extra in @('icon.ico', 'LICENSE', 'README.md')) {
        $srcExtra = Join-Path $payload $extra
        if (Test-Path -LiteralPath $srcExtra) {
            Copy-Item -LiteralPath $srcExtra -Destination (Join-Path $installDir $extra) -Force
        }
    }

    $markerPath = Join-Path $installDir '.spidertron-auto-update'
    if ($env:SPIDERTRON_NO_AUTO_UPDATE -and $env:SPIDERTRON_NO_AUTO_UPDATE -ne '0') {
        Remove-Item -LiteralPath $markerPath -Force -ErrorAction SilentlyContinue
    } else {
        Set-Content -LiteralPath $markerPath -Value 'enabled' -Encoding Ascii
    }

    if ($env:SPIDERTRON_SKIP_PATH_UPDATE -ne '1') {
        $userPath = [Environment]::GetEnvironmentVariable('Path', 'User')
        $entries = @()
        if ($userPath) {
            $entries = $userPath -split ';' | Where-Object { $_ -ne '' }
        }
        if ($entries -notcontains $installDir) {
            $newPath = if ($userPath) { "$userPath;$installDir" } else { $installDir }
            [Environment]::SetEnvironmentVariable('Path', $newPath, 'User')
            Write-Host "Added $installDir to your user PATH (open a new terminal to use spidertron directly)."
        }
    }

    # Create per-user Start Menu shortcut pointing to spidertron-desktop.exe
    try {
        $startMenuDir = if ($env:SPIDERTRON_START_MENU_DIR) {
            $env:SPIDERTRON_START_MENU_DIR
        } else {
            Join-Path $env:APPDATA 'Microsoft\Windows\Start Menu\Programs'
        }
        New-Item -ItemType Directory -Path $startMenuDir -Force | Out-Null
        $wsh = New-Object -ComObject WScript.Shell
        $lnk = $wsh.CreateShortcut((Join-Path $startMenuDir 'Spidertron.lnk'))
        $lnk.TargetPath = Join-Path $installDir 'spidertron-desktop.exe'
        $lnk.WorkingDirectory = $installDir
        $lnk.Description = 'Spidertron open-source attack proxy harness and local node'
        $ico = Join-Path $installDir 'icon.ico'
        if (Test-Path -LiteralPath $ico) {
            $lnk.IconLocation = "$ico,0"
        }
        $lnk.Save()
    } catch {
        Write-Warning "Could not create Start Menu shortcut: $_"
    }

    Write-Host "Installed spidertron $version ($target: spidertron.exe, spidertrond.exe, spidertron-desktop.exe) into $installDir"
    Write-Host 'Restart any running spidertrond.exe or spidertron-desktop.exe instance after updating.'
    if (Test-Path -LiteralPath $markerPath) {
        Write-Host 'Automatic update checks enabled. Use --no-auto-update or SPIDERTRON_NO_AUTO_UPDATE=1 to opt out.'
    } else {
        Write-Host 'Automatic update checks disabled. Run spidertron update to check manually.'
    }
    Write-Host 'Launch desktop: spidertron-desktop.exe'
    Write-Host 'Or headless:    spidertrond.exe  (then: spidertron.exe status)'
} finally {
    Remove-Item -LiteralPath $scratch -Recurse -Force -ErrorAction SilentlyContinue
}

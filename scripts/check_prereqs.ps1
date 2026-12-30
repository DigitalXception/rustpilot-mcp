#requires -Version 5.1
<#
.SYNOPSIS
Verifies the Stage 1 prerequisites and installs missing versions through WinGet.
.DESCRIPTION
Node.js 20 is the baseline; Stage 1 requires Node.js 22 or newer. WinGet
installs silently, but Windows may still require administrator consent.
#>

[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Invoke-NativeCheck {
    param([string]$Executable, [string[]]$Arguments)

    # Windows PowerShell 5.1 represents redirected native stderr as error records.
    $ErrorActionPreference = 'Continue'
    $lines = @(& $Executable @Arguments 2>&1)
    [pscustomobject]@{ ExitCode = $LASTEXITCODE; Lines = $lines }
}

function Update-ProcessPath {
    # Preserve the caller's PATH order, including any version manager overrides.
    $seen = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $paths = @(
        $env:Path
        [Environment]::GetEnvironmentVariable('Path', 'Machine')
        [Environment]::GetEnvironmentVariable('Path', 'User')
    )
    $entries = foreach ($path in $paths) {
        foreach ($entry in ($path -split ';')) {
            if ($entry -and $seen.Add($entry)) { $entry }
        }
    }
    $env:Path = $entries -join ';'
}

function Get-ApplicationPath {
    param([string]$Name)

    $application = Get-Command $Name -CommandType Application -ErrorAction SilentlyContinue |
        Select-Object -First 1
    if ($application) { $application.Path }
}

function Get-NodeVersion {
    $node = Get-ApplicationPath 'node.exe'
    if (-not $node) { return }
    $result = Invoke-NativeCheck $node @('--version')
    if ($result.ExitCode -ne 0) { return }
    foreach ($line in $result.Lines) {
        if ([string]$line -match '^v(\d+\.\d+\.\d+)$') { return [version]$Matches[1] }
    }
}

function Test-X64Executable {
    param([string]$Path)

    $reader = [IO.BinaryReader]::new([IO.File]::OpenRead($Path))
    try {
        # The DOS header points to the PE signature and COFF machine field.
        if ($reader.BaseStream.Length -lt 64 -or $reader.ReadUInt16() -ne 0x5A4D) { return $false }
        $reader.BaseStream.Position = 0x3C
        $peOffset = $reader.ReadUInt32()
        if ($peOffset -gt ($reader.BaseStream.Length - 6)) { return $false }
        $reader.BaseStream.Position = $peOffset
        return ($reader.ReadUInt32() -eq 0x00004550 -and $reader.ReadUInt16() -eq 0x8664)
    }
    finally {
        $reader.Dispose()
    }
}

function Get-DesktopRuntimeVersion {
    # Use the native Program Files directory even in 32-bit PowerShell. Do not
    # rely on PATH here: a 32-bit or other dotnet installation may appear first.
    $programFiles = $env:ProgramW6432
    if (-not $programFiles) { $programFiles = $env:ProgramFiles }
    $registeredX64 = $null
    $key = $null
    $registry = [Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine', 'Registry64')
    try {
        $key = $registry.OpenSubKey('SOFTWARE\dotnet\Setup\InstalledVersions\x64')
        if ($key) { $registeredX64 = $key.GetValue('InstallLocation') }
    }
    finally {
        if ($key) { $key.Dispose() }
        $registry.Dispose()
    }
    $hosts = @(
        Join-Path $programFiles 'dotnet\dotnet.exe'
        if ($registeredX64) { Join-Path $registeredX64 'dotnet.exe' }
        Get-ApplicationPath 'dotnet.exe'
    ) | Select-Object -Unique
    foreach ($hostPath in $hosts) {
        if (-not (Test-Path -LiteralPath $hostPath -PathType Leaf) -or -not (Test-X64Executable $hostPath)) { continue }
        $result = Invoke-NativeCheck $hostPath @('--list-runtimes')
        if ($result.ExitCode -ne 0) { continue }
        $versions = foreach ($line in $result.Lines) {
            if ([string]$line -match '^Microsoft\.WindowsDesktop\.App\s+(10\.\d+\.\d+)\s+\[') {
                [version]$Matches[1]
            }
        }
        if ($versions) { return ($versions | Sort-Object -Descending | Select-Object -First 1) }
    }
}

function Install-Prerequisite {
    param([string]$Id)

    $winget = Get-ApplicationPath 'winget.exe'
    if (-not $winget) { throw "WinGet is required to install $Id. Install or update Microsoft App Installer, then retry." }
    $package = @('--id', $Id, '--exact', '--source', 'winget', '--architecture', 'x64',
        '--disable-interactivity', '--accept-source-agreements')
    $result = Invoke-NativeCheck $winget (@('show') + $package)
    if ($result.ExitCode -ne 0) {
        throw ("WinGet could not confirm {0} x64 (exit 0x{1:X8}). Check the WinGet source and network access." -f $Id, $result.ExitCode)
    }

    Write-Host "Installing or upgrading $Id (x64) via WinGet..."
    $result = Invoke-NativeCheck $winget (@('install') + $package + @('--silent', '--accept-package-agreements'))
    if ($result.ExitCode -ne 0) {
        throw ("WinGet failed to install {0} (exit 0x{1:X8}). Check installer diagnostics and Windows administrator consent before retrying." -f $Id, $result.ExitCode)
    }
    Update-ProcessPath
}

try {
    . (Join-Path $PSScriptRoot 'resolve_python.ps1')
    $os = Get-CimInstance -ClassName Win32_OperatingSystem
    $processors = @(Get-CimInstance -ClassName Win32_Processor)
    if ($os.ProductType -ne 1 -or [int]$os.BuildNumber -lt 22000 -or $os.Caption -notmatch '\bWindows 11\b' -or
        -not [Environment]::Is64BitOperatingSystem -or $processors.Count -eq 0 -or
        @($processors | Where-Object { $_.Architecture -ne 9 }).Count -gt 0) {
        throw 'Stage 1 requires a Windows 11 workstation running natively on x64.'
    }
    Write-Host "Windows 11 workstation x64: build $($os.BuildNumber)"

    Update-ProcessPath
    $python = Get-StagePython
    if (-not $python) {
        Install-Prerequisite 'Python.Python.3.12'
        $python = Get-StagePython
    }
    if (-not $python) { throw 'Python 3.12 or newer is not usable from PATH or the Python launcher.' }
    $result = Invoke-NativeCheck $python @('--version')
    if ($result.ExitCode -ne 0 -or $result.Lines.Count -ne 1 -or [string]$result.Lines[0] -notmatch '^Python (\S+)$') {
        throw 'Could not report the selected Python version.'
    }
    Write-Host "Python: $($Matches[1]) (minimum 3.12)"

    $node = Get-NodeVersion
    if (-not $node -or $node.Major -lt 22) {
        Install-Prerequisite 'OpenJS.NodeJS.LTS'
        $node = Get-NodeVersion
    }
    if (-not $node -or $node.Major -lt 20) { throw 'Node.js 20 or newer is not usable from PATH.' }
    if ($node.Major -lt 22) {
        throw "Node.js $node meets the baseline, but Stage 1 requires 22 or newer. Check PATH for an older Node.js installation."
    }
    Write-Host "Node.js: $node (baseline 20, Stage 1 minimum 22)"

    $runtime = Get-DesktopRuntimeVersion
    if (-not $runtime) {
        Install-Prerequisite 'Microsoft.DotNet.DesktopRuntime.10'
        $runtime = Get-DesktopRuntimeVersion
    }
    if (-not $runtime) { throw 'The x64 dotnet host did not report Microsoft.WindowsDesktop.App 10.x.' }
    Write-Host "Microsoft.WindowsDesktop.App: $runtime (x64)"
    Write-Host 'Stage 1 prerequisites verified.'
}
catch {
    [Console]::Error.WriteLine("Stage 1 prerequisite check failed: $($_.Exception.Message)")
    exit 1
}

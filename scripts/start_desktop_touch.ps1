#requires -Version 5.1
[CmdletBinding()]
param(
    [ValidateSet('Start', 'Stop', 'Verify', 'Worker')][string]$Action = 'Start',
    [switch]$Stage1LabOnly,
    [switch]$Exclusive
)

# Emergency/legacy cleanup needs no opt-in. A raw server is never a Stage 2
# dependency and must not be started on a deployed or tunneled host.
if ($Action -ne 'Stop' -and -not $Stage1LabOnly) {
    throw 'Raw HTTP runner retired for deployment. -Stage1LabOnly is for an isolated, untunneled test desktop only.'
}

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$state = Join-Path $root 'tmp\desktop-touch'
$packageDir = Join-Path $root 'node_modules\@harusame64\desktop-touch-mcp'
$launcher = Join-Path $packageDir 'bin\launcher.js'
$probe = Join-Path $PSScriptRoot 'mcp_probe.py'
$port = 23847
$url = "http://127.0.0.1:$port/mcp"
$version = '2.4.6'

# Names are scoped to this checkout, Windows user, and interactive session.
$sha = [Security.Cryptography.SHA256]::Create()
try {
    $sid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    $id = [BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes(
        $sid + ':' + $root.ToUpperInvariant()))).Replace('-', '')
} finally { $sha.Dispose() }
$scope = "Local\rustpilot-desktop-touch-$id"
$jobName = "$scope-job"
$stopName = "$scope-stop"
$readyName = "$scope-ready"

# The dedicated worker joins a new Windows Job before it spawns anything.
# The job does not allow breakaway. Windows tears down the tree when the
# worker's job handle closes, even if the worker or the npm launcher crashes.
if (-not ('Rustpilot.DesktopTouchJob' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;

namespace Rustpilot {
    public static class DesktopTouchJob {
        [StructLayout(LayoutKind.Sequential)]
        private struct BasicLimits {
            public long PerProcessTime, PerJobTime;
            public uint Flags;
            public UIntPtr MinWorkingSet, MaxWorkingSet;
            public uint ActiveProcessLimit;
            public UIntPtr Affinity;
            public uint Priority, SchedulingClass;
        }
        [StructLayout(LayoutKind.Sequential)]
        private struct ExtendedLimits {
            public BasicLimits Basic;
            public ulong ReadOps, WriteOps, OtherOps, ReadBytes, WriteBytes, OtherBytes;
            public UIntPtr ProcessMemory, JobMemory, PeakProcessMemory, PeakJobMemory;
        }
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern IntPtr CreateJobObject(IntPtr attributes, string name);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern IntPtr OpenJobObject(uint access, bool inherit, string name);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool SetInformationJobObject(IntPtr job, int kind, ref ExtendedLimits limits, uint size);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool AssignProcessToJobObject(IntPtr job, IntPtr process);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool IsProcessInJob(IntPtr process, IntPtr job, out bool member);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern IntPtr OpenProcess(uint access, bool inherit, uint pid);
        [DllImport("kernel32.dll")]
        private static extern IntPtr GetCurrentProcess();
        [DllImport("kernel32.dll")]
        private static extern bool CloseHandle(IntPtr handle);

        public static void JoinNew(string name) {
            IntPtr job = CreateJobObject(IntPtr.Zero, name);
            int error = Marshal.GetLastWin32Error();
            if (job == IntPtr.Zero) throw new Win32Exception(error, "CreateJobObject failed: " + new Win32Exception(error).Message);
            bool joined = false;
            try {
                if (error == 183) throw new InvalidOperationException("The desktop-touch job already exists.");
                var limits = new ExtendedLimits();
                limits.Basic.Flags = 0x2000; // JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
                if (!SetInformationJobObject(job, 9, ref limits, (uint)Marshal.SizeOf(typeof(ExtendedLimits))))
                    throw new Win32Exception(Marshal.GetLastWin32Error());
                if (!AssignProcessToJobObject(job, GetCurrentProcess()))
                    throw new Win32Exception(Marshal.GetLastWin32Error());
                joined = true;
                // This non-inheritable job handle intentionally lives until worker process exit.
            } finally { if (!joined) CloseHandle(job); }
        }

        private static IntPtr Open(string name) {
            IntPtr job = OpenJobObject(4, false, name); // JOB_OBJECT_QUERY
            if (job == IntPtr.Zero) {
                int error = Marshal.GetLastWin32Error();
                if (error != 2) throw new Win32Exception(error);
            }
            return job;
        }
        public static bool Exists(string name) {
            IntPtr job = Open(name);
            if (job == IntPtr.Zero) return false;
            CloseHandle(job);
            return true;
        }
        public static bool Contains(string name, uint pid) {
            IntPtr job = Open(name);
            if (job == IntPtr.Zero) return false;
            try {
                IntPtr process = OpenProcess(0x1000, false, pid); // PROCESS_QUERY_LIMITED_INFORMATION
                if (process == IntPtr.Zero) return false;
                try {
                    bool member;
                    if (!IsProcessInJob(process, job, out member))
                        throw new Win32Exception(Marshal.GetLastWin32Error());
                    return member;
                } finally { CloseHandle(process); }
            } finally { CloseHandle(job); }
        }
    }
}
'@
}

function Get-Listener {
    Get-NetTCPConnection -State Listen -ErrorAction Stop | Where-Object LocalPort -eq $port
}

function Test-OwnedLoopbackListener {
    $ipv4 = $false
    foreach ($listener in @(Get-Listener)) {
        if ($listener.LocalAddress -notin @('127.0.0.1', '::1')) {
            throw "TCP port $port has a non-loopback listener. Refusing to use it."
        }
        if (-not [Rustpilot.DesktopTouchJob]::Contains($jobName, $listener.OwningProcess)) {
            throw "TCP port $port is occupied by a process outside this checkout's desktop-touch job."
        }
        if ($listener.LocalAddress -eq '127.0.0.1') { $ipv4 = $true }
    }
    return $ipv4
}

function Test-PinnedPackage {
    $manifest = Join-Path $packageDir 'package.json'
    if (-not (Test-Path -LiteralPath $launcher -PathType Leaf) -or
        -not (Test-Path -LiteralPath $manifest -PathType Leaf)) { return $false }
    try {
        $package = Get-Content -LiteralPath $manifest -Raw | ConvertFrom-Json
        return ($package.name -ceq '@harusame64/desktop-touch-mcp' -and $package.version -ceq $version)
    } catch { return $false }
}

function Find-Application([string]$Name) {
    $application = Get-Command $Name -CommandType Application -ErrorAction Stop | Select-Object -First 1
    if ($null -eq $application) { throw "Required application not found on PATH: $Name" }
    return $application.Source
}

function Get-RunnerPython {
    . (Join-Path $PSScriptRoot 'resolve_python.ps1')
    $pythonPath = Get-StagePython
    if ($pythonPath -isnot [string] -or -not [IO.Path]::IsPathRooted($pythonPath)) {
        throw 'A usable Python 3.12 or newer is required. Run scripts/check_prereqs.ps1 first.'
    }
    return $pythonPath
}

function Open-Signal([string]$Name) {
    try { return [Threading.EventWaitHandle]::OpenExisting($Name) }
    catch [Threading.WaitHandleCannotBeOpenedException] { return $null }
}

function Request-Stop {
    $signal = Open-Signal $stopName
    if ($null -eq $signal) { return $false }
    try { return $signal.Set() } finally { $signal.Dispose() }
}

function Invoke-Worker {
    # Do not ever join the caller's existing PowerShell process to the job.
    $argv = [Environment]::GetCommandLineArgs()
    $last = $argv.Length - 1
    if ($last -lt 5 -or $argv[$last - 4] -ne '-File' -or
        $argv[$last - 3] -ne $PSCommandPath -or $argv[$last - 2] -ne '-Action' -or
        $argv[$last - 1] -ne 'Worker' -or $argv[$last] -ne '-Stage1LabOnly') { throw 'Worker must be launched in a dedicated PowerShell process.' }

    $stop = $null
    $ready = $null
    $nodeProcess = $null
    $probeProcess = $null
    try {
        $created = $false
        $stop = [Threading.EventWaitHandle]::new($false, 'ManualReset', $stopName, [ref]$created)
        if (-not $created) { throw 'A desktop-touch worker already exists.' }
        $ready = [Threading.EventWaitHandle]::new($false, 'ManualReset', $readyName, [ref]$created)
        if (-not $created) { throw 'A desktop-touch readiness signal already exists.' }
        [Rustpilot.DesktopTouchJob]::JoinNew($jobName)
        if (@(Get-Listener).Count -ne 0) { throw "TCP port $port is already occupied; no process was stopped." }
        if (-not (Test-PinnedPackage)) { throw "Expected local desktop-touch package $version." }
        if ($stop.WaitOne(0)) { return }

        $env:DESKTOP_TOUCH_MCP_HOME = $state
        Remove-Item Env:DESKTOP_TOUCH_MCP_ALLOW_UNVERIFIED, Env:DESKTOP_TOUCH_MCP_OFFLINE_FALLBACK,
            Env:NODE_OPTIONS, Env:NODE_PATH, Env:GITHUB_TOKEN, Env:GH_TOKEN -ErrorAction SilentlyContinue
        $nodePath = Find-Application 'node.exe'
        $pythonPath = Get-RunnerPython
        $info = New-Object Diagnostics.ProcessStartInfo
        $info.FileName = $nodePath
        $info.Arguments = '"{0}" --http --port {1}' -f $launcher, $port
        $info.WorkingDirectory = $root
        $info.UseShellExecute = $false
        $info.CreateNoWindow = $true
        # The pinned launcher forwards stdin EOF to its runtime; keep the pipe
        # open. Drain output without persisting any upstream tool data.
        $info.RedirectStandardInput = $true
        $info.RedirectStandardOutput = $true
        $info.RedirectStandardError = $true
        try { $nodeProcess = [Diagnostics.Process]::Start($info) }
        catch { throw "Could not start the desktop-touch launcher with node.exe at '$nodePath': $($_.Exception.Message)" }
        $nodeProcess.BeginOutputReadLine()
        $nodeProcess.BeginErrorReadLine()

        $deadline = [Diagnostics.Stopwatch]::StartNew()
        while (-not (Test-OwnedLoopbackListener)) {
            if ($nodeProcess.HasExited) { throw "Desktop-touch launcher exited with code $($nodeProcess.ExitCode)." }
            if ($deadline.Elapsed.TotalSeconds -ge 420) { throw "Timed out waiting for the desktop-touch listener at $url." }
            if ($stop.WaitOne(250)) { return }
        }

        $probeInfo = New-Object Diagnostics.ProcessStartInfo
        $probeInfo.FileName = $pythonPath
        $probeInfo.Arguments = '"{0}"' -f $probe
        $probeInfo.WorkingDirectory = $root
        $probeInfo.UseShellExecute = $false
        $probeInfo.CreateNoWindow = $true
        try { $probeProcess = [Diagnostics.Process]::Start($probeInfo) }
        catch { throw "Could not start the MCP probe with python.exe at '$pythonPath': $($_.Exception.Message)" }
        $deadline.Restart()
        while (-not $probeProcess.WaitForExit(250)) {
            if ($stop.WaitOne(0)) { return }
            if ($deadline.Elapsed.TotalSeconds -ge 150) { throw 'Timed out during the MCP initialize/tools-list probe.' }
        }
        if ($probeProcess.ExitCode -ne 0) {
            throw "MCP initialize/tools-list probe failed (exit $($probeProcess.ExitCode))."
        }
        if (-not (Test-OwnedLoopbackListener)) { throw 'The owned desktop-touch listener disappeared during the probe.' }
        if ($stop.WaitOne(0)) { return }
        [void]$ready.Set()
        while (-not $stop.WaitOne(500)) {
            if ($nodeProcess.HasExited) { throw "Desktop-touch launcher exited with code $($nodeProcess.ExitCode)." }
        }
    } finally {
        if ($null -ne $probeProcess) { $probeProcess.Dispose() }
        if ($null -ne $nodeProcess) { $nodeProcess.Dispose() }
        if ($null -ne $ready) { $ready.Dispose() }
        if ($null -ne $stop) { $stop.Dispose() }
    }
}

if ($Action -eq 'Verify') {
    if (-not (Test-OwnedLoopbackListener)) {
        throw "No owned desktop-touch listener at $url. Start it explicitly before verification."
    }
    Write-Output "Verified owned desktop-touch loopback listener at $url."
    return
}

if ($Action -eq 'Worker') {
    Invoke-Worker
    exit 0
}

$mutex = [Threading.Mutex]::new($false, "$scope-control")
$locked = $false
$worker = $null
try {
    try { $locked = $mutex.WaitOne([TimeSpan]::FromMinutes(11)) }
    catch [Threading.AbandonedMutexException] { $locked = $true }
    if (-not $locked) { throw 'Timed out waiting for another desktop-touch start/stop invocation.' }

    if ($Action -eq 'Stop') {
        if (-not (Request-Stop) -and -not [Rustpilot.DesktopTouchJob]::Exists($jobName)) {
            Write-Output 'Desktop-touch is already stopped.'
            return
        }
        $timer = [Diagnostics.Stopwatch]::StartNew()
        do {
            $signal = Open-Signal $stopName
            if ($null -ne $signal) { $signal.Dispose() }
            if ($null -eq $signal -and -not [Rustpilot.DesktopTouchJob]::Exists($jobName)) {
                Write-Output 'Stopped the owned desktop-touch process tree.'
                return
            }
            Start-Sleep -Milliseconds 250
        } while ($timer.Elapsed.TotalSeconds -lt 35)
        throw 'The owned desktop-touch worker did not stop in time. No PID-based termination was attempted.'
    }

    $signal = Open-Signal $stopName
    if ($null -ne $signal) { $signal.Dispose() }
    $existing = $null -ne $signal -or [Rustpilot.DesktopTouchJob]::Exists($jobName)
    if ($Exclusive -and $existing) { throw 'An existing worker cannot be adopted by the exclusive test.' }
    if (-not $existing) {
        if (@(Get-Listener).Count -ne 0) { throw "TCP port $port is already occupied; no process was stopped." }
        if (-not (Test-Path -LiteralPath $probe -PathType Leaf)) { throw "MCP probe not found: $probe" }
        $nodePath = Find-Application 'node.exe'
        [void](Get-RunnerPython)
        $nodeVersion = & $nodePath --version
        if ($LASTEXITCODE -ne 0 -or $nodeVersion -notmatch '^v(\d+)\.' -or [int]$Matches[1] -lt 22) {
            throw 'Node.js 22 or newer is required.'
        }
        if (-not (Test-PinnedPackage)) {
            if ($Exclusive) { throw 'The exclusive lab requires the already installed pinned package.' }
            $npmPath = Find-Application 'npm.cmd'
            Push-Location -LiteralPath $root
            try {
                & $npmPath ci --ignore-scripts --no-audit --no-fund
                if ($LASTEXITCODE -ne 0) { throw "npm ci failed (exit $LASTEXITCODE)." }
            } finally { Pop-Location }
        }
        if (-not (Test-PinnedPackage)) { throw "Expected local desktop-touch package $version after npm ci." }
        [void](New-Item -ItemType Directory -Force -Path $state)
        $workerArgs = '-NoProfile -NonInteractive -File "{0}" -Action Worker -Stage1LabOnly' -f $PSCommandPath
        $windowsPowerShell = Join-Path ([Environment]::SystemDirectory) 'WindowsPowerShell\v1.0\powershell.exe'
        # Keep the worker in its own hidden console. On Windows PowerShell 5.1,
        # -RedirectStandard* also passes the caller's pipe writers to the worker,
        # so T14's captured Start command cannot reach EOF until after Stop.
        if ($Exclusive) {
            # Direct CreateProcess inherits the caller's Job; do not use shell brokering.
            $info = New-Object Diagnostics.ProcessStartInfo
            $info.FileName = $windowsPowerShell
            $info.Arguments = $workerArgs
            $info.WorkingDirectory = $root
            $info.UseShellExecute = $false
            $info.CreateNoWindow = $true
            $worker = [Diagnostics.Process]::Start($info)
        } else {
            $worker = Start-Process -FilePath $windowsPowerShell -ArgumentList $workerArgs `
                -WorkingDirectory $root -WindowStyle Hidden -PassThru
        }
    }

    $timer = [Diagnostics.Stopwatch]::StartNew()
    while ($timer.Elapsed.TotalSeconds -lt 600) {
        $ready = Open-Signal $readyName
        if ($null -ne $ready) {
            try {
                if ($ready.WaitOne(0) -and (Test-OwnedLoopbackListener)) {
                    if ($null -eq $worker) {
                        # Revalidate the current reviewed snapshot when reusing a worker.
                        $pythonPath = Get-RunnerPython
                        Push-Location -LiteralPath $root
                        try {
                            & $pythonPath $probe
                            if ($LASTEXITCODE -ne 0) { throw "MCP initialize/tools-list probe failed (exit $LASTEXITCODE)." }
                        } finally { Pop-Location }
                        if (-not (Test-OwnedLoopbackListener)) {
                            throw 'The owned desktop-touch listener disappeared during the probe.'
                        }
                    }
                    Write-Output "Desktop-touch $version is ready at $url (initialize and reviewed tools/list verified)."
                    return
                }
            } finally { $ready.Dispose() }
        }
        if ($null -ne $worker -and $worker.HasExited) {
            throw "Desktop-touch startup failed (worker exit $($worker.ExitCode))."
        }
        if ($null -eq $worker -and -not [Rustpilot.DesktopTouchJob]::Exists($jobName)) {
            $signal = Open-Signal $stopName
            if ($null -eq $signal) { throw 'The desktop-touch worker exited.' }
            $signal.Dispose()
        }
        Start-Sleep -Milliseconds 250
    }
    throw 'Timed out waiting for verified desktop-touch readiness.'
} catch {
    # Exclusive callers own the process tree via a Job and never signal by name.
    if ($Action -eq 'Start' -and $locked -and -not $Exclusive) {
        [void](Request-Stop)
    }
    throw
} finally {
    if ($null -ne $worker) { $worker.Dispose() }
    if ($locked) { $mutex.ReleaseMutex() }
    $mutex.Dispose()
}

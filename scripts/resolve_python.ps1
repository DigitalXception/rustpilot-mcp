#requires -Version 5.1

function Get-StagePython {
    <#
    .SYNOPSIS
    Returns the absolute executable path of a usable Python 3.12 or newer, or no output.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param()

    $aliasRoot = $null
    if ($env:LOCALAPPDATA) {
        $aliasRoot = (Join-Path $env:LOCALAPPDATA 'Microsoft\WindowsApps') + '\'
    }

    # ASCII output preserves paths with non-ASCII characters in Windows PowerShell 5.1.
    $probe = "import base64, sys; sys.exit(1) if sys.version_info < (3, 12, 0, 'final', 0) or not sys.executable else print(base64.b64encode(sys.executable.encode('utf-8')).decode('ascii'))"
    $applications = Get-Command python.exe, py.exe -CommandType Application -All -ErrorAction SilentlyContinue
    foreach ($application in $applications) {
        if ($aliasRoot -and $application.Path.StartsWith($aliasRoot, [StringComparison]::OrdinalIgnoreCase)) { continue }
        $arguments = @('-I', '-S', '-c', $probe)
        if ($application.Name -eq 'py.exe') { $arguments = @('-3') + $arguments }

        try {
            $output = @(& $application.Path @arguments 2>$null)
            if ($LASTEXITCODE -ne 0 -or $output.Count -ne 1) { continue }
            $executable = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($output[0]))
            if (-not $executable -or [IO.Path]::GetFullPath($executable) -ne $executable) { continue }
            if ($aliasRoot -and $executable.StartsWith($aliasRoot, [StringComparison]::OrdinalIgnoreCase)) { continue }
            if (Test-Path -LiteralPath $executable -PathType Leaf -ErrorAction SilentlyContinue) { return $executable }
        }
        catch {
            # A broken launcher or malformed result is not a usable interpreter.
            continue
        }
    }
}

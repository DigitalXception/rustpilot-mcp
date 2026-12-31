# Windows PowerShell 5.1+. Publication requires independent review and explicit consent.
[CmdletBinding(PositionalBinding = $false)]
param([string]$ExpectedHead, [string]$ExpectedBase, [switch]$DryRun)

$ErrorActionPreference = 'Stop'
$oidPattern = '^[0-9a-f]{40}$'
$origin = 'https://github.com/DigitalXception/rustpilot-mcp.git'
$originPattern = '^https://github\.com/DigitalXception/rustpilot-mcp(?:\.git)?$'
$privateOptions = '-c core.askPass= -c credential.interactive=never -c credential.helper=manager -c http.proxy= -c http.followRedirects=false -c http.sslVerify=true -c http.sslBackend=schannel -c protocol.allow=never -c protocol.https.allow=always'
$fetchArgs = "$privateOptions fetch --no-tags --no-recurse-submodules --no-auto-maintenance --no-write-fetch-head --refmap= $origin refs/heads/main:refs/remotes/origin/main"

function Invoke-PrivateGit([string]$Arguments, [int]$TimeoutMs) {
    $info = New-Object System.Diagnostics.ProcessStartInfo
    $info.FileName = $gitExe
    $info.Arguments = $Arguments
    $info.WorkingDirectory = (Get-Location).ProviderPath
    $info.UseShellExecute = $false
    $info.CreateNoWindow = $true
    $info.RedirectStandardInput = $true
    $info.RedirectStandardOutput = $true
    $info.RedirectStandardError = $true
    $process = [System.Diagnostics.Process]::Start($info)
    try {
        $process.StandardInput.Close()
        $null = $process.StandardOutput.BaseStream.CopyToAsync([System.IO.Stream]::Null)
        $null = $process.StandardError.BaseStream.CopyToAsync([System.IO.Stream]::Null)
        if (-not $process.WaitForExit($TimeoutMs)) {
            $oldPreference = $ErrorActionPreference
            try {
                $ErrorActionPreference = 'SilentlyContinue'
                & "$env:SystemRoot\System32\taskkill.exe" /PID $process.Id /T /F *> $null
                if (-not $process.HasExited) { $process.Kill() }
            } finally { $ErrorActionPreference = $oldPreference }
            return 'timeout'
        }
        if ($process.ExitCode -ne 0) { return 'failed' }
        return 'ok'
    } finally { $process.Dispose() }
}

function Read-Git {
    $value = & $gitExe @args 2>$null
    if ($LASTEXITCODE -ne 0) { throw 'Local Git guard failed.' }
    return $value
}

function Assert-PlainPath([string]$Path, [bool]$Directory) {
    $item = Get-Item -LiteralPath $Path -Force -ErrorAction SilentlyContinue
    if (-not $item -or $item.PSIsContainer -ne $Directory -or
        ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'Missing or unsafe runtime path (reparse points are refused).'
    }
}

function Assert-PythonRuntime {
    $venv = Join-Path $root '.venv'
    $cfg = @(Get-Content -LiteralPath (Join-Path $venv 'pyvenv.cfg'))
    $homeEntries = @($cfg | Where-Object { $_ -match '^\s*home\s*=' })
    $trusted = Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'Programs/Python/Python312'
    if ($homeEntries.Count -ne 1 -or ($homeEntries[0] -replace '^\s*home\s*=\s*', '') -ne $trusted.Replace('/', '\')) {
        throw 'The repo virtual environment does not use the approved installed Python 3.12.'
    }
    for ($parent = [IO.DirectoryInfo]$trusted; $parent; $parent = $parent.Parent) {
        Assert-PlainPath $parent.FullName $true
    }
    $launcher = Join-Path $trusted 'Lib/venv/scripts/nt/python.exe'
    foreach ($dir in 'Lib', 'Lib/venv', 'Lib/venv/scripts', 'Lib/venv/scripts/nt') {
        Assert-PlainPath (Join-Path $trusted $dir) $true
    }
    Assert-PlainPath (Join-Path $trusted 'python.exe') $false
    Assert-PlainPath $launcher $false
    if ((Get-FileHash -LiteralPath $launcher).Hash -ne (Get-FileHash -LiteralPath (Join-Path $venv 'Scripts/python.exe')).Hash -or
        (Get-ChildItem -LiteralPath (Join-Path $venv 'Scripts') -Force |
            Where-Object { $_.Name -match '\.(dll|_pth|pth)$|^pyvenv\.cfg$' })) {
        throw 'Unexpected virtual environment launcher or startup override.'
    }
}

function Assert-Runtime {
    # Walk directories before opening dependent files. Only a normal primary clone is supported.
    for ($parent = [IO.DirectoryInfo]$root; $parent; $parent = $parent.Parent) {
        Assert-PlainPath $parent.FullName $true
    }
    foreach ($dir in '.git', '.git/hooks', '.git/objects', 'scripts', '.venv', '.venv/Scripts') {
        Assert-PlainPath (Join-Path $root $dir) $true
    }
    foreach ($file in '.git/config', '.git/hooks/pre-push', 'scripts/pre-push', 'scripts/safe_push.ps1',
        'scripts/secret_scan.py', '.venv/pyvenv.cfg', '.venv/Scripts/python.exe') {
        Assert-PlainPath (Join-Path $root $file) $false
    }
    Assert-PythonRuntime
    foreach ($path in '.git/commondir', '.git/config.worktree', '.git/worktrees', '.git/shallow',
        '.git/info/grafts', '.git/objects/info/alternates', '.git/objects/info/http-alternates') {
        if (Test-Path -LiteralPath (Join-Path $root $path)) { throw 'Redirected or incomplete Git metadata refused.' }
    }
    # Read names only, without following includes. Do not ingest configuration values into diagnostics.
    $allow = '^(core\.(repositoryformatversion|filemode|bare|logallrefupdates|ignorecase|symlinks|autocrlf)|user\.(name|email)|branch\.main\.(remote|merge)|remote\.origin\.(url|pushurl|fetch)|commit\.gpgsign)$'
    $keys = @(Read-Git -C (Split-Path -Parent $gitExe) config --file (Join-Path $root '.git/config') --no-includes --name-only --list)
    if ($keys -cmatch '^url\.') { throw 'Git URL rewrites are refused.' }
    if ($keys -cmatch '^core\.hookspath$') { throw 'Redirected Git hooksPath is refused.' }
    if ($keys -cnotmatch $allow) { throw 'Unexpected local Git configuration; isolated publisher refused it.' }
    if ([IO.Path]::GetFullPath((Read-Git rev-parse --show-toplevel)) -ne $root -or
        (Read-Git rev-parse --show-object-format) -cne 'sha1') { throw 'Wrong repository root or object format.' }
    if (Get-ChildItem -LiteralPath (Join-Path $root '.git/hooks') -Force |
        Where-Object { $_.Name -cne 'pre-push' -and ($_.PSIsContainer -or $_.Name -cnotmatch '^[a-z-]+\.sample$') }) {
        throw 'Unexpected entries in the trusted hooks directory.'
    }
    $hook = Read-Git rev-parse --path-format=absolute --git-path hooks/pre-push
    if ([IO.Path]::GetFullPath($hook) -ne (Join-Path $root '.git/hooks/pre-push').Replace('/', '\') -or
        (Get-FileHash -LiteralPath $hook).Hash -ne (Get-FileHash -LiteralPath (Join-Path $root 'scripts/pre-push')).Hash) {
        throw 'The effective pre-push hook does not match the approved shim.'
    }
    foreach ($urls in @('fetch', 'push')) {
        $effective = if ($urls -eq 'fetch') { @(Read-Git remote get-url --all origin) }
                     else { @(Read-Git remote get-url --push --all origin) }
        if (@($effective).Count -ne 1 -or $effective -cnotmatch $originPattern) {
            throw "Expected exactly one pinned origin $urls URL."
        }
    }
}

function Assert-CleanMain {
    if ((Read-Git symbolic-ref --quiet HEAD) -cne 'refs/heads/main') { throw 'Expected branch main.' }
    if ((Read-Git rev-parse --verify refs/heads/main) -cne $ExpectedHead) { throw 'ExpectedHead does not match main.' }
    $null = Read-Git ls-files --error-unmatch -- scripts/pre-push scripts/secret_scan.py scripts/safe_push.ps1
    if ((Read-Git ls-files -v) -cmatch '^[a-zS] ') { throw 'Index has assume-unchanged or skip-worktree entries.' }
    if (Read-Git status --porcelain=v1 --untracked-files=all --ignore-submodules=none) {
        throw 'Working tree or index is dirty (including unignored untracked files).'
    }
    foreach ($state in 'MERGE_HEAD', 'CHERRY_PICK_HEAD', 'REVERT_HEAD', 'rebase-merge', 'rebase-apply', 'sequencer') {
        if (Test-Path -LiteralPath (Read-Git rev-parse --git-path $state)) { throw 'Git operation in progress.' }
    }
}

function Assert-ReviewedBase {
    if ((Read-Git rev-parse --verify 'refs/remotes/origin/main^{commit}') -cne $ExpectedBase) {
        throw 'Origin main does not match the reviewed ExpectedBase.'
    }
    & $gitExe merge-base --is-ancestor $ExpectedBase $ExpectedHead *> $null
    if ($LASTEXITCODE -ne 0) { throw 'ExpectedBase is not an ancestor of ExpectedHead; fast-forward refused.' }
}

$changedEnv = @{}
$pushedLocation = $false
try {
    if ($ExpectedHead -cnotmatch $oidPattern -or $ExpectedBase -cnotmatch $oidPattern) {
        throw 'Specify full lowercase 40-hex ExpectedHead and ExpectedBase object IDs.'
    }
    if ($ExpectedHead -ceq $ExpectedBase) { throw 'ExpectedHead and ExpectedBase must identify a nonempty outgoing range.' }
    if (Get-ChildItem Env: | Where-Object Name -Match '^(GIT_|GCM_|PYTHON|RP_PUBLISH_|SSL_CERT_|CURL_CA_BUNDLE$|CURL_SSL_BACKEND$)') {
        throw 'Inherited Git, credential helper, Python, TLS or publish overrides refused.'
    }
    $gitExe = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'Git/cmd/git.exe'
    # The scanner independently selects this OS-trusted installation, never the checkout.
    for ($parent = [IO.FileInfo]::new($gitExe).Directory; $parent; $parent = $parent.Parent) {
        Assert-PlainPath $parent.FullName $true
    }
    Assert-PlainPath $gitExe $false
    $envChanges = @{
        GIT_CONFIG_NOSYSTEM = '1'; GIT_CONFIG_GLOBAL = 'NUL'; GIT_CONFIG_SYSTEM = 'NUL';
        GIT_ATTR_NOSYSTEM = '1'; GIT_NO_LAZY_FETCH = '1'; GIT_NO_REPLACE_OBJECTS = '1'; GIT_TERMINAL_PROMPT = '0'; GCM_INTERACTIVE = 'Never';
        RP_PUBLISH_HEAD = $ExpectedHead; RP_PUBLISH_BASE = $ExpectedBase;
        PATH = "$(Split-Path -Parent $gitExe);$env:SystemRoot\System32;$env:SystemRoot"
    }
    foreach ($key in $envChanges.Keys) {
        $changedEnv[$key] = [Environment]::GetEnvironmentVariable($key, 'Process')
        [Environment]::SetEnvironmentVariable($key, $envChanges[$key], 'Process')
    }
    Push-Location -LiteralPath (Split-Path -Parent $PSScriptRoot)
    $pushedLocation = $true
    $root = (Get-Location).ProviderPath
    Assert-Runtime
    Assert-CleanMain
    & (Join-Path $root '.venv/Scripts/python.exe') -I -S -u -B (Join-Path $root 'scripts/secret_scan.py') *> $null
    if ($LASTEXITCODE -ne 0) { throw 'Secret scan failed or could not complete.' }
    Assert-CleanMain
    if ($DryRun) {
        Assert-ReviewedBase
        Write-Output 'PASS: local guards and secret scan against cached origin/main; no network used.'
        exit 0
    }
    Assert-Runtime
    $fetch = Invoke-PrivateGit $fetchArgs 15000
    if ($fetch -ne 'ok') { throw "Pre-push origin fetch: $fetch." }
    Assert-Runtime
    Assert-CleanMain
    Assert-ReviewedBase
    # The hook compares the server's push advertisement with ExpectedBase, not merely the fetched ref.
    # Git's normal receive-pack old-object check then rejects a concurrent ref change.
    $push = Invoke-PrivateGit "$privateOptions -c core.hooksPath=.git/hooks -c push.followTags=false -c push.recurseSubmodules=no push --porcelain $origin ${ExpectedHead}:refs/heads/main" 120000
    if ($push -ne 'ok') { throw "Push: $push; remote state not verified. Do not retry blindly." }
    Assert-Runtime
    $fetch = Invoke-PrivateGit $fetchArgs 15000
    if ($fetch -ne 'ok') { throw "Push succeeded but verification fetch: $fetch." }
    Assert-CleanMain
    $counts = Read-Git rev-list --left-right --count refs/heads/main...refs/remotes/origin/main
    if ($counts -notmatch '^0\s+0$') { throw 'Post-push main/origin divergence is not 0 0.' }
    Write-Output 'PASS: pushed main to origin; ahead/behind 0 0.'
    exit 0
} catch {
    if ($_.Exception -is [System.Management.Automation.RuntimeException] -and $_.Exception.WasThrownFromThrowStatement) {
        [Console]::Error.WriteLine($_.Exception.Message)
    } else {
        [Console]::Error.WriteLine(('Safe publish error: {0} at line {1}.' -f $_.Exception.GetType().Name, $_.InvocationInfo.ScriptLineNumber))
    }
    exit 1
} finally {
    if ($pushedLocation) { Pop-Location }
    foreach ($key in $changedEnv.Keys) { [Environment]::SetEnvironmentVariable($key, $changedEnv[$key], 'Process') }
}

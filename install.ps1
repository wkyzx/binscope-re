<#
.SYNOPSIS
    Installs the binscope-re Universal Binary Analysis Agent Skill into supported local AI host directories.

.DESCRIPTION
    Performs preflight integrity checks on SKILL.md, references/, scripts/, and assets/, copies or symlinks
    the skill into Claude Code, Antigravity, Cursor, Codex, or generic .agents directories, and checks Python
    runtime plus optional binary-analysis library availability without mutating system PATH.

.PARAMETER Target
    Target platform: claude, antigravity, cursor, codex, agents, or all (default: all).

.PARAMETER Scope
    Installation scope: user (home profile) or project (current working directory) (default: user).

.PARAMETER Mode
    Installation mode: copy (default on Windows; requires no elevation) or symlink.

.EXAMPLE
    .\install.ps1 -Target antigravity -Scope user -Mode copy

.EXAMPLE
    .\install.ps1 -Target all -Scope project -Mode copy
#>
[CmdletBinding()]
param(
    [ValidateSet("claude", "antigravity", "cursor", "codex", "agents", "all")]
    [string]$Target = "all",

    [ValidateSet("user", "project")]
    [string]$Scope = "user",

    [ValidateSet("copy", "symlink")]
    [string]$Mode = "copy"
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$SkillName = "binscope-re"
$RepoRoot = Split-Path -Parent $MyInvocation.MyCommand.Path

function Test-Preflight {
    $requiredPaths = @(
        "SKILL.md",
        "references",
        "scripts",
        "assets",
        "adapters"
    )
    $missing = @()
    foreach ($rel in $requiredPaths) {
        $full = Join-Path $RepoRoot $rel
        if (-not (Test-Path -LiteralPath $full)) {
            $missing += $rel
        }
    }
    if ($missing.Count -gt 0) {
        Write-Error ("Preflight failed. Missing required repository paths: " + ($missing -join ", "))
        exit 1
    }
    Write-Host "[OK] Preflight verified ($RepoRoot)" -ForegroundColor Green
}

function Get-DestinationPath {
    param(
        [string]$Platform,
        [string]$InstallScope
    )
    $baseDir = if ($InstallScope -eq "user") { $env:USERPROFILE } else { (Get-Location).Path }
    switch ($Platform) {
        "claude"      { return Join-Path $baseDir ".claude\skills\$SkillName" }
        "antigravity" {
            if ($InstallScope -eq "user") {
                return Join-Path $baseDir ".gemini\config\skills\$SkillName"
            }
            return Join-Path $baseDir ".agents\skills\$SkillName"
        }
        "codex"       { return Join-Path $baseDir ".codex\skills\$SkillName" }
        "agents"      { return Join-Path $baseDir ".agents\skills\$SkillName" }
        "cursor"      { return Join-Path $baseDir ".cursor\rules\binscope-re.mdc" }
        default       { throw "Unsupported target platform: $Platform" }
    }
}

function Install-SkillBundle {
    param(
        [string]$DestPath,
        [string]$InstallMode
    )
    $parentDir = Split-Path -Parent $DestPath
    if (-not (Test-Path -LiteralPath $parentDir)) {
        New-Item -ItemType Directory -Path $parentDir -Force | Out-Null
    }

    if (Test-Path -LiteralPath $DestPath) {
        Remove-Item -LiteralPath $DestPath -Recurse -Force
    }

    if ($InstallMode -eq "symlink") {
        try {
            New-Item -ItemType SymbolicLink -Path $DestPath -Target $RepoRoot -Force | Out-Null
            Write-Host "[LINK] $DestPath -> $RepoRoot" -ForegroundColor Cyan
            return
        } catch {
            Write-Warning "Symlink creation failed (requires Developer Mode or elevation). Falling back to copy mode."
        }
    }

    New-Item -ItemType Directory -Path $DestPath -Force | Out-Null
    $itemsToCopy = @("SKILL.md", "README.md", "LICENSE", "references", "scripts", "assets", "adapters")
    foreach ($item in $itemsToCopy) {
        $src = Join-Path $RepoRoot $item
        if (Test-Path -LiteralPath $src) {
            Copy-Item -LiteralPath $src -Destination $DestPath -Recurse -Force
        }
    }
    Write-Host "[COPY] $DestPath" -ForegroundColor Green
}

function Install-CursorRule {
    param(
        [string]$DestFile,
        [string]$InstallMode
    )
    $srcRule = Join-Path $RepoRoot "adapters\cursor-rules.mdc"
    if (-not (Test-Path -LiteralPath $srcRule)) {
        Write-Warning "Cursor adapter not found at $srcRule; skipping."
        return
    }
    $parentDir = Split-Path -Parent $DestFile
    if (-not (Test-Path -LiteralPath $parentDir)) {
        New-Item -ItemType Directory -Path $parentDir -Force | Out-Null
    }
    if (Test-Path -LiteralPath $DestFile) {
        Remove-Item -LiteralPath $DestFile -Force
    }
    if ($InstallMode -eq "symlink") {
        try {
            New-Item -ItemType SymbolicLink -Path $DestFile -Target $srcRule -Force | Out-Null
            Write-Host "[LINK] $DestFile -> $srcRule" -ForegroundColor Cyan
            return
        } catch {
            Write-Warning "Cursor rule symlink failed; falling back to copy mode."
        }
    }
    Copy-Item -LiteralPath $srcRule -Destination $DestFile -Force
    Write-Host "[COPY] $DestFile" -ForegroundColor Green
}

function Invoke-BoundedCommand {
    param(
        [string]$FilePath,
        [string]$Arguments,
        [int]$TimeoutMs = 5000
    )
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $FilePath
    $psi.Arguments = $Arguments
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $psi.RedirectStandardInput = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true

    $proc = New-Object System.Diagnostics.Process
    $proc.StartInfo = $psi
    [void]$proc.Start()
    $proc.StandardInput.Close()
    $stdoutTask = $proc.StandardOutput.ReadToEndAsync()
    $stderrTask = $proc.StandardError.ReadToEndAsync()
    if (-not $proc.WaitForExit($TimeoutMs)) {
        try { $proc.Kill() } catch {}
        return [PSCustomObject]@{ ExitCode = -1; StdOut = ""; StdErr = "timeout" }
    }
    $proc.WaitForExit()
    return [PSCustomObject]@{
        ExitCode = $proc.ExitCode
        StdOut   = $stdoutTask.GetAwaiter().GetResult().Trim()
        StdErr   = $stderrTask.GetAwaiter().GetResult().Trim()
    }
}

function Test-PythonEnvironment {
    Write-Host ""
    Write-Host "Runtime & Optional Dependency Diagnostics (read-only; PATH unchanged):" -ForegroundColor Yellow

    $pyPath = $null
    $isPyLauncher = $false
    foreach ($candidate in @("python", "py")) {
        $cmds = @(Get-Command $candidate -All -ErrorAction SilentlyContinue | Where-Object {
            $_.CommandType -eq "Application" -and $_.Source -notlike "*\Microsoft\WindowsApps\*"
        })
        if ($cmds.Count -gt 0) {
            $pyPath = $cmds[0].Source
            $isPyLauncher = ($candidate -eq "py")
            break
        }
    }

    if (-not $pyPath) {
        Write-Warning "Python 3.9+ not found on PATH. Core scripts require Python 3.9+."
        return
    }

    $verArg = if ($isPyLauncher) { "-3 --version" } else { "--version" }
    $verRes = Invoke-BoundedCommand -FilePath $pyPath -Arguments $verArg -TimeoutMs 5000
    $verText = if ($verRes.StdOut) { $verRes.StdOut } else { $verRes.StdErr }
    Write-Host "  Python: $verText ($pyPath)"

    $probeExpr = "import importlib.util, json; mods = ['z3', 'frida', 'pefile', 'capstone']; print(json.dumps({m: (importlib.util.find_spec(m) is not None) for m in mods}))"
    $probeArg = if ($isPyLauncher) { "-3 -B -c `"$probeExpr`"" } else { "-B -c `"$probeExpr`"" }
    try {
        $probeRes = Invoke-BoundedCommand -FilePath $pyPath -Arguments $probeArg -TimeoutMs 5000
        if ($probeRes.ExitCode -ne 0 -or -not $probeRes.StdOut) {
            Write-Warning "Could not probe optional Python modules."
            return
        }
        $status = $probeRes.StdOut | ConvertFrom-Json
        foreach ($prop in $status.PSObject.Properties) {
            $state = if ($prop.Value) { "installed" } else { "optional (not installed)" }
            Write-Host ("  {0,-10}: {1}" -f $prop.Name, $state)
        }
    } catch {
        Write-Warning "Could not probe optional Python modules."
    }
}

Test-Preflight

$targets = if ($Target -eq "all") {
    @("claude", "antigravity", "codex", "agents", "cursor")
} else {
    @($Target)
}

$installedPaths = @()
foreach ($t in $targets) {
    $dest = Get-DestinationPath -Platform $t -InstallScope $Scope
    if ($t -eq "cursor") {
        Install-CursorRule -DestFile $dest -InstallMode $Mode
    } else {
        Install-SkillBundle -DestPath $dest -InstallMode $Mode
    }
    $installedPaths += "${t}: $dest"
}

Test-PythonEnvironment

Write-Host ""
Write-Host "Installation complete ($($installedPaths.Count) target(s))." -ForegroundColor Green

# AmberLock Installer for Windows (PowerShell)
# Usage (from clone):  .\install.ps1
# Usage (1-command):   irm https://raw.githubusercontent.com/DeepaprakashRajaram/amberlock/main/install.ps1 | iex

$ErrorActionPreference = "Stop"

$RepoUrl = if ($env:AMBERLOCK_REPO_URL) { $env:AMBERLOCK_REPO_URL } else { "https://github.com/DeepaprakashRajaram/amberlock.git" }
$InstallHome = if ($env:AMBERLOCK_HOME) { $env:AMBERLOCK_HOME } else { Join-Path $env:USERPROFILE ".amberlock" }

Write-Host "=== AmberLock Installer (Windows PowerShell) ===" -ForegroundColor Red

$LocalRepo = $null
if ($PSScriptRoot -and (Test-Path (Join-Path $PSScriptRoot "pyproject.toml"))) {
    $LocalRepo = $PSScriptRoot
}

$InstallSrc = if ($LocalRepo) {
    Write-Host "[INFO] Installing from local repo: $LocalRepo"
    $LocalRepo
} else {
    Write-Host "[INFO] Installing from GitHub: git+$RepoUrl"
    "git+$RepoUrl"
}

$AmberLockBin = $null
if (Get-Command uv -ErrorAction SilentlyContinue) {
    Write-Host "[INFO] Using uv tool install (isolated environment)..."
    uv tool install --force $InstallSrc
    if ($LASTEXITCODE -ne 0) { throw "uv tool install failed with exit code $LASTEXITCODE" }
    $cmd = Get-Command amberlock -ErrorAction SilentlyContinue
    if ($cmd) {
        $AmberLockBin = $cmd.Source
    } else {
        $AmberLockBin = Join-Path $env:USERPROFILE ".local\bin\amberlock.exe"
    }
} else {
    $PythonExe = $null
    if (Get-Command python -ErrorAction SilentlyContinue) {
        $PythonExe = "python"
    } elseif (Get-Command py -ErrorAction SilentlyContinue) {
        $PythonExe = "py"
    } else {
        throw "Python 3.11+ (or uv) is required. Install uv: https://docs.astral.sh/uv/"
    }

    $VenvDir = Join-Path $InstallHome "venv"
    $ScriptsDir = Join-Path $VenvDir "Scripts"
    Write-Host "[INFO] Creating isolated virtualenv at $VenvDir..."
    New-Item -ItemType Directory -Force -Path $InstallHome | Out-Null
    if ($PythonExe -eq "py") {
        & py -3 -m venv $VenvDir
    } else {
        & $PythonExe -m venv $VenvDir
    }
    if ($LASTEXITCODE -ne 0) { throw "venv creation failed" }

    $VenvPython = Join-Path $ScriptsDir "python.exe"
    & $VenvPython -m pip install --upgrade pip | Out-Null
    & $VenvPython -m pip install $InstallSrc
    if ($LASTEXITCODE -ne 0) { throw "pip install failed" }

    $AmberLockBin = Join-Path $ScriptsDir "amberlock.exe"

    # Offer non-destructive PATH hint instead of mutating system PATH unexpectedly
    $UserPath = [Environment]::GetEnvironmentVariable("Path", "User")
    if (-not $UserPath -or ($UserPath -notlike "*$ScriptsDir*")) {
        Write-Host ""
        Write-Host "[TIP] Add AmberLock to your User PATH with:" -ForegroundColor Yellow
        Write-Host "  [Environment]::SetEnvironmentVariable('Path', [Environment]::GetEnvironmentVariable('Path','User') + ';$ScriptsDir', 'User')"
    }
}

Write-Host ""
Write-Host "[OK] Installed AmberLock: $AmberLockBin" -ForegroundColor Green

if ($AmberLockBin -and (Test-Path $AmberLockBin)) {
    Write-Host ""
    & $AmberLockBin doctor
}

Write-Host ""
Write-Host "=== Connect Your AI Harness ==="
Write-Host "  Claude Code:  claude mcp add amberlock -- amberlock stdio"
Write-Host "  Codex CLI:    codex mcp add amberlock -- amberlock stdio"
Write-Host "  Antigravity:  amberlock config --client antigravity   (~/.gemini/config/mcp_config.json)"
Write-Host "  Cursor:       amberlock config --client cursor        (~/.cursor/mcp.json)"
Write-Host "  VS Code:      amberlock config --client vscode        (.vscode/mcp.json)"
Write-Host "  Wrap Any MCP: amberlock wrap -- npx -y @modelcontextprotocol/server-filesystem ."
Write-Host "  All Snippets: amberlock config --client all"
Write-Host "  Instant Demo: amberlock demo"

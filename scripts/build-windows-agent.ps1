<#
.SYNOPSIS
    Builds arcsyn-agent.exe on a Windows machine.

.DESCRIPTION
    Checks for Rust and the Microsoft C++ build tools, builds the agent in release
    mode from Cargo.lock, and copies arcsyn-agent.exe with its SHA-256 into -OutDir.
    It changes nothing outside the repository and the Rust toolchain, and installs
    nothing itself: when a prerequisite is missing it prints the winget command.

    On Windows the agent enrolls (enroll, login) and reports status. The tunnel
    (up, down) is Linux only for now.

.PARAMETER Target
    Rust target triple. Defaults to this machine's architecture:
    x86_64-pc-windows-msvc or aarch64-pc-windows-msvc.

.PARAMETER OutDir
    Where to put the executable. Defaults to dist\windows in the repository.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File scripts\build-windows-agent.ps1

.EXAMPLE
    .\scripts\build-windows-agent.ps1 -Target x86_64-pc-windows-msvc
#>
[CmdletBinding()]
param(
    [ValidateSet("x86_64-pc-windows-msvc", "aarch64-pc-windows-msvc")]
    [string]$Target,
    [string]$OutDir
)

$ErrorActionPreference = "Stop"
Set-StrictMode -Version Latest

$root = Split-Path -Parent $PSScriptRoot
if (-not (Test-Path (Join-Path $root "Cargo.toml"))) {
    throw "Run this script from an ArcSyn checkout: Cargo.toml was not found in $root."
}
if (-not $OutDir) { $OutDir = Join-Path $root "dist\windows" }
if (-not $Target) {
    $Target = if ($env:PROCESSOR_ARCHITECTURE -eq "ARM64") { "aarch64-pc-windows-msvc" } else { "x86_64-pc-windows-msvc" }
}
$arm = $Target -like "aarch64-*"
$missing = @()

function Step([string]$Text) { Write-Host "==> $Text" -ForegroundColor Cyan }

# 1. Rust. The repository pins no toolchain; the CI image uses Rust 1.90 (edition 2024 needs 1.85+).
Step "Checking Rust"
if (-not (Get-Command cargo -ErrorAction SilentlyContinue)) {
    $missing += "Rust: winget install --id Rustlang.Rustup -e   (then open a new terminal)"
} else {
    $version = (& rustc --version) -replace "^rustc (\d+\.\d+).*", '$1'
    if ([version]$version -lt [version]"1.85") {
        $missing += "Rust 1.85 or later (found $version): rustup update stable"
    }
    Write-Host "    $(& cargo --version)"
}

# 2. MSVC linker and C compiler. The ring crate (TLS) compiles C and assembly.
Step "Checking the Microsoft C++ build tools"
$vswhere = Join-Path ${env:ProgramFiles(x86)} "Microsoft Visual Studio\Installer\vswhere.exe"
$component = if ($arm) { "Microsoft.VisualStudio.Component.VC.Tools.ARM64" } else { "Microsoft.VisualStudio.Component.VC.Tools.x86.x64" }
$vs = $null
if (Test-Path $vswhere) {
    $vs = & $vswhere -latest -products * -requires $component -property installationPath
}
if (-not $vs) {
    $workload = "--add Microsoft.VisualStudio.Workload.VCTools --add $component --includeRecommended"
    if ($arm) { $workload += " --add Microsoft.VisualStudio.Component.VC.Llvm.Clang" }
    $missing += "C++ build tools with $component" + ":`n      winget install --id Microsoft.VisualStudio.2022.BuildTools -e --override `"--wait --passive $workload`""
} else {
    Write-Host "    $vs"
}

# 3. ring needs clang to build for Windows on ARM64.
if ($arm -and $vs) {
    Step "Checking clang (needed by ring on ARM64)"
    $clang = Get-Command clang -ErrorAction SilentlyContinue
    if ($clang) {
        $clang = $clang.Source
    } else {
        $clang = @(
            (Join-Path $vs "VC\Tools\Llvm\ARM64\bin\clang.exe"),
            (Join-Path $vs "VC\Tools\Llvm\x64\bin\clang.exe"),
            (Join-Path $env:ProgramFiles "LLVM\bin\clang.exe")
        ) | Where-Object { Test-Path $_ } | Select-Object -First 1
    }
    if ($clang) {
        Write-Host "    $clang"
        # The cc crate finds clang for this target through these variables.
        $env:CC_aarch64_pc_windows_msvc = $clang
        $env:PATH = (Split-Path -Parent $clang) + ";" + $env:PATH
    } else {
        $missing += "clang: add `"C++ Clang tools for Windows`" in the Visual Studio Installer, or winget install --id LLVM.LLVM -e"
    }
}

if ($missing) {
    Write-Host ""
    Write-Host "Missing prerequisites. Install them, open a new terminal and run this script again:" -ForegroundColor Yellow
    $missing | ForEach-Object { Write-Host "  - $_" }
    exit 1
}

Step "Adding the $Target target"
& rustup target add $Target
if ($LASTEXITCODE) { throw "rustup could not add $Target." }

Step "Building arcsyn-agent for $Target"
Push-Location $root
try {
    & cargo build --release --locked --features agent --bin arcsyn-agent --target $Target
    if ($LASTEXITCODE) { throw "cargo build failed (exit code $LASTEXITCODE)." }
} finally {
    Pop-Location
}

$targetDir = if ($env:CARGO_TARGET_DIR) { $env:CARGO_TARGET_DIR } else { Join-Path $root "target" }
$built = Join-Path $targetDir "$Target\release\arcsyn-agent.exe"
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
$exe = Join-Path $OutDir "arcsyn-agent.exe"
Copy-Item -Force $built $exe

Step "Checking the executable"
$reported = & $exe --version
if ($LASTEXITCODE) { throw "$exe --version failed." }
$hash = (Get-FileHash -Algorithm SHA256 $exe).Hash.ToLowerInvariant()
Set-Content -Encoding ascii -Path "$exe.sha256" -Value "$hash  arcsyn-agent.exe"

Write-Host ""
Write-Host "Built $reported for $Target" -ForegroundColor Green
Write-Host "  $exe"
Write-Host "  SHA-256 $hash"
Write-Host ""
Write-Host "Try it:  $exe enroll --server http://<registry>:8080 --key <enrollment key>"

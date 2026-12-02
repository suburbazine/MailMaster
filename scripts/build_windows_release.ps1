<#
.SYNOPSIS
Builds, optionally Authenticode-signs (via Azure Artifact Signing + `az login`),
and packages MailMaster Windows x64 (`mailmaster.exe` + `mailmaster_core.dll`)
as both a portable ZIP and a Velopack Setup.exe installer.
#>
param(
    [switch]$NoSign,
    [switch]$NoInstaller,
    [switch]$SkipTests
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot

$env:PATH = "$env:USERPROFILE\dev\flutter\bin;$env:USERPROFILE\.cargo\bin;$env:USERPROFILE\.dotnet\tools;C:\Program Files\Microsoft SDKs\Azure\CLI2\wbin;$env:PATH"

# Enforce version parity between Flutter pubspec.yaml, Rust Cargo.toml, and Runner.rc
$pubspecMatch = (Select-String -Path "$root\app\pubspec.yaml" -Pattern '^version:\s*([0-9]+\.[0-9]+\.[0-9]+)\+([0-9]+)').Matches[0]
$ver = $pubspecMatch.Groups[1].Value
$buildNum = $pubspecMatch.Groups[2].Value
$cargoVer = (Select-String -Path "$root\rust\Cargo.toml" -Pattern '^version\s*=\s*"([0-9]+\.[0-9]+\.[0-9]+)"').Matches[0].Groups[1].Value
if ($ver -ne $cargoVer) {
    throw "Version mismatch: app/pubspec.yaml is $ver+$buildNum but rust/Cargo.toml is $cargoVer"
}

function Get-SignConfig {
    $cfgPath = Join-Path $root "signing.json"
    if (-not (Test-Path $cfgPath)) {
        Write-Host "WARNING: UNSIGNED (no signing.json; copy signing.example.json)" -ForegroundColor Yellow
        return $null
    }
    $sc = Get-Content $cfgPath -Raw | ConvertFrom-Json
    if (-not (Get-Command sign -ErrorAction SilentlyContinue)) {
        throw "signing.json found, but 'sign' CLI is missing. Install via: dotnet tool install -g --prerelease sign"
    }
    return $sc
}

function Get-SignArgs($sc) {
    return @(
        "--verbosity", "warning",
        "--timestamp-url", $sc.timestamp_url,
        "--artifact-signing-endpoint", $sc.endpoint,
        "--artifact-signing-account", $sc.account,
        "--artifact-signing-certificate-profile", $sc.profile
    )
}

function Invoke-Sign([string]$target, $sc) {
    Write-Host "Signing $target via Azure Artifact Signing ($($sc.account)/$($sc.profile))..." -ForegroundColor Cyan
    $env:AZURE_TOKEN_CREDENTIALS = "dev"
    $args = @("code", "artifact-signing") + (Get-SignArgs $sc) + @($target)
    & sign @args
    if ($LASTEXITCODE -ne 0) { throw "Azure Artifact Signing failed on $target (is 'az login' active?)" }

    $sig = Get-AuthenticodeSignature $target
    if ($sig.Status -ne "Valid") { throw "Authenticode status for $target is $($sig.Status) - $($sig.StatusMessage)" }
    if (-not $sig.TimeStamperCertificate) { throw "Signature on $target is not timestamped" }
    Write-Host "  Signed & timestamped: $($sig.SignerCertificate.Subject)" -ForegroundColor Green
}

Write-Host "=== Building MailMaster Windows x64 v$ver+$buildNum ===" -ForegroundColor Cyan

if (-not $SkipTests) {
    Push-Location "$root\rust"
    cargo test --workspace --locked
    if ($LASTEXITCODE -ne 0) { throw "Rust tests failed" }
    Pop-Location

    Push-Location "$root\app"
    flutter analyze
    if ($LASTEXITCODE -ne 0) { throw "flutter analyze failed" }
    flutter test
    if ($LASTEXITCODE -ne 0) { throw "flutter test failed" }
    Pop-Location
}

Push-Location "$root\rust"
cargo build --release -p core-ffi
if ($LASTEXITCODE -ne 0) { throw "cargo build core-ffi failed" }
Pop-Location

Push-Location "$root\app"
flutter build windows --release
if ($LASTEXITCODE -ne 0) { throw "flutter build windows failed" }
Pop-Location

$releaseDir = Join-Path $root "app\build\windows\x64\runner\Release"
$stageDir   = Join-Path $root "dist\windows-stage"
$outDir     = Join-Path $root "dist\windows-release"

Remove-Item -Recurse -Force $stageDir, $outDir -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Force $stageDir, $outDir | Out-Null
Copy-Item -Recurse -Force "$releaseDir\*" $stageDir

$exePath = Join-Path $stageDir "mailmaster.exe"
$dllPath = Join-Path $stageDir "mailmaster_core.dll"
if (-not (Test-Path $exePath)) { throw "Missing $exePath" }
if (-not (Test-Path $dllPath)) { throw "Missing $dllPath" }

$signed = $false
$sc = $null
if (-not $NoSign) {
    $sc = Get-SignConfig
    if ($sc) {
        Invoke-Sign $exePath $sc
        Invoke-Sign $dllPath $sc
        $signed = $true
    }
}

$zipPath = Join-Path $outDir "MailMaster-v$ver-windows-x64.zip"
Compress-Archive -Path "$stageDir\*" -DestinationPath $zipPath -Force
Write-Host "Portable ZIP: $zipPath" -ForegroundColor Green

if (-not $NoInstaller -and (Get-Command vpk -ErrorAction SilentlyContinue)) {
    $vpkOut = Join-Path $root "dist\velopack"
    Remove-Item -Recurse -Force $vpkOut -ErrorAction SilentlyContinue
    New-Item -ItemType Directory -Force $vpkOut | Out-Null

    $iconPath = Join-Path $root "app\windows\runner\resources\app_icon.ico"
    $vpkArgs = @(
        "pack",
        "--packId", "Xtremission.MailMaster",
        "--packVersion", $ver,
        "--packDir", $stageDir,
        "--mainExe", "mailmaster.exe",
        "--packTitle", "MailMaster",
        "--packAuthors", "Xtremission LLC",
        "--runtime", "win-x64",
        "--outputDir", $vpkOut
    )
    if (Test-Path $iconPath) { $vpkArgs += @("--icon", $iconPath) }
    if ($signed) {
        $signCmd = "sign code artifact-signing " + ((Get-SignArgs $sc) -join " ") + " {{file}}"
        $vpkArgs += @("--signTemplate", $signCmd)
        $env:AZURE_TOKEN_CREDENTIALS = "dev"
    }

    & vpk @vpkArgs
    if ($LASTEXITCODE -ne 0) { throw "vpk pack failed" }

    $setupSrc = Join-Path $vpkOut "Xtremission.MailMaster-win-Setup.exe"
    $setupDst = Join-Path $outDir "MailMaster-v$ver-windows-x64-Setup.exe"
    Copy-Item -Force $setupSrc $setupDst
    if ($signed) {
        $sig = Get-AuthenticodeSignature $setupDst
        if ($sig.Status -ne "Valid") { throw "Setup.exe Authenticode verification failed: $($sig.Status)" }
        Write-Host "Verified signed installer: $setupDst" -ForegroundColor Green
    } else {
        Write-Host "Unsigned installer: $setupDst" -ForegroundColor Yellow
    }
}

Write-Host "=== Windows release outputs in $outDir ===" -ForegroundColor Green
Get-ChildItem $outDir | Select-Object Name, Length

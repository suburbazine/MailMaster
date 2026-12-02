# MailMaster (com.xtremission.mailmaster) Build Helper Script
param(
    [switch]$SkipAndroid,
    [switch]$SkipWindows,
    [switch]$RunTests
)

$ErrorActionPreference = "Stop"
$env:PATH = "$env:USERPROFILE\dev\flutter\bin;$env:USERPROFILE\.cargo\bin;$env:USERPROFILE\dev\jdk-17\bin;$env:LOCALAPPDATA\Android\Sdk\platform-tools;$env:PATH"
$env:ANDROID_HOME = "$env:LOCALAPPDATA\Android\Sdk"
$env:JAVA_HOME = "$env:USERPROFILE\dev\jdk-17"

$root = Split-Path -Parent $PSScriptRoot

# Enforce version parity between Flutter pubspec.yaml and Rust workspace Cargo.toml
$pubspecLine = (Select-String -Path "$root\app\pubspec.yaml" -Pattern '^version:\s*([0-9]+\.[0-9]+\.[0-9]+)\+([0-9]+)').Matches[0]
$flutterSemver = $pubspecLine.Groups[1].Value
$flutterBuild  = $pubspecLine.Groups[2].Value
$cargoLine = (Select-String -Path "$root\rust\Cargo.toml" -Pattern '^version\s*=\s*"([0-9]+\.[0-9]+\.[0-9]+)"').Matches[0]
$rustSemver = $cargoLine.Groups[1].Value
if ($flutterSemver -ne $rustSemver) {
    throw "Version mismatch: app/pubspec.yaml is $flutterSemver+$flutterBuild but rust/Cargo.toml is $rustSemver"
}
Write-Host "=== Building MailMaster v$flutterSemver+$flutterBuild ===" -ForegroundColor Cyan

if ($RunTests) {
    Write-Host "=== Running Rust Security & Core Tests ===" -ForegroundColor Cyan
    Push-Location "$root\rust"
    cargo test --workspace
    Pop-Location
}

if (-not $SkipWindows) {
    Write-Host "=== Building Rust core-ffi (Windows x64 Release) ===" -ForegroundColor Cyan
    Push-Location "$root\rust"
    cargo build --release -p core-ffi
    Pop-Location

    Write-Host "=== Building Flutter Windows Release ===" -ForegroundColor Cyan
    Push-Location "$root\app"
    flutter build windows --release
    Pop-Location
}

if (-not $SkipAndroid) {
    Write-Host "=== Building Rust core-ffi (Android arm64-v8a, armeabi-v7a, x86_64) ===" -ForegroundColor Cyan
    Push-Location "$root\rust"
    cargo ndk -t arm64-v8a -t armeabi-v7a -t x86_64 -o ..\app\android\app\src\main\jniLibs build --release -p core-ffi
    Pop-Location

    Write-Host "=== Building Flutter Android APK (Release) ===" -ForegroundColor Cyan
    Push-Location "$root\app"
    flutter build apk --release
    Pop-Location
}

Write-Host "=== MailMaster Build Complete ===" -ForegroundColor Green

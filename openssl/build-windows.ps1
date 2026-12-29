# Builds the static OpenSSL libraries the Windows agent links, from the official source release.
# Usage: powershell -File openssl\build-windows.ps1 -Platform x64|Win32|ARM64
# Needs Visual Studio with the C++ tools, and a native Windows Perl (for example Strawberry Perl) in PATH.
# Output: openssl\3.5\<Platform>\include and openssl\3.5\<Platform>\lib, where the 2022 projects look for them.
param(
    [ValidateSet('x64', 'x86', 'Win32', 'ARM64')][string]$Platform = 'x64'
)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

# To move to a newer 3.5.x, change both values. The hash is the one published next to the release archive.
$Version = '3.5.10'
$Sha256 = '809c73022dfbda5dc7c6c6908cb838d59cbbace61c02f4e6b5cbf0b3c456ca03'

if ($Platform -eq 'x86') { $Platform = 'Win32' } # The solution calls it x86, the projects call it Win32
$hostArm = $env:PROCESSOR_ARCHITECTURE -eq 'ARM64'
switch ($Platform) {
    'x64'   { $target = 'VC-WIN64A';    $vcvars = if ($hostArm) { 'arm64_amd64' } else { 'amd64' } }
    'Win32' { $target = 'VC-WIN32';     $vcvars = if ($hostArm) { 'arm64_x86' } else { 'amd64_x86' } }
    'ARM64' { $target = 'VC-WIN64-ARM'; $vcvars = if ($hostArm) { 'arm64' } else { 'amd64_arm64' } }
}
# Same toolset as the projects: v142 for Win32, v143 for the others. A library built with a newer compiler than
# the one that links it can need runtime functions the older one does not have.
if ($Platform -eq 'Win32') { $vcvars += ' -vcvars_ver=14.29' }

$out = Join-Path $PSScriptRoot "3.5\$Platform"
$work = Join-Path ([IO.Path]::GetTempPath()) "meshagent-openssl-$Version-$Platform"
if (Test-Path $work) { Remove-Item $work -Recurse -Force }
New-Item $work -ItemType Directory | Out-Null

$archive = Join-Path $work "openssl-$Version.tar.gz"
Invoke-WebRequest "https://github.com/openssl/openssl/releases/download/openssl-$Version/openssl-$Version.tar.gz" -OutFile $archive -UseBasicParsing
$actual = (Get-FileHash $archive -Algorithm SHA256).Hash
if ($actual -ne $Sha256) { throw "openssl-$Version.tar.gz has SHA-256 $actual, expected $Sha256" }
& "$env:SystemRoot\System32\tar.exe" -xzf $archive -C $work
if ($LASTEXITCODE -ne 0) { throw 'Could not extract the OpenSSL source' }
$source = Join-Path $work "openssl-$Version"

$vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
$vs = & $vswhere -latest -products * -property installationPath
if (-not $vs) { throw 'Visual Studio was not found' }

# no-module            the legacy provider is linked in, there is no legacy.dll to ship. util_from_p12() needs it.
# no-autoload-config   the agent runs as SYSTEM and must not read an openssl.cnf from a path others may write to.
# no-asm               no NASM needed. Same as the flags in docs/testing/ReleaseCheckList.md.
$options = 'no-shared no-module no-autoload-config no-asm no-apps no-tests no-docs no-comp no-srp no-psk no-ssl3 no-weak-ssl-ciphers'
$build = Join-Path $work 'build.cmd'
@"
@echo off
call "$vs\VC\Auxiliary\Build\vcvarsall.bat" $vcvars || exit /b 1
cd /d "$source" || exit /b 1
perl Configure $target $options || exit /b 1
nmake /nologo /s build_libs || exit /b 1
"@ | Set-Content $build -Encoding ascii
& $env:ComSpec /d /c $build
if ($LASTEXITCODE -ne 0) { throw "The OpenSSL build for $Platform failed" }

if (Test-Path $out) { Remove-Item $out -Recurse -Force }
New-Item "$out\include\openssl", "$out\lib" -ItemType Directory | Out-Null
Copy-Item "$source\include\openssl\*.h" "$out\include\openssl"
Copy-Item "$source\libcrypto.lib", "$source\libssl.lib" "$out\lib"
Copy-Item "$source\LICENSE.txt" $out
Remove-Item $work -Recurse -Force
Write-Host "OpenSSL $Version for $Platform is in $out"

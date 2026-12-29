#
# blood 0.0.25 can't link onto an exFAT drive (it stops with errno 1), so link in %TEMP% and move the exe here.
# 'generic' runs on any x86-64 CPU. $env:BLOOD_CPU = 'native' is a bit faster on this one.
#
$ErrorActionPreference = 'Stop'
if (-not $env:BLOOD_CPU) { $env:BLOOD_CPU = 'generic' }
$exe = Join-Path $env:TEMP 'sigmaker-build.exe'
Push-Location $PSScriptRoot
try {
    blood build sigmaker.main --opt 3 --lto thin -o $exe
    if ($LASTEXITCODE) { exit $LASTEXITCODE }
    Move-Item -Force $exe (Join-Path $PSScriptRoot 'sigmaker.exe')
} finally {
    Pop-Location
}

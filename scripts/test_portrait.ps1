param([switch]$Full)

$ErrorActionPreference = 'Stop'
$PortraitRoot = Split-Path -Parent $PSScriptRoot
$PortraitPreviousCache = $env:GOCACHE
Push-Location $PortraitRoot
try {
    $env:GOCACHE = Join-Path $PortraitRoot '.cache/go-build'
    $PortraitPackages = @('./server/decision/...', './server/portrait', './server/grpc', './server/tcp_listener', './pkg/types', './pkg/config', './cmd/adminctl', './cmd/server')
    & go test -buildvcs=false -race -coverprofile '.cache/portrait-coverage.out' @PortraitPackages
    if ($LASTEXITCODE -ne 0) { throw 'Portrait race/coverage tests failed.' }
    if ($Full) {
        & go test -buildvcs=false ./...
        if ($LASTEXITCODE -ne 0) { throw 'Full regression tests failed.' }
    }
    & go vet -buildvcs=false ./...
    if ($LASTEXITCODE -ne 0) { throw 'Static checks failed.' }
} finally {
    Pop-Location
    $env:GOCACHE = $PortraitPreviousCache
}

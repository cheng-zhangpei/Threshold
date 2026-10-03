param([int]$Repeat = 5, [switch]$Full)

$ErrorActionPreference = 'Stop'
$ConsensusRoot = Split-Path -Parent $PSScriptRoot
$ConsensusPreviousCache = $env:GOCACHE
Push-Location $ConsensusRoot
try {
    if ($Repeat -lt 1) { throw 'Repeat must be positive.' }
    $env:GOCACHE = Join-Path $ConsensusRoot '.cache/go-build'
    & go test -buildvcs=false -race "-count=$Repeat" -timeout 120s -coverprofile '.cache/consensus-coverage.out' ./server/consensus ./server/node
    if ($LASTEXITCODE -ne 0) { throw 'Consensus fault/race tests failed.' }
    & go test -buildvcs=false -race "-count=$Repeat" -timeout 900s ./cmd/server -run '^Test(ThreeServerProcessesRealPolicyConsensus|FiveServerProcessesExpansionFailoverConfig|ThreeServerProcessesStrictRelaxedSecurity)$'
    if ($LASTEXITCODE -ne 0) { throw 'Real-process control/data-plane consensus tests failed.' }
    if ($Full) {
        & go test -buildvcs=false ./...
        if ($LASTEXITCODE -ne 0) { throw 'Full regression tests failed.' }
    }
    & go vet -buildvcs=false ./...
    if ($LASTEXITCODE -ne 0) { throw 'Static checks failed.' }
} finally {
    Pop-Location
    $env:GOCACHE = $ConsensusPreviousCache
}

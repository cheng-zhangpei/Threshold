param(
    [string]$SageRoot = "A:\personal_project\SAGE",
    [string]$Endpoint = "127.0.0.1:50061",
    [string]$Output = "",
    [string]$StateDir = ""
)

$ErrorActionPreference = "Stop"
$stamp = Get-Date -Format "yyyyMMdd_HHmmss"
if ([string]::IsNullOrWhiteSpace($Output)) {
    $Output = "experiments\sage_threshold\raw\integration_$stamp.json"
}
$metadata = "experiments\sage_threshold\artifacts\integration_host_$stamp.json"
$pythonExe = Join-Path $SageRoot ".venv\Scripts\python.exe"
$manifest = Join-Path $SageRoot "sage\runtime\examples\support_domain.yaml"
if (-not (Test-Path -LiteralPath $pythonExe)) {
    throw "未找到 SAGE Python 环境：$pythonExe"
}
if (-not (Test-Path -LiteralPath $manifest)) {
    throw "未找到 SAGE manifest：$manifest"
}

$stdout = Join-Path $env:TEMP "sage-threshold-experiment.out.log"
$stderr = Join-Path $env:TEMP "sage-threshold-experiment.err.log"
Remove-Item -LiteralPath $stdout, $stderr -ErrorAction SilentlyContinue
& (Join-Path $PSScriptRoot "collect_sage_experiment_metadata.ps1") -OutputPath $metadata
$serverArguments = @("-m", "sage.runtime.grpc_server", "--bind", $Endpoint)
if (-not [string]::IsNullOrWhiteSpace($StateDir)) {
    New-Item -ItemType Directory -Force -Path $StateDir | Out-Null
    $serverArguments += @("--state-dir", $StateDir)
}
$process = Start-Process -FilePath $pythonExe `
    -ArgumentList $serverArguments `
    -WorkingDirectory $SageRoot -WindowStyle Hidden `
    -RedirectStandardOutput $stdout -RedirectStandardError $stderr -PassThru

try {
    Start-Sleep -Seconds 2
    go run ./cmd/sage-integration-experiment `
        -sage-endpoint $Endpoint -manifest $manifest -output $Output
    if ($LASTEXITCODE -ne 0) {
        throw "集成实验失败，退出码：$LASTEXITCODE"
    }
}
finally {
    Stop-Process -Id $process.Id -Force -ErrorAction SilentlyContinue
    if (Test-Path -LiteralPath $stderr) {
        Get-Content -LiteralPath $stderr
    }
}

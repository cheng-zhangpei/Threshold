param(
    [string]$SageRoot = "A:\personal_project\SAGE",
    [string]$Config = "experiments\sage_threshold\configs\first_run.json",
    [string]$Endpoint = "127.0.0.1:50061",
    [string]$StateDir = ""
)

$ErrorActionPreference = "Stop"
$pythonExe = Join-Path $SageRoot ".venv\Scripts\python.exe"
if (-not (Test-Path -LiteralPath $pythonExe)) { throw "未找到 SAGE Python 环境：$pythonExe" }
$manifest = Join-Path $PSScriptRoot "..\experiments\sage_threshold\manifests\benchmark_domain.yaml"
$stamp = Get-Date -Format "yyyyMMdd_HHmmss"
$metadata = "experiments\sage_threshold\artifacts\host_$stamp.json"
$raw = "experiments\sage_threshold\raw\benchmark_$stamp.json"
$csv = "experiments\sage_threshold\summary\benchmark_$stamp.csv"
$json = "experiments\sage_threshold\summary\benchmark_$stamp.json"
$stdout = Join-Path $env:TEMP "sage-benchmark.out.log"
$stderr = Join-Path $env:TEMP "sage-benchmark.err.log"
Remove-Item -LiteralPath $stdout, $stderr -ErrorAction SilentlyContinue
& (Join-Path $PSScriptRoot "collect_sage_experiment_metadata.ps1") -OutputPath $metadata
$serverArguments = @("-m", "sage.runtime.grpc_server", "--bind", $Endpoint)
if (-not [string]::IsNullOrWhiteSpace($StateDir)) {
    New-Item -ItemType Directory -Force -Path $StateDir | Out-Null
    $serverArguments += @("--state-dir", $StateDir)
}
$process = Start-Process -FilePath $pythonExe -ArgumentList $serverArguments -WorkingDirectory $SageRoot -WindowStyle Hidden -RedirectStandardOutput $stdout -RedirectStandardError $stderr -PassThru
try {
    Start-Sleep -Seconds 2
    go run ./cmd/sage-benchmark -config $Config -sage-endpoint $Endpoint -manifest $manifest -output $raw
    if ($LASTEXITCODE -ne 0) { throw "基准实验失败，退出码：$LASTEXITCODE" }
    go run ./cmd/sage-benchmark-summary -input $raw -csv $csv -json $json
    if ($LASTEXITCODE -ne 0) { throw "结果汇总失败，退出码：$LASTEXITCODE" }
    Write-Output "完成：$raw"
    Write-Output "汇总：$csv"
}
finally {
    Stop-Process -Id $process.Id -Force -ErrorAction SilentlyContinue
    if (Test-Path -LiteralPath $stderr) { Get-Content -LiteralPath $stderr }
}

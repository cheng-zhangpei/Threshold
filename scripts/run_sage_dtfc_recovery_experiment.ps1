param(
    [string]$SageRoot = "A:\personal_project\SAGE",
    [string]$Endpoint = "127.0.0.1:50061",
    [string]$OutputDir = ""
)
$ErrorActionPreference = "Stop"
$stamp = Get-Date -Format "yyyyMMdd_HHmmss"
if ([string]::IsNullOrWhiteSpace($OutputDir)) {
    $OutputDir = "experiments\sage_threshold\raw\dtfc_recovery_$stamp"
}
New-Item -ItemType Directory -Force -Path $OutputDir | Out-Null
$stateDir = Join-Path $OutputDir "state"
New-Item -ItemType Directory -Force -Path $stateDir | Out-Null
$pythonExe = Join-Path $SageRoot ".venv\Scripts\python.exe"
$manifest = Join-Path $SageRoot "sage\runtime\examples\support_domain.yaml"

function Invoke-Phase([string]$phase) {
    $stdout = Join-Path $env:TEMP "sage-dtfc-$phase.out.log"
    $stderr = Join-Path $env:TEMP "sage-dtfc-$phase.err.log"
    Remove-Item -LiteralPath $stdout, $stderr -ErrorAction SilentlyContinue
    $process = Start-Process -FilePath $pythonExe `
        -ArgumentList "-m", "sage.runtime.grpc_server", "--bind", $Endpoint, "--state-dir", $stateDir `
        -WorkingDirectory $SageRoot -WindowStyle Hidden `
        -RedirectStandardOutput $stdout -RedirectStandardError $stderr -PassThru
    try {
        Start-Sleep -Seconds 2
        go run ./cmd/sage-dtfc-recovery-experiment -phase $phase -sage-endpoint $Endpoint -manifest $manifest -output (Join-Path $OutputDir "$phase.json")
        if ($LASTEXITCODE -ne 0) { throw "DTFC recovery $phase failed: $LASTEXITCODE" }
    }
    finally {
        Stop-Process -Id $process.Id -Force -ErrorAction SilentlyContinue
        if (Test-Path -LiteralPath $stderr) { Get-Content -LiteralPath $stderr }
    }
}

Invoke-Phase "prepare"
Invoke-Phase "verify"

$summary = [ordered]@{
    schema_version = "sage-dtfc-cross-process-recovery-v1"
    generated_at = (Get-Date).ToString("o")
    sidecar_restarted = $true
    state_dir = $stateDir
    prepare = Get-Content -Raw -Encoding UTF8 (Join-Path $OutputDir "prepare.json") | ConvertFrom-Json
    verify = Get-Content -Raw -Encoding UTF8 (Join-Path $OutputDir "verify.json") | ConvertFrom-Json
}
$summary | ConvertTo-Json -Depth 8 | Set-Content -Encoding UTF8 (Join-Path $OutputDir "summary.json")
Write-Output "DTFC 跨进程恢复实验完成：$OutputDir"

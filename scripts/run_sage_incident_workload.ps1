param(
  [string]$SageRoot = "A:\personal_project\SAGE",
  [string]$Endpoint = "127.0.0.1:50061",
  [string]$Output = "",
  [string]$StateDir = ""
)
$ErrorActionPreference = "Stop"
if ([string]::IsNullOrWhiteSpace($Output)) { $Output = "experiments\sage_threshold\raw\incident_workload_$(Get-Date -Format 'yyyyMMdd_HHmmss').json" }
$pythonExe = Join-Path $SageRoot ".venv\Scripts\python.exe"
$stdout = Join-Path $env:TEMP "sage-incident.out.log"; $stderr = Join-Path $env:TEMP "sage-incident.err.log"
Remove-Item -LiteralPath $stdout, $stderr -ErrorAction SilentlyContinue
$serverArguments = @("-m", "sage.runtime.grpc_server", "--bind", $Endpoint)
if (-not [string]::IsNullOrWhiteSpace($StateDir)) {
  New-Item -ItemType Directory -Force -Path $StateDir | Out-Null
  $serverArguments += @("--state-dir", $StateDir)
}
$process = Start-Process -FilePath $pythonExe -ArgumentList $serverArguments -WorkingDirectory $SageRoot -WindowStyle Hidden -RedirectStandardOutput $stdout -RedirectStandardError $stderr -PassThru
try { Start-Sleep -Seconds 2; go run ./cmd/sage-incident-workload -sage-endpoint $Endpoint -output $Output; if ($LASTEXITCODE -ne 0) { throw "incident workload failed: $LASTEXITCODE" } }
finally { Stop-Process -Id $process.Id -Force -ErrorAction SilentlyContinue }

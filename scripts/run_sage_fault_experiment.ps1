param(
    [string]$Output = ""
)

$ErrorActionPreference = "Stop"
if ([string]::IsNullOrWhiteSpace($Output)) {
    $Output = "experiments\sage_threshold\raw\faults_$(Get-Date -Format 'yyyyMMdd_HHmmss').json"
}

go run ./cmd/sage-fault-experiment -output $Output
if ($LASTEXITCODE -ne 0) {
    throw "SAGE 故障闭合实验失败，退出码：$LASTEXITCODE"
}

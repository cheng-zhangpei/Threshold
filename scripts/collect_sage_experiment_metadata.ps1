param(
  [Parameter(Mandatory = $true)]
  [string]$OutputPath
)

$cpu = Get-CimInstance Win32_Processor | Select-Object -First 1 Name, NumberOfCores, NumberOfLogicalProcessors, MaxClockSpeed
$os = Get-CimInstance Win32_OperatingSystem
$metadata = [ordered]@{
  schema_version = "sage-threshold-host-metadata-v1"
  collected_at = (Get-Date).ToString("o")
  hostname = $env:COMPUTERNAME
  os = [ordered]@{
    caption = $os.Caption
    version = $os.Version
    architecture = $os.OSArchitecture
  }
  cpu = [ordered]@{
    name = $cpu.Name
    physical_cores = $cpu.NumberOfCores
    logical_processors = $cpu.NumberOfLogicalProcessors
    max_clock_mhz = $cpu.MaxClockSpeed
  }
  memory = [ordered]@{
    total_gib = [math]::Round(([double]$os.TotalVisibleMemorySize * 1KB / 1GB), 2)
    free_gib_at_collection = [math]::Round(([double]$os.FreePhysicalMemory * 1KB / 1GB), 2)
  }
  runtime = [ordered]@{
    go = (& go version)
    python = (& python --version)
  }
}

$parent = Split-Path -Parent $OutputPath
New-Item -ItemType Directory -Force -Path $parent | Out-Null
$metadata | ConvertTo-Json -Depth 5 | Set-Content -Encoding utf8 -Path $OutputPath
Write-Output "实验主机元数据：$OutputPath"

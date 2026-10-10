# 维护者打包入口；只复制白名单公开材料与 Linux adminctl，不遍历项目凭据目录。
param([string]$Version = '20261009-v4')
$ErrorActionPreference = 'Stop'
if ($Version -notmatch '^[a-zA-Z0-9-]+$') { throw 'Invalid version' }
$deliveryRoot = $PSScriptRoot
$operatorRoot = Split-Path $deliveryRoot -Parent
$projectRoot = Split-Path $operatorRoot -Parent
$distRoot = Join-Path $operatorRoot 'dist'
$bundleRoot = Join-Path $distRoot "threshold-operator-$Version"
$zipPath = "$bundleRoot.zip"
if ((Test-Path -LiteralPath $bundleRoot) -or (Test-Path -LiteralPath $zipPath)) { throw 'Existing package: choose a new Version; no overwrite' }
New-Item -ItemType Directory -Path $bundleRoot | Out-Null
$map = @{
 'delivery/README.md'='README.md'; 'delivery/CONFIG_GUIDE.md'='CONFIG_GUIDE.md';
 'delivery/CLOUD_NATIVE_ADMIN_GUIDE.md'='CLOUD_NATIVE_ADMIN_GUIDE.md';
 'config/install/namespace.yaml'='manifests/00-namespace.yaml';
 'config/crd/threshold.io_thresholdclusters.yaml'='manifests/01-crd.yaml';
 'config/rbac/operator.yaml'='manifests/02-rbac.yaml';
 'config/demo/bootstrap-configmap.yaml'='manifests/03-bootstrap-configmap.yaml';
 'delivery/manifests/04-demo-backend.yaml'='manifests/04-demo-backend.yaml';
 'delivery/manifests/05-operator-bootstrap.yaml'='manifests/05-operator-bootstrap.yaml';
 'delivery/manifests/08-runtime-app.example.yaml'='manifests/08-runtime-app.example.yaml';
 'delivery/scripts/generate-demo-materials.sh'='scripts/generate-demo-materials.sh';
 'delivery/scripts/create-demo-secrets.sh'='scripts/create-demo-secrets.sh';
 'delivery/scripts/append-demo-certificates.sh'='scripts/append-demo-certificates.sh';
 'SCALING_ACCEPTANCE_20261009.md'='reports/SCALING_ACCEPTANCE_20261009.md';
 'SCALING_REVIEW.md'='reports/SCALING_REVIEW.md'
 'delivery/DELIVERY_VALIDATION.md'='reports/DELIVERY_VALIDATION.md'
}
$utf8 = [System.Text.UTF8Encoding]::new($false)
foreach ($entry in $map.GetEnumerator()) {
 $target = Join-Path $bundleRoot $entry.Value
 New-Item -ItemType Directory -Force -Path (Split-Path $target -Parent) | Out-Null
 $content = [System.IO.File]::ReadAllText((Join-Path $operatorRoot $entry.Key)).Replace("`r`n","`n")
 [System.IO.File]::WriteAllText($target,$content,$utf8)
}
# 按最新固定 digest 派生公开 CR/管理模式清单，不修改历史 v3 安装样例。
$cr = [System.IO.File]::ReadAllText((Join-Path $operatorRoot 'config/samples/thresholdcluster.yaml'))
$cr = $cr.Replace('82b689058b859f265a02a41cfc7879a8f1eec71119b2610a2d24b6cfdb2bacd6','5a700359e04fde693b3f3e98674e9add9cab0ea0287025cd05356be1538a20d8').Replace("`r`n","`n")
[System.IO.File]::WriteAllText((Join-Path $bundleRoot 'manifests/06-thresholdcluster.yaml'),$cr,$utf8)
$managed = [System.IO.File]::ReadAllText((Join-Path $operatorRoot 'config/install/deployment-runtime.yaml'))
$managed = $managed.Replace('b4dc439255251b83e0b0e3b12c73ae28b24646439295510621ba97cbccb16fd1','a6c4c2076dead5a76ee7707eea9773ef4856770fef132fd9914f31a50f618da2')
$managed = $managed.Replace("'/etc/threshold-control']","'/etc/threshold-control', '-membership']").Replace("`r`n","`n")
$managed = $managed.Replace('# 单集群 demo；先独立准备凭据 Secret。没有 -membership，不启用扩缩容。','# 管理员初始化和控制 Secret 准备完成后，启用 App 与成员协调；同一个单实例 Operator。')
if (-not $managed.Contains("'-membership'")) { throw 'Managed mode generation failed' }
[System.IO.File]::WriteAllText((Join-Path $bundleRoot 'manifests/07-operator-managed.yaml'),$managed,$utf8)
New-Item -ItemType Directory -Path (Join-Path $bundleRoot 'bin') | Out-Null
Copy-Item -LiteralPath (Join-Path $projectRoot '.cache/container-build/adminctl') -Destination (Join-Path $bundleRoot 'bin/adminctl')
# 后续生成的私钥/本地 Token 不应被提交或再次打包。
[System.IO.File]::WriteAllText((Join-Path $bundleRoot '.gitignore'),".private/`nadmin/data/`n",$utf8)
$sums = foreach ($file in (Get-ChildItem -LiteralPath $bundleRoot -File -Recurse | Sort-Object FullName)) {
 $relative = [System.IO.Path]::GetRelativePath($bundleRoot,$file.FullName).Replace([System.IO.Path]::DirectorySeparatorChar,[char]'/')
 $hash = (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
 "$hash  $relative"
}
[System.IO.File]::WriteAllText((Join-Path $bundleRoot 'SHA256SUMS.txt'),(($sums -join "`n")+"`n"),$utf8)
Compress-Archive -LiteralPath $bundleRoot -DestinationPath $zipPath
Write-Output $zipPath
Get-FileHash -LiteralPath $zipPath -Algorithm SHA256

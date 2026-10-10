#!/usr/bin/env bash
# 新集群显式创建，不覆盖同名 Secret，不上传 CA 私钥，不开启 shell tracing。
set -euo pipefail
set +x
dir=${1:?Usage: bash create-demo-secrets.sh PRIVATE_DIRECTORY [3|5|7|9]}
count=${2:-5}
case "$count" in 3|5|7|9) ;; *) echo 'certificate count must be 3/5/7/9' >&2; exit 1;; esac
command -v kubectl >/dev/null
kubectl get namespace threshold-system >/dev/null
for name in threshold-tls threshold-credentials; do
  # --ignore-not-found 只忽略不存在；权限/网络错误仍由 set -e 中止。
  existing=$(kubectl -n threshold-system get secret "$name" --ignore-not-found -o name)
  [[ -z "$existing" ]] || { echo "refusing to overwrite $name" >&2; exit 1; }
done
args=(--from-file="ca.crt=$dir/ca.crt" --from-file="peer-ca.crt=$dir/peer-ca.crt")
for ((i=0;i<count;i++)); do
  for suffix in server.crt server.key peer.crt peer.key; do
    file="threshold-$i.$suffix"
    [[ -s "$dir/$file" ]] || { echo "missing $file" >&2; exit 1; }
    args+=(--from-file="$file=$dir/$file")
  done
done
[[ -s "$dir/THRESHOLD_MASTER_SECRET" && -s "$dir/THRESHOLD_RAFT_SECRET" ]]
kubectl -n threshold-system create secret generic threshold-tls "${args[@]}"
kubectl -n threshold-system create secret generic threshold-credentials \
  --from-file="THRESHOLD_MASTER_SECRET=$dir/THRESHOLD_MASTER_SECRET" \
  --from-file="THRESHOLD_RAFT_SECRET=$dir/THRESHOLD_RAFT_SECRET"

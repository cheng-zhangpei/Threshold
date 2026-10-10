#!/usr/bin/env bash
# 只向同一 CA 的现有 Secret 增补缺失叶子，不上传 CA 私钥，不覆盖旧键。
# JSON Patch 先核验 resourceVersion，避免并发修改后仍按旧观察追加。
set -euo pipefail
set +x
umask 077
dir=${1:?Usage: bash append-demo-certificates.sh PRIVATE_DIRECTORY [5|7|9]}
count=${2:-5}
case "$count" in 5|7|9) ;; *) echo 'target must be 5/7/9' >&2; exit 1;; esac
# 在所有读取之前记录版本：根或叶子在检查期间被修改，最终 test 必须失败。
rv=$(kubectl -n threshold-system get secret threshold-tls -o jsonpath='{.metadata.resourceVersion}')
for root in ca.crt peer-ca.crt; do
  live=$(kubectl -n threshold-system get secret threshold-tls -o "jsonpath={.data.${root//./\\.}}" | base64 -d | openssl dgst -sha256)
  local_hash=$(openssl dgst -sha256 < "$dir/$root")
  [[ "$live" == "$local_hash" ]] || { echo "$root differs; refuse CA replacement" >&2; exit 1; }
done
patch=$(mktemp)
trap 'rm -f -- "$patch"' EXIT
printf '[{"op":"test","path":"/metadata/resourceVersion","value":"%s"}' "$rv" > "$patch"
added=0
for ((i=0;i<count;i++)); do
  for suffix in server.crt server.key peer.crt peer.key; do
    key="threshold-$i.$suffix"
    [[ -s "$dir/$key" ]] || { echo "missing $key" >&2; exit 1; }
    encoded=$(base64 -w0 "$dir/$key")
    existing=$(kubectl -n threshold-system get secret threshold-tls -o "jsonpath={.data.${key//./\\.}}")
    if [[ -n "$existing" ]]; then
      [[ "$existing" == "$encoded" ]] || { echo "existing $key differs; no overwriting" >&2; exit 1; }
    else
      printf ',{"op":"add","path":"/data/%s","value":"%s"}' "$key" "$encoded" >> "$patch"
      added=$((added+1))
    fi
    unset encoded existing
  done
done
printf ']\n' >> "$patch"
if ((added>0)); then kubectl -n threshold-system patch secret threshold-tls --type=json --patch-file="$patch"; fi
echo "Appended $added leaf keys; original keys and CA retained. No private CA uploaded."

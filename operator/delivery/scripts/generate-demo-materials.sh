#!/usr/bin/env bash
# 仅生成本地测试材料，不访问集群。私钥目录不能进入交付 ZIP/代码仓库。
set -euo pipefail
umask 077
out=${1:?Usage: bash generate-demo-materials.sh OUTPUT_DIRECTORY [3|5|7|9] [new|extend]}
count=${2:-5}
mode=${3:-new}
case "$count" in 3|5|7|9) ;; *) echo 'certificate count must be 3/5/7/9' >&2; exit 1;; esac
command -v openssl >/dev/null
[[ $(openssl version) == OpenSSL\ 3.* ]] || { echo 'OpenSSL 3.x required' >&2; exit 1; }
case "$mode" in
  new) [[ ! -e "$out" ]] || { echo 'refusing to overwrite existing private materials' >&2; exit 1; }; mkdir -p "$out";;
  extend) for file in business-ca.key business-ca.crt peer-ca.key peer-ca.crt ca.crt THRESHOLD_MASTER_SECRET THRESHOLD_RAFT_SECRET; do
    [[ -s "$out/$file" ]] || { echo "missing retained $file; do not replace the CA" >&2; exit 1; }
  done;;
  *) echo 'mode must be new or extend' >&2; exit 1;;
esac
if [[ $mode == new ]]; then
 for root in business peer; do
  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$out/$root-ca.key" 2>/dev/null
  openssl req -new -x509 -key "$out/$root-ca.key" -sha256 -days 90 \
    -subj "/CN=Threshold-Demo-$root-CA" -addext 'basicConstraints=critical,CA:TRUE' \
    -addext 'keyUsage=critical,keyCertSign,cRLSign' -out "$out/$root-ca.crt"
 done
 cp "$out/business-ca.crt" "$out/ca.crt"
fi
for ((i=0;i<count;i++)); do
  pod="threshold-$i"
  for type in server peer; do
    root=business; usage=serverAuth
    san="DNS:threshold-client.threshold-system.svc.cluster.local,DNS:threshold-client,DNS:localhost,DNS:$pod.threshold-peer,DNS:$pod.threshold-peer.threshold-system.svc.cluster.local"
    if [[ $type == peer ]]; then
      root=peer; usage=serverAuth,clientAuth
      san="DNS:$pod.threshold-peer,DNS:$pod.threshold-peer.threshold-system.svc.cluster.local"
    fi
    if [[ -e "$out/$pod.$type.crt" || -e "$out/$pod.$type.key" ]]; then
      [[ $mode == extend && -s "$out/$pod.$type.crt" && -s "$out/$pod.$type.key" ]] || { echo "incomplete/existing pair $pod.$type; refusing overwrite" >&2; exit 1; }
      openssl verify -CAfile "$out/$root-ca.crt" "$out/$pod.$type.crt" >/dev/null
      continue
    fi
    openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$out/$pod.$type.key" 2>/dev/null
    openssl req -new -key "$out/$pod.$type.key" -subj "/CN=$pod-$type" \
      -addext 'basicConstraints=critical,CA:FALSE' -addext 'keyUsage=critical,digitalSignature' \
      -addext "extendedKeyUsage=$usage" -addext "subjectAltName=$san" -out "$out/$pod.$type.csr"
    openssl x509 -req -in "$out/$pod.$type.csr" -CA "$out/$root-ca.crt" \
      -CAkey "$out/$root-ca.key" -set_serial "0x$(openssl rand -hex 16)" \
      -sha256 -days 30 -copy_extensions copy -out "$out/$pod.$type.crt" 2>/dev/null
    openssl verify -CAfile "$out/$root-ca.crt" "$out/$pod.$type.crt" >/dev/null
  done
done
if [[ $mode == new ]]; then
 openssl rand -hex 32 | tr -d '\n' > "$out/THRESHOLD_MASTER_SECRET"
 openssl rand -hex 32 | tr -d '\n' > "$out/THRESHOLD_RAFT_SECRET"
fi
echo "Generated $count independent server/peer pairs; no secrets printed. Demo leaves expire in 30 days."

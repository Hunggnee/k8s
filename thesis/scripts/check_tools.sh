
#!/bin/bash

echo "===== KIỂM TRA TOOL VM-01 ====="
echo ""

check() {
  if command -v $1 &> /dev/null; then
    echo "[OK]   $1: $(command -v $1)"
  else
    echo "[FAIL] $1: CHUA CAI"
  fi
}

check docker
check kubectl
check trivy
check kube-hunter
check kubesec
check python3
check jq

echo ""
echo "====== PHIÊN BẢN ======"
echo "Docker:      $(docker --version 2>/dev/null)"
echo "kubectl:     $(kubectl version --client 2>/dev/null)"
echo "Trivy:       $(trivy --version 2>/dev/null | head -1)"
echo "kubesec:     $(kubesec version 2>/dev/null)"
echo "Python:      $(python3 --version 2>/dev/null)"

echo ""
echo "===== KIEM TRA KET NOI CLUSTER ====="
kubectl get nodes 2>/dev/null && echo "[OK] kubectl ket noi cluster thanh cong" \
  || echo "[FAIL] Chua co kubeconfig hoac cluster chua san sang"

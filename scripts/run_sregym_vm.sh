#!/usr/bin/env bash
# Bootstrap an ephemeral 8-vCPU / 32GB Ubuntu 22.04/24.04 cloud VM (GCP n2-standard-8, AWS m6i.2xlarge, or Hetzner CCX33)
# to run OpsPG v0.3 against live SREGym-Lite Kubernetes (KIND) clusters and capture submission artifacts.
set -euo pipefail

PROVIDER="${OPSPG_PROVIDER:-gemini}"
MODEL="${OPSPG_MODEL:-gemini-2.5-pro}"
WORKDIR="${OPSPG_WORKDIR:-$HOME/sregym-bench}"

echo "==> [1/5] Checking host resources (recommended: 8+ vCPU, 32GB RAM)"
nproc
free -h

echo "==> [2/5] Installing Docker, kubectl, kind, helm, and uv"
if ! command -v docker >/dev/null 2>&1; then
  curl -fsSL https://get.docker.com | sh
  sudo usermod -aG docker "$USER" || true
fi

if ! command -v kubectl >/dev/null 2>&1; then
  K8S_VER="$(curl -L -s https://dl.k8s.io/release/stable.txt)"
  curl -LO "https://dl.k8s.io/release/${K8S_VER}/bin/linux/amd64/kubectl"
  sudo install -o root -g root -m 0755 kubectl /usr/local/bin/kubectl
  rm -f kubectl
fi

if ! command -v kind >/dev/null 2>&1; then
  curl -Lo ./kind https://kind.sigs.k8s.io/dl/v0.25.0/kind-linux-amd64
  chmod +x ./kind
  sudo mv ./kind /usr/local/bin/kind
fi

if ! command -v helm >/dev/null 2>&1; then
  curl -fsSL https://raw.githubusercontent.com/helm/helm/main/scripts/get-helm-3 | bash
fi

if ! command -v uv >/dev/null 2>&1; then
  curl -LsSf https://astral.sh/uv/install.sh | sh
  export PATH="$HOME/.local/bin:$PATH"
fi

echo "==> [3/5] Cloning polya20/opspg and SREGym/SREGym into $WORKDIR"
mkdir -p "$WORKDIR"
cd "$WORKDIR"

if [ ! -d opspg ]; then
  git clone https://github.com/polya20/opspg.git
fi
if [ ! -d SREGym ]; then
  git clone https://github.com/SREGym/SREGym.git
fi

echo "==> [4/5] Creating Python 3.12 venv and installing OpsPG with live K8s SDK"
cd "$WORKDIR/opspg"
uv venv --python 3.12 --seed .venv
.venv/bin/pip install -e ".[k8s,dev]"
.venv/bin/pytest -v

echo "==> [5/5] Ready for live SREGym-Lite execution"
cat <<EOF

Bootstrap complete! Next steps on this VM:
  1. If Docker was just installed, refresh group membership:
       newgrp docker
  2. Start SREGym's KIND cluster & Conductor per $WORKDIR/SREGym/README.md
  3. Export your LLM API key:
       export GEMINI_API_KEY=...      # default (--provider gemini)
       # or ANTHROPIC_API_KEY=... / OPENAI_API_KEY=...
  4. Run OpsPG against an active SREGym fault:
       $WORKDIR/opspg/.venv/bin/opspg-sregym \\
         --problem-id <sregym-problem-id> \\
         --namespace <target-namespace> \\
         --service <root-service> \\
         --provider "$PROVIDER" \\
         --model "$MODEL" \\
         --prometheus-url http://localhost:9090 \\
         --jaeger-url http://localhost:16686 \\
         --loki-url http://localhost:3100
EOF

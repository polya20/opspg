#!/usr/bin/env bash
# Registers OpsPG as a native agent in SREGym's agents.yaml (container_isolation: false).
set -euo pipefail

SREGYM_DIR="${1:-$HOME/sregym-bench/SREGym}"
OPSPG_PYTHON="${OPSPG_PYTHON:-$HOME/sregym-bench/opspg/.venv/bin/python}"
AGENTS_YAML="$SREGYM_DIR/agents.yaml"

if [ ! -f "$AGENTS_YAML" ]; then
  echo "ERROR: $AGENTS_YAML not found" >&2
  exit 1
fi

if grep -q "^  - name: opspg$" "$AGENTS_YAML"; then
  echo "Agent 'opspg' is already registered in $AGENTS_YAML"
  exit 0
fi

cat >> "$AGENTS_YAML" <<EOF

  - name: opspg
    kickoff_command: $OPSPG_PYTHON -m opspg.sregym.sregym_driver
    kickoff_workdir: .
    kickoff_env:
      OPSPG_PROVIDER: "gemini"
      OPSPG_MODEL: "gemini-4-carbon"
    install_script: null
    agent_version: "0.3.0"
    container_isolation: false
EOF

echo "Registered 'opspg' in $AGENTS_YAML"

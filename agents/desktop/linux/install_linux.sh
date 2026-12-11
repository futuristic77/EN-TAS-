#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
AGENT_SRC="$SCRIPT_DIR/../src/main.py"

echo "EN-TAS Desktop Agent — Linux Local Diagnostic Check"
python3 --version
python3 "$AGENT_SRC" --diagnostic
echo ""
echo "No background daemon was installed. To grant consent and test connected mode:"
echo "  python3 $AGENT_SRC --grant-consent --api-url http://localhost:8000/api/v1"
echo "  python3 $AGENT_SRC --connect-once"

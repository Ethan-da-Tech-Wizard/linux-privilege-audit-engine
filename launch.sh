#!/usr/bin/env bash
# ==============================================================================
# launch.sh - Launcher & Test Runner for Linux Privilege Audit Engine
# ==============================================================================
set -euo pipefail

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
export PYTHONPATH="${DIR}/scripts:${PYTHONPATH:-}"

echo "=================================================================="
echo " 🔒  Linux Privilege Audit Engine (root_exec_audit)"
echo "=================================================================="

if [ "${1:-}" = "test" ] || [ "${1:-}" = "--test" ]; then
    echo "[*] Running Test Suite..."
    exec python3 "${DIR}/scripts/test_root_exec_audit.py" -v
fi

if [ "$#" -gt 0 ]; then
    exec python3 "${DIR}/scripts/root_exec_audit.py" "$@"
else
    echo "Running default privilege audit report for current host..."
    echo "------------------------------------------------------------------"
    exec python3 "${DIR}/scripts/root_exec_audit.py" --help
fi

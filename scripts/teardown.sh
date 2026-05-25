#!/usr/bin/env bash
# ============================================================
#  SOC Monitoring Dashboard — Teardown Script
#  Usage: ./scripts/teardown.sh [--volumes]
# ============================================================
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

echo "[*] Stopping all containers…"
docker compose down

if [[ "${1:-}" == "--volumes" ]]; then
  echo "[!] Removing volumes (all data will be lost)…"
  docker compose down -v
  echo "[*] Volumes removed."
fi

echo "[*] Teardown complete."

#!/usr/bin/env bash
# ============================================================
#  SOC Monitoring Dashboard — Setup Script
#  Usage: ./scripts/setup.sh
# ============================================================
set -euo pipefail

GREEN='\033[0;32m'; YELLOW='\033[1;33m'; RED='\033[0;31m'; NC='\033[0m'
info()  { echo -e "${GREEN}[INFO]${NC}  $*"; }
warn()  { echo -e "${YELLOW}[WARN]${NC}  $*"; }
error() { echo -e "${RED}[ERROR]${NC} $*"; exit 1; }

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

# ── Pre-flight checks ─────────────────────────────────────────────────────────
info "Checking dependencies…"
command -v docker      >/dev/null 2>&1 || error "Docker is not installed. https://docs.docker.com/get-docker/"
command -v docker compose >/dev/null 2>&1 || \
  command -v docker-compose >/dev/null 2>&1 || \
  error "Docker Compose not found."

DOCKER_VER=$(docker --version | grep -oP '\d+\.\d+' | head -1)
info "Docker version: $DOCKER_VER"

# ── .env file ─────────────────────────────────────────────────────────────────
if [[ ! -f "$ROOT/.env" ]]; then
  warn ".env not found — copying from .env.example"
  cp "$ROOT/.env.example" "$ROOT/.env"
  warn "Edit $ROOT/.env and set strong passwords before continuing."
  warn "Press Enter to continue with defaults or Ctrl+C to abort."
  read -r
fi

# ── vm.max_map_count (Elasticsearch requirement) ──────────────────────────────
CURRENT_MAP=$(sysctl -n vm.max_map_count 2>/dev/null || echo 0)
if (( CURRENT_MAP < 262144 )); then
  info "Setting vm.max_map_count=262144 (required by Elasticsearch)…"
  sudo sysctl -w vm.max_map_count=262144
  echo "vm.max_map_count=262144" | sudo tee -a /etc/sysctl.conf >/dev/null
fi

# ── Create log directory for generator ────────────────────────────────────────
mkdir -p "$ROOT/log-generator/logs"
info "Log output directory: $ROOT/log-generator/logs"

# ── Build images ──────────────────────────────────────────────────────────────
info "Building Docker images…"
cd "$ROOT"
docker compose build --no-cache

# ── Start stack ───────────────────────────────────────────────────────────────
info "Starting ELK stack (this may take 2-3 minutes on first run)…"
docker compose up -d

# ── Wait for Elasticsearch ────────────────────────────────────────────────────
info "Waiting for Elasticsearch to be healthy…"
source "$ROOT/.env"
ELASTIC_PASSWORD="${ELASTIC_PASSWORD:-changeme}"

for i in $(seq 1 30); do
  STATUS=$(curl -s -o /dev/null -w "%{http_code}" \
    -u "elastic:${ELASTIC_PASSWORD}" \
    "http://localhost:9200/_cluster/health" 2>/dev/null || echo "000")
  if [[ "$STATUS" == "200" ]]; then
    info "Elasticsearch is up!"
    break
  fi
  echo -n "."
  sleep 6
done
[[ "$STATUS" != "200" ]] && error "Elasticsearch failed to start. Run: docker compose logs elasticsearch"

# ── Import Kibana dashboards ──────────────────────────────────────────────────
info "Waiting for Kibana to be ready…"
for i in $(seq 1 20); do
  KB=$(curl -s -o /dev/null -w "%{http_code}" "http://localhost:5601/api/status" 2>/dev/null || echo "000")
  [[ "$KB" == "200" ]] && break
  echo -n "."
  sleep 9
done

info "Importing Kibana dashboards…"
curl -s -X POST "http://localhost:5601/api/saved_objects/_import?overwrite=true" \
  -u "elastic:${ELASTIC_PASSWORD}" \
  -H "kbn-xsrf: true" \
  --form file=@"$ROOT/dashboards/kibana-dashboard.ndjson" | python3 -m json.tool || \
  warn "Dashboard import may have partially failed — check Kibana manually."

# ── Done ──────────────────────────────────────────────────────────────────────
echo ""
echo -e "${GREEN}════════════════════════════════════════════════════${NC}"
echo -e "${GREEN}  SOC Monitoring Stack is RUNNING  🎉${NC}"
echo -e "${GREEN}════════════════════════════════════════════════════${NC}"
echo ""
echo -e "  Kibana:          http://localhost:5601"
echo -e "  Elasticsearch:   http://localhost:9200"
echo -e "  Logstash:        localhost:5044 (Beats)"
echo ""
echo -e "  Username: elastic"
echo -e "  Password: ${ELASTIC_PASSWORD}"
echo ""
echo -e "  Dashboard: Kibana → Dashboards → 'SOC Security Operations Dashboard'"
echo ""

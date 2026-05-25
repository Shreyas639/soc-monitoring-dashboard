# 🛡️ SOC Monitoring Dashboard with SIEM Integration

> A fully containerised Security Operations Center (SOC) environment built on the **ELK Stack** (Elasticsearch · Logstash · Kibana) with real-time log ingestion, threat detection, GeoIP enrichment, and automated alerting.

![ELK Stack](https://img.shields.io/badge/ELK-8.13-005571?logo=elastic&logoColor=white)
![Docker](https://img.shields.io/badge/Docker-Compose-2496ED?logo=docker&logoColor=white)
![Python](https://img.shields.io/badge/Python-3.11-3776AB?logo=python&logoColor=white)
![License](https://img.shields.io/badge/License-MIT-green)

---

## 📋 Table of Contents

- [Overview](#overview)
- [Architecture](#architecture)
- [Features](#features)
- [Project Structure](#project-structure)
- [Prerequisites](#prerequisites)
- [Quick Start](#quick-start)
- [Configuration](#configuration)
- [Log Types & Parsing](#log-types--parsing)
- [SIEM Alert Rules](#siem-alert-rules)
- [Kibana Dashboards](#kibana-dashboards)
- [Log Generator (Demo)](#log-generator-demo)
- [Troubleshooting](#troubleshooting)
- [MITRE ATT&CK Mapping](#mitre-attck-mapping)
- [Contributing](#contributing)

---

## Overview

This project sets up a **mini SOC environment** that ingests, parses, enriches, and visualises security events from multiple sources — all running locally via Docker Compose. It's designed to demonstrate SIEM concepts including:

- Real-time log ingestion and parsing
- Threat detection via pattern matching and thresholds
- GeoIP enrichment of attacker IPs
- Severity scoring of security events
- Alerting to Slack / Email / PagerDuty
- Kibana dashboards for SOC analysts

---

## Architecture

```
Log Sources → Filebeat → Logstash (Parse+Enrich) → Elasticsearch → Kibana
```

See [`docs/architecture.md`](docs/architecture.md) for the full ASCII diagram and component breakdown.

| Component     | Role                              | Port  |
|---------------|-----------------------------------|-------|
| Elasticsearch | Search engine & data store        | 9200  |
| Kibana        | Dashboards & SIEM UI              | 5601  |
| Logstash      | Log parsing & enrichment pipeline | 5044  |
| Filebeat      | Lightweight log shipper           | —     |
| Log Generator | Demo log data (Python)            | —     |

---

## Features

| Feature | Details |
|---------|---------|
| **Multi-source Ingestion** | Apache/Nginx, SSH/Auth, iptables Firewall, Application JSON logs |
| **Grok Parsing** | Structured field extraction from raw log lines |
| **GeoIP Enrichment** | Attacker IP → Country, City, Coordinates |
| **Severity Scoring** | Automated 0–100 score per event |
| **MITRE ATT&CK Tagging** | Each alert maps to ATT&CK techniques |
| **Alert Rules** | 7 pre-built detection rules (SSH brute force, port scan, path traversal…) |
| **Kibana Dashboards** | 1-click dashboard import via NDJSON |
| **Attack Simulation** | Burst SSH brute-force & port scan injected every ~60 s |
| **ILM** | Auto rotate/delete indices (hot 7d → warm → delete 30d) |
| **Docker Compose** | One command to bring up the entire stack |

---

## Project Structure

```
soc-monitoring-dashboard/
├── docker-compose.yml          ← Full stack (ES + Logstash + Kibana + Filebeat + Generator)
├── .env.example                ← Copy to .env and set passwords
│
├── elasticsearch/
│   └── config/elasticsearch.yml
│
├── kibana/
│   └── config/kibana.yml
│
├── logstash/
│   ├── config/logstash.yml
│   └── pipeline/
│       └── main.conf           ← INPUT → FILTER → OUTPUT pipeline
│
├── filebeat/
│   └── filebeat.yml            ← Log shipping configuration
│
├── log-generator/
│   ├── generate_logs.py        ← Realistic log simulator (Python)
│   ├── requirements.txt
│   ├── Dockerfile
│   └── logs/                   ← Generated log files (mounted into Filebeat)
│
├── dashboards/
│   └── kibana-dashboard.ndjson ← Pre-built Kibana dashboard export
│
├── alerts/
│   └── siem-rules.json         ← 7 detection rules with MITRE mappings
│
├── scripts/
│   ├── setup.sh                ← One-click setup script
│   └── teardown.sh             ← Graceful shutdown
│
└── docs/
    └── architecture.md         ← Full architecture documentation
```

---

## Prerequisites

| Requirement | Minimum Version | Notes |
|-------------|-----------------|-------|
| Docker      | 24.x            | [Install](https://docs.docker.com/get-docker/) |
| Docker Compose | 2.x          | Bundled with Docker Desktop |
| RAM         | 6 GB free       | Elasticsearch needs ≥ 2 GB |
| Disk        | 10 GB free      | For Elasticsearch indices |
| OS          | Linux / macOS / WSL2 | Windows via WSL2 recommended |

---

## Quick Start

### 1. Clone the repository

```bash
git clone https://github.com/YOUR_USERNAME/soc-monitoring-dashboard.git
cd soc-monitoring-dashboard
```

### 2. Configure environment

```bash
cp .env.example .env
# Edit .env and set strong passwords
nano .env
```

### 3. Run the setup script (recommended)

```bash
chmod +x scripts/setup.sh
./scripts/setup.sh
```

**Or start manually:**

```bash
# Linux only — required by Elasticsearch
sudo sysctl -w vm.max_map_count=262144

# Start all services
docker compose up -d

# Watch logs
docker compose logs -f
```

### 4. Access Kibana

Open **http://localhost:5601**

- Username: `elastic`
- Password: *(value from your `.env` file)*

### 5. Import dashboard

If not auto-imported by `setup.sh`:

```bash
curl -X POST "http://localhost:5601/api/saved_objects/_import?overwrite=true" \
  -u "elastic:YOUR_PASSWORD" \
  -H "kbn-xsrf: true" \
  --form file=@dashboards/kibana-dashboard.ndjson
```

Or via Kibana UI: **Stack Management → Saved Objects → Import**

---

## Configuration

### `.env` variables

| Variable          | Default              | Description                  |
|-------------------|----------------------|------------------------------|
| `ELASTIC_PASSWORD`| `changeme`           | Elasticsearch `elastic` user |
| `KIBANA_PASSWORD` | `changeme`           | Kibana system user           |
| `STACK_VERSION`   | `8.13.0`             | ELK version (keep all same)  |
| `ES_PORT`         | `9200`               | Elasticsearch host port      |
| `KIBANA_PORT`     | `5601`               | Kibana host port             |

### Logstash Pipeline

The main pipeline is at `logstash/pipeline/main.conf`. Key sections:

```ruby
input  { beats { port => 5044 } }    # receives from Filebeat
filter { grok { ... } geoip { ... } } # parse & enrich
output { elasticsearch { ... } }      # store in ES
```

### Log Generator Rate

```bash
# Default: 2 events/sec per stream (8 total)
# To increase:
docker compose exec log-generator python generate_logs.py --rate 10
```

---

## Log Types & Parsing

### Apache / Nginx Access Logs

```
192.168.1.10 - - [18/May/2025:14:23:01 +0000] "GET /login HTTP/1.1" 200 1234 "-" "Mozilla/5.0..."
```

Parsed fields: `clientip`, `verb`, `request`, `response`, `bytes`, `agent`

### SSH Auth Logs

```
May 18 14:23:01 web01 sshd[12345]: Failed password for root from 185.220.101.3 port 41234 ssh2
```

Parsed fields: `ssh_action`, `ssh_user`, `src_ip`, `ssh_port`
Tags added: `ssh_failure`, `brute_force_candidate`

### Firewall (iptables) Logs

```
May 18 14:23:01 fw01 kernel: [1234.5678] DROP IN=eth0 OUT= SRC=45.33.32.156 DST=10.0.0.1 PROTO=TCP SPT=43210 DPT=22
```

Parsed fields: `fw_action`, `src_ip`, `dst_ip`, `proto`, `src_port`, `dst_port`

### Application JSON Logs

```json
{"timestamp":"2025-05-18T14:23:01Z","level":"ERROR","service":"api-gateway","message":"JWT token validation error","latency_ms":1234}
```

All JSON keys extracted as top-level fields automatically.

---

## SIEM Alert Rules

Located in `alerts/siem-rules.json`. Rules are documented with MITRE ATT&CK mappings:

| ID   | Rule Name                      | Severity | MITRE Technique              |
|------|--------------------------------|----------|------------------------------|
| 001  | SSH Brute Force Detected       | HIGH     | T1110 - Brute Force          |
| 002  | Port Scan Detected             | MEDIUM   | T1046 - Network Svc Discovery|
| 003  | Privilege Escalation (sudo)    | CRITICAL | T1548.003 - Sudo Caching     |
| 004  | Web App — Path Traversal       | HIGH     | T1083, T1190                 |
| 005  | HTTP 5xx Surge (DoS)           | MEDIUM   | T1499 - Endpoint DoS         |
| 006  | GeoIP — Anomalous Login        | HIGH     | T1078 - Valid Accounts       |
| 007  | Critical Application Error     | CRITICAL | —                            |

To implement alerts in Kibana:
**Kibana → Stack Management → Rules → Create Rule → Elasticsearch Query**

---

## Kibana Dashboards

The imported dashboard includes 4 panels:

| Panel | Type | Description |
|-------|------|-------------|
| SSH Failed Logins Over Time | Line chart | Brute-force trend detection |
| Top Source IPs (Threats)   | Donut chart | Top attacking IPs |
| Alert Severity Distribution | Histogram | Event volume by severity bucket |
| Firewall Actions            | Pie chart | ALLOW vs DROP ratio |

**Navigation**: Kibana → Dashboards → *SOC Security Operations Dashboard*

For built-in SIEM: Kibana → **Security** (requires Platinum licence or trial)

---

## Log Generator (Demo)

The Python log generator creates realistic security events:

```bash
# Run locally (without Docker)
cd log-generator
python generate_logs.py --rate 5 --outdir ./logs

# Or with Docker
docker compose up log-generator
```

**Attack bursts** are automatically injected every ~60 seconds:
- SSH brute-force: 50–200 failed login attempts in rapid succession
- Port scan: sequential DST ports from single attacker IP

---

## Checking the Stack

```bash
# All container statuses
docker compose ps

# Elasticsearch health
curl -u elastic:YOUR_PASS http://localhost:9200/_cluster/health?pretty

# Count indexed documents
curl -u elastic:YOUR_PASS http://localhost:9200/soc-logs-*/_count?pretty

# Logstash pipeline stats
curl http://localhost:9600/_node/stats/pipelines?pretty

# View recent logs
docker compose logs --tail=50 logstash
docker compose logs --tail=50 filebeat
```

---

## Troubleshooting

### Elasticsearch won't start

```bash
# Fix vm.max_map_count (Linux)
sudo sysctl -w vm.max_map_count=262144

# Check logs
docker compose logs elasticsearch
```

### No data in Kibana

1. Check Filebeat is shipping: `docker compose logs filebeat`
2. Verify log generator is running: `ls log-generator/logs/`
3. Check Logstash isn't dropping events: `docker compose logs logstash`
4. Ensure index pattern exists: Kibana → Stack Management → Index Patterns

### Kibana dashboard not found after import

Manually import:
```bash
curl -X POST "http://localhost:5601/api/saved_objects/_import?overwrite=true" \
  -u "elastic:YOUR_PASSWORD" \
  -H "kbn-xsrf: true" \
  --form file=@dashboards/kibana-dashboard.ndjson
```

### Port already in use

Edit `.env` to change `ES_PORT` or `KIBANA_PORT`, then update `docker-compose.yml`.

---

## Teardown

```bash
# Stop containers (keeps data)
./scripts/teardown.sh

# Stop and delete all data (volumes)
./scripts/teardown.sh --volumes
```

---

## MITRE ATT&CK Mapping

```
Initial Access        → T1078 Valid Accounts (GeoIP anomalous login)
Credential Access     → T1110 Brute Force (SSH brute force)
Discovery             → T1046 Network Service Discovery (port scan)
                      → T1083 File and Directory Discovery (path traversal)
Privilege Escalation  → T1548.003 Sudo and Sudo Caching
Initial Access        → T1190 Exploit Public-Facing Application (web attacks)
Impact                → T1499 Endpoint Denial of Service (HTTP DoS)
```

---

## Tech Stack Summary

| Technology    | Version | Purpose                        |
|---------------|---------|--------------------------------|
| Elasticsearch | 8.13    | Search engine & log storage    |
| Logstash      | 8.13    | Log parsing & enrichment       |
| Kibana        | 8.13    | Dashboards & SIEM UI           |
| Filebeat      | 8.13    | Log shipper agent              |
| Python        | 3.11    | Log generator / simulator      |
| Docker Compose| 2.x     | Container orchestration        |

---

## Contributing

1. Fork the repository
2. Create a feature branch: `git checkout -b feature/new-alert-rule`
3. Commit changes: `git commit -m 'Add rule for lateral movement detection'`
4. Push: `git push origin feature/new-alert-rule`
5. Open a Pull Request

---

## License

MIT License — see [LICENSE](LICENSE) for details.

---

## References

- [Elastic Security Documentation](https://www.elastic.co/guide/en/security/current/index.html)
- [Logstash Grok Patterns](https://github.com/logstash-plugins/logstash-patterns-core)
- [MITRE ATT&CK Framework](https://attack.mitre.org/)
- [Filebeat Documentation](https://www.elastic.co/guide/en/beats/filebeat/current/index.html)

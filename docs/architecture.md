# SOC Architecture — Technical Reference

## System Architecture Overview

```
┌─────────────────────────────────────────────────────────────────────┐
│                        SOC DATA PIPELINE                            │
│                                                                     │
│  ┌──────────────────────────────────────────────────────────────┐  │
│  │                     LOG SOURCES                               │  │
│  │                                                               │  │
│  │  ┌──────────┐  ┌──────────┐  ┌──────────┐  ┌────────────┐  │  │
│  │  │ Apache/  │  │  SSH /   │  │ Firewall │  │Application │  │  │
│  │  │  Nginx   │  │  Auth    │  │  (iptbl) │  │  (JSON)    │  │  │
│  │  │  Logs    │  │  Logs    │  │   Logs   │  │   Logs     │  │  │
│  │  └────┬─────┘  └────┬─────┘  └────┬─────┘  └─────┬──────┘  │  │
│  └───────┼─────────────┼─────────────┼───────────────┼──────────┘  │
│          │             │             │               │              │
│          └─────────────┴──────┬──────┴───────────────┘             │
│                               │                                     │
│                     ┌─────────▼─────────┐                          │
│                     │    FILEBEAT        │                          │
│                     │  (Log Shipper)     │                          │
│                     │  Port 5044 →       │                          │
│                     └─────────┬─────────┘                          │
│                               │  Beats Protocol                    │
│                     ┌─────────▼─────────┐                          │
│                     │    LOGSTASH        │                          │
│                     │  ┌─────────────┐  │                          │
│                     │  │   INPUT     │  │                          │
│                     │  │ Beats:5044  │  │                          │
│                     │  │ TCP:5000    │  │                          │
│                     │  └──────┬──────┘  │                          │
│                     │         │         │                          │
│                     │  ┌──────▼──────┐  │                          │
│                     │  │  FILTERS    │  │                          │
│                     │  │ • Grok      │  │                          │
│                     │  │ • GeoIP     │  │                          │
│                     │  │ • UserAgent │  │                          │
│                     │  │ • Severity  │  │                          │
│                     │  │ • Tagging   │  │                          │
│                     │  └──────┬──────┘  │                          │
│                     │         │         │                          │
│                     │  ┌──────▼──────┐  │                          │
│                     │  │  OUTPUT     │  │                          │
│                     │  │ Elastic:    │  │                          │
│                     │  │ 9200        │  │                          │
│                     │  └─────────────┘  │                          │
│                     └─────────┬─────────┘                          │
│                               │  REST / HTTP                       │
│                     ┌─────────▼─────────┐                          │
│                     │  ELASTICSEARCH    │                          │
│                     │  ┌─────────────┐  │                          │
│                     │  │  Indices    │  │                          │
│                     │  │ soc-logs-*  │  │                          │
│                     │  │  (ILM)      │  │                          │
│                     │  └─────────────┘  │                          │
│                     │  Port 9200        │                          │
│                     └─────────┬─────────┘                          │
│                               │                                    │
│                     ┌─────────▼─────────┐                          │
│                     │     KIBANA         │                          │
│                     │  ┌─────────────┐  │                          │
│                     │  │ Dashboards  │  │                          │
│                     │  │ SIEM Views  │  │                          │
│                     │  │ Alerting    │  │                          │
│                     │  │ Lens/Disco  │  │                          │
│                     │  └─────────────┘  │                          │
│                     │  Port 5601        │                          │
│                     └───────────────────┘                          │
└─────────────────────────────────────────────────────────────────────┘
```

## Component Details

### Filebeat
- **Role**: Lightweight log shipper running on each host
- **Input**: File tailing, Docker socket, system journals
- **Output**: Logstash (Beats protocol, TCP 5044)
- **Processors**: Docker metadata, host metadata, JSON decode

### Logstash
- **Role**: Central data processing pipeline
- **Inputs**: Beats (5044), raw TCP syslog (5000)
- **Filters**:
  - `grok` — Regex-based log parsing for Apache, SSH, firewall
  - `geoip` — IP geolocation enrichment (MaxMind DB)
  - `useragent` — User-Agent string parsing
  - `date` — Timestamp normalisation to UTC
  - Custom severity scoring (0–100)
- **Output**: Elasticsearch with dynamic index routing + ILM

### Elasticsearch
- **Role**: Search and analytics engine / data store
- **Index pattern**: `soc-logs-YYYY.MM.dd`
- **ILM Policy**: Hot → Warm (7 days) → Delete (30 days)
- **Security**: Basic auth, TLS (optional)

### Kibana
- **Role**: Visualisation and SIEM UI
- **Dashboards**: Pre-built SOC dashboard (imported via API)
- **SIEM**: Detection rules, timeline investigation
- **Alerting**: Threshold-based rules → Slack / Email / PagerDuty

## Data Flow

```
Raw Log → Filebeat → Logstash Grok → Enrichment → Elasticsearch → Kibana
                         │
                    Parsing stage:
                    • IP extracted
                    • Timestamp parsed
                    • GeoIP resolved
                    • Severity scored
                    • Tags assigned
```

## Log Types & Index Routing

| Log Source       | Tag          | Grok Pattern          | Key Fields                          |
|------------------|--------------|-----------------------|-------------------------------------|
| Apache/Nginx     | `access`     | `COMBINEDAPACHELOG`   | clientip, verb, request, response   |
| SSH/Auth         | `auth`       | Custom syslog         | ssh_action, ssh_user, src_ip        |
| iptables FW      | `firewall`   | Custom iptables       | fw_action, src_ip, dst_port, proto  |
| Application JSON | `application`| JSON passthrough      | level, service, message, latency_ms |
| Windows Events   | `winlogbeat` | Winlogbeat schema     | event_id, provider_name, message    |

## Severity Score Matrix

| Score | Label    | Triggers                                        |
|-------|----------|-------------------------------------------------|
| 100   | Critical | Audit policy change, new service installed      |
| 75    | Alert    | Windows failed login (4625), runas (4648)       |
| 60    | High     | SSH brute-force candidate, path traversal       |
| 40    | Medium   | Firewall block / potential port scan            |
| 30    | Low      | HTTP 5xx server errors                          |
| 0     | Info     | Normal events                                   |

## MITRE ATT&CK Coverage

| Alert Rule            | Tactic            | Technique                    |
|-----------------------|-------------------|------------------------------|
| SSH Brute Force       | Credential Access | T1110 - Brute Force          |
| Port Scan             | Discovery         | T1046 - Network Svc Discovery|
| Sudo Privilege Esc.   | Privilege Esc.    | T1548.003 - Sudo Caching     |
| Path Traversal        | Discovery         | T1083 - File/Dir Discovery   |
| HTTP DoS              | Impact            | T1499 - Endpoint DoS         |
| Geo-anomalous Login   | Initial Access    | T1078 - Valid Accounts       |

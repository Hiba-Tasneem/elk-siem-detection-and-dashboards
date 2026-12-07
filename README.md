# ELK SIEM Detection & Dashboards (Elastic Cloud)

Two projects built on the same Elastic Cloud deployment and the same `soc-internship-logs` index.

| Project | What it covers |
|---|---|
| [01 - Custom correlation rules](01-correlation-rules/) | Three alert rules: credential stuffing, DNS tunnelling, PowerShell exploitation |
| [02 - Threat monitoring dashboard](02-threat-dashboard/) | Kibana Lens dashboard for brute force, privilege escalation, exfiltration |

Related repo: [apt-simulation-incident-response](../apt-simulation-incident-response) (multi-stage APT, YARA, Sigma).

## Scope and limitations
All telemetry is **synthetic**, injected with the Elasticsearch Bulk API in Kibana Dev Tools. No real endpoints or log shippers were used.

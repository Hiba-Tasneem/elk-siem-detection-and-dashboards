# Custom SIEM Threat Monitoring Dashboard (Elastic Cloud)

A Kibana Lens dashboard, **SOC Threat Monitoring Dashboard**, that visualises brute-force, credential stuffing, privilege escalation, PowerShell, DNS tunnelling and exfiltration events.

| Setting | Value |
|---|---|
| Platform | Elastic Cloud (Elasticsearch + Kibana Lens) |
| Index / data view | `soc-internship-logs` (16 documents), `default:all-data` |
| Dashboard | SOC Threat Monitoring Dashboard |

## 1. Summary
Raw logs become useful when analysts can triage them visually. I ingested simulated multi-vector telemetry with the Bulk API and built three Lens panels to surface the most important activity at a glance.

## 2. Data ingestion
Instead of installing log shippers, I used `POST _bulk` in Dev Tools to load normalised JSON events.

![Dev Tools](images/01-devtools-console.png)

Discover confirmed 16 documents (141 ms query), and the Lens data view exposed 13 fields.

![Discover](images/02-discover-16-documents.png)
![Fields](images/03-lens-fields-13.png)

| Category | Fields | Meaning |
|---|---|---|
| Brute force / credential stuffing | `source.ip: 185.220.101.4`, `event.outcome: failure` across `admin`, `root`, `finance_lead`, `hr_manager` | Password guessing and spraying against `web-srv-01` |
| Privilege escalation | `user.name: cyberjunkie`, `sudo_privilege_escalation`, `sudo /bin/bash` | Root shell elevation on `linuxdb-01` |
| PowerShell | `user.name: accountant`, `powershell.exe -WindowStyle Hidden -EncodedCommand ...` | Obfuscated execution on `win-wks-04` |
| Exfiltration | `outbound_transfer` to `23.229.162.69`, 5,242,880 bytes | Large outbound transfer |

## 3. Dashboard panels

### Panel 1: Outbound data exfiltration
Bar chart of `event.action.keyword` split by `destination.ip.keyword`. It shows 2 `outbound_transfer` events to `23.229.162.69` (5.24 MB each).

![Panel 1](images/04-panel1-exfiltration.png)
![Panel 1 in dashboard](images/05-panel1-dashboard-wide.png)

### Panel 2: Attack type distribution
Top values of `attack_type.keyword`: brute_force, credential_stuffing, dns_tunnelling, exfiltration, powershell_exploitation, privilege_escalation.

![Two panels](images/06-dashboard-two-panels.png)
![Add panel](images/07-add-panel-menu.png)

### Panel 3: High-risk users
A Lens panel of `user.name.keyword`, with the KQL filter `attack_type : "privilege_escalation"` used while building it.

![Three panels](images/08-dashboard-three-panels.png)
![KQL filter](images/09-kql-privilege-escalation-filter.png)
![User chart](images/10-privilege-escalation-user-chart.png)

## 4. Benefit
One dashboard combines authentication, endpoint and network egress activity, so triage is a visual scan instead of manual log searching (mean time to detect improves).

## Limitations
Synthetic data (16 documents), no live log sources.

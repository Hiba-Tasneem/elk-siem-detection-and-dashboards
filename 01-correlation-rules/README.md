# Custom SIEM Correlation Rules: Credential Stuffing, DNS Tunnelling, PowerShell

Three Index Threshold rules in Elastic Cloud (Kibana Alerts), tested against injected attack telemetry.

| Setting | Value |
|---|---|
| Engine | Elastic Cloud, Index threshold rules |
| Index | `soc-internship-logs` (`@timestamp`) |
| Interval | every 1 min, 24 hours lookback |
| Rules | 3 enabled (Succeeded 3, Failed 0, Warning 0) |
| ATT&CK | T1110.004, T1071.004, T1059.001 |

## 1. Summary
Dashboards need someone watching them; alert rules notify the analyst when a pattern appears. I injected attack events, built three rules with KQL filters, and confirmed they run with 100% execution health.

## 2. Telemetry injection
`POST _bulk` returned HTTP 200 with `"errors": false`. The data includes failed logins from `198.51.100.77` across `user_alpha`, `user_beta`, `user_gamma`, `user_delta` against `auth-gw-01`, DNS queries to `tunnel-exfil.net`, and hidden Base64 `powershell.exe` executions.

![Bulk request](images/01-bulk-injection-request.png)
![Bulk response](images/02-bulk-injection-response.png)

## 3. Rule specifications

| Rule | Condition | KQL filter |
|---|---|---|
| Credential Stuffing Detection | `count()` grouped by top 1 `source.ip.keyword` is above 2 | `event.category : "authentication" and event.outcome : "failure"` |
| DNS Tunnelling Detection | `count()` over all documents is above 0 | `event.action : "dns_query" and dns.question.name : *tunnel-exfil*` |
| PowerShell Exploitation Detection | `count()` over all documents is above 0 | `process.name : *powershell* and process.command_line : (*EncodedCommand* or *hidden* or *IEX*)` |

### Rule 1: Credential stuffing
Groups failed authentications by source IP and alerts when one IP exceeds 2 failures. Rule creation started from the blank editor (the screenshot shows the validation error before an index was chosen).

![Blank editor](images/03-rule-editor-blank.png)
![Definition](images/04-credstuff-rule-definition.png)
![Overview](images/05-credstuff-rule-overview.png)

The rule later showed one **active alert** for the injected `198.51.100.77` burst. The Group filter panel displayed a Kibana UI error, but the alert itself was listed.

![Active alert](images/06-credstuff-alert-active.png)

### Rule 2: DNS tunnelling
Matches DNS query events for the `tunnel-exfil` domain. In the tested data, the long subdomain `94f82c10...tunnel-exfil.net` (from host `10.0.15.22`) matches.

![DNS definition](images/07-dns-rule-definition.png)
![DNS name](images/08-dns-rule-name.png)

### Rule 3: PowerShell exploitation
Matches PowerShell processes with encoded, hidden or IEX flags (the injected case is `accountant` on `win-wks-04`).

![PowerShell definition](images/09-powershell-rule-definition.png)
![PowerShell name](images/10-powershell-rule-name.png)
![PowerShell overview](images/11-powershell-rule-overview.png)

At the moment of this capture the rule page showed 0 alerts and 0 executions, because it had just been created.

## 4. Rules console
All three rules enabled and running every minute.

![Rules console](images/12-rules-console-all-enabled.png)

## 5. False-positive tuning (production)
- **Credential stuffing:** raise the threshold to 15 or more distinct usernames in 5 minutes and allowlist corporate NAT/VPN exit IPs.
- **DNS tunnelling:** replace static wildcards with label-length checks (subdomain over 50 characters) and exclude CDN/DNSBL domains.
- **PowerShell:** exclude signed IT admin scripts (SCCM, Intune) but keep strict alerting on user-writable paths and hidden Base64 payloads.

## Limitations
Synthetic data only. Rule 1 has a screenshot of an active alert; rules 2 and 3 were created and enabled but no alert screenshot is included.

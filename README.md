# Wazuh SOC Home Lab

Hands-on security monitoring and detection engineering portfolio using Wazuh, Windows 11, Ubuntu, VMware and Sysmon. Combines evidence from an operational lab with a reproducible Python alert-analysis extension.

![Wazuh overview](screenshots/05-wazuh-overview.webp)

## Architecture

```mermaid
flowchart LR
  W[Windows 11 / Wazuh agent] --> M[Ubuntu / Wazuh manager]
  S[Sysmon local telemetry] -. collection to verify .-> W
  M --> F[Filebeat]
  F --> I[Wazuh indexer]
  I --> D[Wazuh dashboard]
  I -. authorized JSON export .-> P[Python offline correlation]
  P --> R[Findings and analyst triage]
```

## Implementation evidence

captured Four central services active, one active Windows agent and one disconnected registration. Agent version shown: 4.14.11. Threat Hunting displayed 696 alerts, 1 authentication failure, 8 successes and no alerts at level 12 or above. These are dashboard observations, not confirmed incidents.

| Capability | Validation |
|---|---|
| Wazuh deployment and endpoint registration | Live screenshots |
| Centralized Windows event indexing and threat hunting | Live screenshot of event 7040 |
| MITRE technique chart / auth monitoring | Live dashboard observation |
| Sysmon local telemetry | Live Event Viewer screenshot |
| Authentication correlation, PowerShell observation, account creation, FIM and audit clearing | Offline Python tests with synthetic Wazuh-shaped input |
| Native custom rules and agent configuration | XML/regex checks; live Wazuh validation outstanding |
| Sysmon ingestion into Wazuh | Not independently verified |

## Detection engineering

| ID | Logic | Interpretation |
|---|---|---|
| AUTH-01 | 5 failed logins / 5 minutes, same source, agent, domain and account | Possible password guessing |
| AUTH-02 | Success after burst | Possible account compromise; investigate |
| PROC-01 | Sysmon event 1, PowerShell executable | Process visibility, not a malicious verdict |
| ACCT-01 | Security event 4720 | Account created, verify authorization |
| FIM-* | Wazuh syscheck added/modified/deleted | File change, contextual review |
| AUDIT-01 | Security event 1102 | Audit log cleared; validate authorization |

The Python analyzer consumes Wazuh-shaped alert exports. MITRE mappings are hypotheses. It does not replace Wazuh and does not perform active response. The custom XML contains candidate native Wazuh rules; it is not claimed that those rules were executed by the manager. See [deployment](docs/deployment.md).

## Run locally
Python 3.10+; no third-party dependencies.

```bash
python -m unittest discover -s tests -v
python soc.py fixtures/synthetic-alerts.jsonl --out local-output/alerts.json
```

## Screenshot evidence

![Connected endpoints](screenshots/06-endpoints.webp)

![Threat hunting](screenshots/07-threat-hunting.webp)

![Indexed Windows event](screenshots/08-windows-event-detail.webp)

![Local Sysmon logs](screenshots/09-sysmon-event-viewer.webp)

All nine supplied original images are listed in the [evidence register](docs/evidence.md). No simulated or generated screenshots are used as evidence.

## Repository guide
- `screenshots/`: original evidence and checksums.
- `soc.py`: export parser and offline correlation.
- `rules/`, `config/`: candidate Wazuh configurations.
- `fixtures/`, `tests/`, `reports/`: synthetic cases and actual executed offline validation.
- `docs/`: deployment instructions, search queries and evidence register.
- `incidents/`: observed service-change triage and authentication playbook.
- `.github/workflows/`: automated offline validation.


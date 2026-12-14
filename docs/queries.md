# Investigation queries
Use Threat Hunting > Events, DQL search bar, time range covering the test. Filter by agent ID 002 where appropriate. Search alert indices, not the complete Windows log stream. Confirm actual field names in Document Details.

| Scenario | DQL query |
|---|---|
| Active endpoint alerts | `agent.id:002` |
| Windows failed authentication | `agent.id:002 AND data.win.system.eventID:4625` |
| Successful authentication | `agent.id:002 AND data.win.system.eventID:4624` |
| Authentication timeline | `agent.id:002 AND data.win.system.eventID:(4624 OR 4625)` |
| Sysmon process creation | `agent.id:002 AND data.win.system.channel:"Microsoft-Windows-Sysmon/Operational" AND data.win.system.eventID:1` |
| Account creation | `agent.id:002 AND data.win.system.eventID:4720` |
| Service configuration change | `agent.id:002 AND data.win.system.eventID:7040` |
| File integrity changes | `agent.id:002 AND rule.groups:syscheck` |
| High severity | `rule.level >= 12` |
| Custom lab rules | `rule.id:(110100 OR 110101 OR 110102 OR 110103)` |

Review timestamps, agent, user, source IP, event ID, rule ID and full context. Use the FIM module for monitored file details; MITRE ATT&CK view for mapped rules. A match is not necessarily an attack. Queries are provided for lab use, not independently executed against the user's server.

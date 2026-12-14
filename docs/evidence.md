# Evidence register — December 14, 2026
Original user-supplied screenshots, copied without pixel edits or backdating. SHA256SUMS records packaged bytes. No generated UI is included.

| Image | What it supports |
|---|---|
| [01](../screenshots/01-manager-indexer.webp) | Wazuh manager and indexer active |
| [02](../screenshots/02-dashboard-filebeat.webp) | Dashboard and Filebeat active |
| [03](../screenshots/03-agent-initial-status.webp) | Two registered endpoints initially disconnected |
| [04](../screenshots/04-agent-connected.webp) | Agent 002 active; agent 001 disconnected |
| [05](../screenshots/05-wazuh-overview.webp) | Overview: 528 medium, 166 low, zero high/critical |
| [06](../screenshots/06-endpoints.webp) | Windows agent v4.14.11, one active and one disconnected |
| [07](../screenshots/07-threat-hunting.webp) | 696 total, 1 failure, 8 successes, no level 12+ alerts |
| [08](../screenshots/08-windows-event-detail.webp) | Windows System event 7040 indexed, agent 002 |
| [09](../screenshots/09-sysmon-event-viewer.webp) | Sysmon local process creation/termination events, 6,128 displayed records |

Counts from different dashboard views may differ as events arrive; no forced reconciliation. Windows and Ubuntu display different local times; verify timezone alignment before timelines. Sysmon-to-Wazuh ingestion is not established solely by local Event Viewer. No confirmed compromise is evidenced. Private lab IPs and hostnames are visible; review before publishing, or redact them in separate public copies and record the changes.

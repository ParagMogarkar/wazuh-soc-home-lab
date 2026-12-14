# Observed event: Windows service startup type change

**Status:** observed in supplied Wazuh screenshot; disposition undetermined.
**Evidence:** [document detail](../screenshots/08-windows-event-detail.webp), captured December 14, 2026.
**Agent:** 002 (dustmite).
**Channel / provider:** System / Service Control Manager.
**Event ID / record ID:** 7040 / 2682.

## Observation
IsolationSession service startup type changed from auto start to demand start. The dashboard shows the event reached the central index. This is a configuration change, not proof of malware or account compromise. No actor identity, authorization record or related process is established by the supplied screenshot.

## Triage plan
1. Confirm timestamp, time zone, host and event record ID using the original log.
2. Review surrounding service events, Sysmon process creation, Windows updates and authorized change history.
3. Identify who or what initiated the change if supporting telemetry exists.
4. If unexpected, escalate to the lab owner; preserve evidence before authorized remediation. Do not isolate or change services solely based on this event.

## Disposition
Unresolved / informational pending corroboration. No containment or remediation is claimed.

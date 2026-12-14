# Authentication investigation playbook
**Status:** procedure and offline test case, not a live incident.

Trigger: five failures from the same known source IP, endpoint, domain and account within five minutes (AUTH-01); success after that burst (AUTH-02). Review evidence IDs and timestamps, logon type, account ownership, VPN/NAT and expected user activity. Consider a mistyped password, shared source address or misconfigured service before classifying an attack. Investigate endpoint activity after the successful login. Preserve original logs and notify the incident lead. Only perform account containment with authorization. Record disposition, evidence, scope and follow-up. The mapping T1110/T1078 is a hypothesis, not proof.

See `fixtures/synthetic-alerts.jsonl` and `reports/offline-findings.json` for the actual offline test result.

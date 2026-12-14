# Deployment and verification
Existing setup: VMware Workstation, Ubuntu all-in-one manager, Windows 11 Home agent 002 (v4.14.11 shown), Windows Sysmon. Use the actual management IP shown in your local lab. Do not expose this server to the internet.

## Verify server
```bash
sudo systemctl is-active wazuh-manager wazuh-indexer wazuh-dashboard filebeat
sudo /var/ossec/bin/agent_control -l
sudo filebeat test output
```
Expected: four active services, agent 002 active, indexer connection successful. Screenshots show service and agent status, not a Filebeat output test. Agent 001 is disconnected; verify whether it is a stale registration before deleting anything.

## Windows collection
Run administrator PowerShell `Get-Service WazuhSvc` and `Get-Service *Sysmon*`. Verify both. Back up `C:\Program Files (x86)\ossec-agent\ossec.conf` before edits. Merge the Sysmon localfile snippet into the existing ossec_config and the FIM directories element into existing syscheck. Do not duplicate channels or replace the full configuration. Create `C:\SOC-Lab` before enabling FIM. Restart WazuhSvc; check agent log and status. Confirm Security channel already configured. Audit policy changes should be made only in the isolated lab and documented.

## Optional native custom rules (candidate, not engine-validated)
Check IDs 110100–110103 are unused in your installed ruleset. These candidate rules depend on the stock Windows Security and Sysmon parent rules; precedence and actual matching must be confirmed against version 4.14.11. Back up existing custom rules and copy `rules/soc_lab_rules.xml` to `/var/ossec/etc/rules/soc_lab_rules.xml` (use existing file ownership/permissions). Run `sudo /var/ossec/bin/wazuh-analysisd -t` and fix any errors before restarting. Then `sudo systemctl restart wazuh-manager`. Confirm service health. If rules fail, remove only the new file and restore service. Do not modify stock rules to force logtest results. Native EventChannel decoding differs from generic JSON; use real endpoint events to validate and record observed rule IDs. Repeated-failure native rule is a candidate; the Python implementation additionally groups by domain, skips unknown IPs and correlates success after failures. FIM uses stock Wazuh rules, not this custom XML.

## Controlled validation on your own endpoint
- Authentication: `auditpol /get /subcategory:"Logon"`; enable failure/success audit if necessary. Check `net accounts` lockout policy; use a test account and manually generate only safe numbers of failures followed by a success. If lockout prevents five attempts, do not weaken policy; use offline fixtures for threshold testing.
- PowerShell: `powershell.exe -NoProfile -Command "Get-Date"` is benign; check Sysmon event 1. A process observation is not malicious by itself.
- FIM: after baseline completes, create `C:\SOC-Lab\test.txt`, modify it, delete it; inspect each event. Use a new dedicated file and avoid real data.
- Account creation: on your own VM, create a non-admin temporary test user through Windows settings or `net user SOC-TestUser * /add`; remove afterward. Check Security 4720. Do not record the password.
- Audit clearing: test only with the provided synthetic fixture. Never clear audit logs for a screenshot.
- Use Threat Hunting event queries in `queries.md`. Capture original screenshots with date, agent, rule and event evidence; record actual pass/fail and false positives. Do not infer a detection merely from a dashboard category.

## Export for offline analyzer
Export authorized sanitized Wazuh alert JSON or JSONL, e.g. a subset of `/var/ossec/logs/alerts/alerts.json` on the manager. Do not commit raw personal or secret data. The CLI accepts a JSON object, array, indexer hits response or JSONL with timestamps and IDs. It reads existing alerts, not all raw endpoint events; events below the Wazuh indexing threshold may be absent. Store your exports in ignored `exports/`. Run `python soc.py exports/alerts.jsonl` locally. Output is in ignored `local-output/` by default.

References: [Custom rules](https://documentation.wazuh.com/current/user-manual/ruleset/rules/custom.html), [Rule syntax](https://documentation.wazuh.com/current/user-manual/ruleset/ruleset-xml-syntax/rules.html), [Logtest](https://documentation.wazuh.com/current/user-manual/ruleset/testing.html), [Log collection](https://documentation.wazuh.com/current/user-manual/capabilities/log-data-collection/configuration.html), [FIM](https://documentation.wazuh.com/current/user-manual/capabilities/file-integrity/basic-settings.html).

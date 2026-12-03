# Detections

SPL detection rules built in Phase 2. Each rule: the simulated attack, the MITRE ATT&CK technique, the SPL query, test results, and triage/false-positive notes. Saved searches live in [`splunk/soc_lab_base/local/savedsearches.conf`](../splunk/soc_lab_base/local/savedsearches.conf).

| ID | Detection | MITRE | Tactic | Data source | Status |
|---|---|---|---|---|---|
| [T1046](T1046-port-scan.md) | Port scan | T1046 | Discovery | WFP drop 5152 | ✅ |
| [T1110](T1110-brute-force.md) | Brute force | T1110 | Credential Access | Security 4625 | ✅ |
| [T1110→T1078](T1110-T1078-successful-brute-force.md) | Successful brute force (correlation) | T1110→T1078 | Credential Access → Initial Access | Security 4625+4624 | ✅ |
| [T1589](T1589-username-enumeration.md) | Username enumeration (web form abuse) | T1589 | Reconnaissance | access_combined (BOTS v3) | ✅ |

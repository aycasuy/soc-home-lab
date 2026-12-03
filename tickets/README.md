# Incident Tickets

SOC L1 triage records — one per investigated alert. Each ticket documents the alert, the Splunk evidence behind the verdict, the triage decision (true/false positive, severity, escalate vs. close), and the recommended actions. Blank form in [`TEMPLATE.md`](TEMPLATE.md).

| Ticket | Alert | Verdict | Severity | Status |
|---|---|---|---|---|
| [INC-20261202-01](INC-20261202-01-brute-force.md) | RDP brute force (T1110) | True Positive | Medium-High | Closed |
| [INC-20261202-02](INC-20261202-02-successful-brute-force.md) | Successful RDP brute force (T1110→T1078) | True Positive | Critical | Escalated |
| [INC-BOTSV3-01](INC-BOTSV3-01-username-enum.md) | Username enumeration — Frothly forum, T1589 (BOTS v3 hunt) | True Positive | Medium | Closed |

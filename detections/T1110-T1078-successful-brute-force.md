# T1110 → T1078 — Successful Brute Force (Confirmed Compromise)

| | |
|---|---|
| **MITRE ATT&CK** | [T1110](https://attack.mitre.org/techniques/T1110/) Brute Force → [T1078](https://attack.mitre.org/techniques/T1078/) Valid Accounts |
| **Tactic** | Credential Access → Initial Access / Persistence |
| **Data source** | Windows Security log, **4625** (failed) + **4624** (success) |
| **Index** | `windows` |
| **Severity** | Critical |

## Why this rule matters

The T1110 rule alone tells you someone *tried* to brute force a host. It cannot tell you whether they **got in**. This correlation answers the only question that really matters during triage: **did the attack succeed?**

A single successful logon (4624) is normal. A burst of failures (4625) is a scan/attempt. But **both from the same source in the same short window** means a brute force that landed — a confirmed account compromise. That flips the incident from "monitor / block" to "contain now".

## Attack

Same RDP brute force as [T1110](T1110-brute-force.md), but this time one lab account (`test`) had a weak password (`Welcome1`) in the attacker's wordlist, so hydra found it:

```
[3389][rdp] host: 192.168.56.102   login: test   password: Welcome1
1 of 1 target successfully completed, 1 valid password found
```

(The weak victim account is created only for the exercise — `scripts/faz2-kurban-hesap-ac.ps1` — and removed afterwards with `faz2-kurban-hesap-sil.ps1`.)

## Detection

Pull **both** event codes, bucket per 5 minutes, and for each source IP count failures and successes separately. Fire when one source has many failures **and** at least one success.

```spl
index=windows (EventCode=4625 OR EventCode=4624)
| bin _time span=5m
| stats count(eval(EventCode=4625)) as fails
        count(eval(EventCode=4624)) as success
        values(eval(if(EventCode==4624,TargetUserName,null()))) as compromised_user
        by _time IpAddress
| where fails > 10 AND success > 0
| eval severity="Critical", mitre="T1110->T1078"
| table _time IpAddress fails success compromised_user severity mitre
```

- `count(eval(EventCode=4625))` — counts only the failures inside a mixed result set.
- `where fails > 10 AND success > 0` — the correlation: many failures **and** a success from the same IP.
- `compromised_user` — surfaces exactly which account fell.

## Result

| _time | IpAddress | fails | success | compromised_user | verdict |
|---|---|---|---|---|---|
| 19:50 | 192.168.56.103 | 47 | 1 | test | **compromise** |

The earlier **failed** brute force (48 fails, 0 success) did **not** match — `success > 0` filtered it out. The rule cleanly separates a successful breach from a repelled attempt.

## Triage notes

- **Critical, escalate to L2/L3 immediately.** This is a confirmed compromise, not an attempt.
- **Incident response order (NIST 800-61):**
  1. **Contain:** disable the compromised account, isolate the host from the network.
  2. **Eradicate:** reset the password, block the source IP, close the exposed service (RDP).
  3. **Hunt post-compromise activity:** what did the account do *after* the 4624? Look for process creation (4688), new accounts (4720), persistence, and lateral movement from that session — the logon is only the entry point.
- **False positive if:** a legitimate user fat-fingers their password several times and then logs in successfully from the same host. Tune with a higher failure threshold and by excluding interactive logons (LogonType 2) from trusted source IPs.

## Related

- [T1110 — Brute Force](T1110-brute-force.md) (the attempt)
- Incident ticket: [`tickets/INC-20261202-02-successful-brute-force.md`](../tickets/INC-20261202-02-successful-brute-force.md)

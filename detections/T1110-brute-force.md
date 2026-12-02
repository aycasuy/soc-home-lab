# T1110 — Brute Force (RDP Failed Logons)

| | |
|---|---|
| **MITRE ATT&CK** | [T1110](https://attack.mitre.org/techniques/T1110/) — Brute Force |
| **Tactic** | Credential Access |
| **Data source** | Windows Security log, EventCode **4625** (failed logon) |
| **Index** | `windows` |
| **Severity** | High |

## Attack

RDP (3389) is the most commonly brute-forced service exposed by real organizations, so the lab deliberately exposes it as a realistic attack surface (`scripts/faz2-rdp-ac.ps1` enables Remote Desktop and opens the firewall; `faz2-rdp-kapat.ps1` reverts it afterwards).

From the attacker VM (192.168.56.103), `hydra` tries a small username list against a password list over RDP:

```bash
hydra -L users.txt -P passwords.txt -t 4 -V rdp://192.168.56.102
```

- 6 usernames × 8 passwords = **48 attempts**, completed in ~12 seconds.
- `0 valid password found` — every attempt fails, which is exactly the signal we want to detect.

## What lands in Splunk

Unlike the port scan (T1046), no extra Windows auditing is needed: failed-logon auditing is already on, so every RDP auth failure writes EventCode **4625**.

```spl
index=windows EventCode=4625 earliest=-20m
| stats count as fails values(LogonType) as logon_types dc(TargetUserName) as distinct_users by IpAddress
```

| IpAddress | fails | logon_types | distinct_users |
|---|---|---|---|
| 192.168.56.103 | 48 | 3 | 6 |

48 failures from one source, LogonType 3 (network), 6 distinct usernames — the hydra run reproduced exactly.

## Detection

A brute force = **one source → many failed logons in a short window**, usually across several usernames. Bucketing 4625 per minute and counting failures (and distinct users) per source IP separates an attacker from a user who simply mistyped a password a couple of times.

```spl
index=windows EventCode=4625
| bin _time span=1m
| stats count as fail_count dc(TargetUserName) as distinct_users values(TargetUserName) as users
        by _time IpAddress
| where fail_count > 10
| eval severity="High", mitre="T1110"
| table _time IpAddress fail_count distinct_users users severity mitre
```

## Result

| _time | IpAddress | fail_count | distinct_users | verdict |
|---|---|---|---|---|
| 19:16 | 192.168.56.103 | 48 | 6 | **brute force** |

No other source crossed the threshold in the window — no false positives in this quiet lab.

## Triage notes

- **True positive if:** one source produces many failed logons in seconds, especially against multiple usernames (spray) or one username with many passwords (classic brute force), and the source is not an expected service account or jump host.
- **Escalate (L2) immediately if:** the burst of 4625 is **followed by a 4624 (successful logon) from the same IP/user** — that means a password was guessed. See the planned 4625→4624 correlation rule.
- **False positive if:** a misconfigured service/app with stale credentials, a user locked out after a password change, or a scanner/monitoring account. Build an allow-list of known service accounts and their source hosts.
- **Tuning:** `> 10` fails/min suits this lab. A busy environment needs per-user/per-source baselining and should also watch LogonType (3 = network/RDP-NLA, 10 = RemoteInteractive) and SubStatus codes (0xC0000064 user not found, 0xC000006A bad password, 0xC0000234 locked out).

## Key Event IDs to know (interview)

| Event | Meaning |
|---|---|
| 4625 | Failed logon (this detection) |
| 4624 | Successful logon — correlate after 4625 to spot a successful guess |
| 4740 | Account locked out — brute force often trips lockout policy |
| 4672 | Special privileges assigned — admin logon |

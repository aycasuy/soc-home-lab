# T1589 — Username Enumeration (Web Form Abuse)

| | |
|---|---|
| **MITRE ATT&CK** | [T1589](https://attack.mitre.org/techniques/T1589/) — Gather Victim Identity Information |
| **Tactic** | Reconnaissance |
| **Data source** | Web access log, `access_combined` |
| **Index** | `botsv3` (Splunk BOTS v3 dataset) |
| **Severity** | Medium |

> **Hunt-derived.** This rule was written from a threat hunt on the Splunk BOTS v3 dataset (see ticket [`INC-BOTSV3-01`](../tickets/INC-BOTSV3-01-username-enum.md)), not a self-simulated lab attack. The pattern generalizes to any app that exposes a "is this username/email available?" check.

## Attack

An attacker abuses a registration form's AJAX "is this username available?" endpoint to confirm which accounts exist. MyBB exposes this at `xmlhttp.php?action=username_availability`; the server answers differently for a taken name vs a free one, so repeated calls let the attacker build a list of **valid usernames**. This is reconnaissance that typically precedes a targeted brute force ([T1110](https://attack.mitre.org/techniques/T1110/)).

In BOTS v3, `172.16.0.149` (User-Agent "Mozilla", disguised as a normal browser) was the forum's top talker — **2818 requests**. Of 60 POSTs, **38** hit `username_availability`: a clear enumeration burst.

## What lands in Splunk

No special auditing is needed — the web server's access log (`access_combined`) records each request with `clientip`, `method`, `uri`, `status`.

```spl
index=botsv3 sourcetype=access_combined uri="*username_availability*"
| stats count by clientip
```

| clientip | count |
|---|---|
| 172.16.0.149 | 38 |

One source, 38 availability checks — no legitimate registrant behaves this way.

## Detection

Enumeration = **one source → many availability checks in a short window**. The malicious burst defines the window: all 38 checks landed inside the **13:00 UTC hour**, so a 1-hour bucket with a per-source threshold separates an attacker from a normal registrant (who triggers the check 1–3 times).

```spl
index=botsv3 sourcetype=access_combined uri="*username_availability*"
| bin _time span=1h
| stats count as checks by _time clientip
| where checks > 10
| eval severity="Medium", mitre="T1589", technique="Username Enumeration"
| table _time clientip checks severity mitre technique
```

## Result

| _time | clientip | checks | verdict |
|---|---|---|---|
| 2018-08-20 13:00 | 172.16.0.149 | 38 | **username enumeration** |

## Tuning lesson — match the window to the attack's tempo

The [T1110 brute force](T1110-brute-force.md) rule used a **1-minute** window because hydra fired 48 attempts in seconds. This enumeration was **bursty but slower** — 38 checks spread across an hour — so a 1-minute rule would **never fire**. Always measure the malicious action's own tempo first, then size the window. Attackers deliberately slow down ("low and slow") to slip under tight windows.

## Triage notes

- **True positive if:** one source calls the availability / registration-check endpoint far more than a human would, especially with a generic or automated User-Agent.
- **Escalate (new, higher-severity ticket) if:** enumeration is followed by many login POSTs (`member.php`) or a **successful login** from the same IP — it has turned into brute force / compromise.
- **False positive if:** a load test, a legitimate integration, or a shared NAT egress IP with many real registrants. Baseline normal per-IP check volume before tightening.
- **Note — `200` is not success.** The availability endpoint returns HTTP 200 whether the name is taken or free; a wall of 200s here means "the server answered", not "the attacker got in." Judge intent by *volume and endpoint*, not status code.

## Prevention (hand off to app team)

1. **Rate-limit** the endpoint (38 consecutive calls should never be allowed).
2. **Remove the information leak** — return a generic response / require CAPTCHA so availability can't be probed.
3. **Block** the offending source IP at the WAF.

## Key fields to know (interview)

| Field (`access_combined`) | Meaning |
|---|---|
| `clientip` | source IP of the request |
| `method` | GET / POST (brute force skews POST; this recon skewed GET + a POST burst) |
| `uri` | path + query string — the `action=` parameter lives here |
| `status` | HTTP response code — **200 ≠ "attacker succeeded"** |
| `useragent` | client string; "Mozilla"-only or tool names (curl/python/nikto) are tells |

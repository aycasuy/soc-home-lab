# T1046 — Network Service Discovery (Port Scan)

| | |
|---|---|
| **MITRE ATT&CK** | [T1046](https://attack.mitre.org/techniques/T1046/) — Network Service Discovery |
| **Tactic** | Discovery |
| **Data source** | Windows Security log, EventCode **5152** (Filtering Platform packet drop) |
| **Index** | `windows` |
| **Severity** | High |

## Attack

From the attacker VM (192.168.56.103), a TCP connect scan of the top 500 ports against the Windows endpoint (192.168.56.102):

```bash
nmap -sT -Pn --top-ports 500 -T4 192.168.56.102
```

The Windows firewall silently drops all inbound probes (default deny), so nmap reports every port as `filtered`.

## Visibility gap (important)

On the **first** run, the scan produced **zero** events in Splunk. Windows drops the packets silently and, by default, does **not** audit dropped packets. Sysmon EventID 3 only logs connections *initiated by host processes*, not inbound scan probes.

Fix: enable the **Filtering Platform Packet Drop** audit subcategory, which writes EventCode 5152 for every dropped packet:

```powershell
auditpol /set /subcategory:"{0CCE9225-69AE-11D9-BED3-505054503030}" /failure:enable
```

(This can be noisy; it is turned off again after testing. See `scripts/faz2-wfp-ac.ps1` / `faz2-wfp-kapat.ps1`.)

## Detection

A port scan = **one source address → many distinct destination ports in a short window**. Grouping 5152 drops per minute and counting distinct ports separates the scanner from normal traffic cleanly.

```spl
index=windows EventCode=5152
| bin _time span=1m
| stats dc(DestPort) as scanned_ports count as total_attempts values(DestPort) as ports
        by _time SourceAddress
| where scanned_ports > 100
| eval severity="High", mitre="T1046"
| table _time SourceAddress scanned_ports total_attempts severity mitre
```

## Result

| _time | SourceAddress | scanned_ports | total_attempts | verdict |
|---|---|---|---|---|
| 17:45 | 192.168.56.103 | 150 | 290 | **scan** |
| 17:46 | 192.168.56.103 | 360 | 710 | **scan** |

Baseline in the same window: host `192.168.56.1` hit 1 port, a Microsoft telemetry IP hit 1 port — neither crosses the threshold. No false positives.

## Triage notes

- **True positive if:** one internal/external source touches many distinct ports in seconds, especially sequential or top-ports patterns.
- **False positive if:** vulnerability scanners (Nessus/Qualys), monitoring tools, or load balancers health-checking many ports. Maintain an allow-list of known scanners.
- **Escalate (L2) if:** the scan comes from an internal host that should not be scanning (possible compromised host / lateral discovery), or is immediately followed by connection attempts to the open ports found.
- **Tuning:** threshold `> 100` distinct ports/min suits this quiet lab; a busy server needs a higher threshold or per-source baselining.

## Limitation

Host-based scan detection depends on firewall drop logging being enabled, which is costly on busy hosts. Network-level detection (Suricata, **Phase 5**) is the more scalable place to catch scans.

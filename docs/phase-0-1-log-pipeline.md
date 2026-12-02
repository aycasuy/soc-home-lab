# Phase 0–1: Building the Log Pipeline

**Goal:** Get security-relevant telemetry from a Windows 11 endpoint into Splunk, parsed into searchable fields, so later phases can focus on detection and triage.

**Result:** 7 Windows event log channels flow from the endpoint to Splunk in near real time. Fields such as `EventCode`, `Image`, `CommandLine`, `ParentImage`, `TargetUserName` and `LogonType` are extracted at search time.

---

## 1. Lab network

| Host | Network | IP |
|---|---|---|
| Host PC | Host-only adapter | 192.168.56.1 |
| SOC-SPLUNK (Ubuntu 24.04) | NAT (internet) + Host-only (static) | 192.168.56.10 |
| SOC-ENDPOINT-W11 (Windows 11 25H2) | Host-only (DHCP) + NAT (internet) | 192.168.56.102 |

The endpoint was originally on a separate NAT Network and could not reach Splunk. Its first adapter was moved to the host-only network (after taking a snapshot), which put both VMs on the same L2 segment while keeping internet access through a second NAT adapter.

Key-based SSH (`ed25519`) was set up from the host to the Splunk VM so administration does not require password logins.

## 2. Splunk server

| Task | How |
|---|---|
| Disk space | The Ubuntu installer only allocated 24 GB of a 48 GB disk to the root LV. `lvextend -l +100%FREE -r` grew it online (6.5 GB → 30 GB free). Splunk stops indexing below 5 GB free by default. |
| Indexes | `windows`, `sysmon`, `linux` with size caps, defined in a dedicated app (`splunk/soc_lab_base`) rather than `system/local`, so the whole config is portable. |
| Receiving | `[splunktcp://9997]` |
| Service | `splunk enable boot-start -systemd-managed 1 -user splunk` — runs as an unprivileged `splunk` user under systemd. |
| Firewall | UFW rules allow 8000/8089/9997 only from the lab subnet. |

## 3. Windows endpoint

### Audit policy
Default Windows logging misses most of what a SOC needs. The setup script enables 15 advanced audit subcategories **by GUID** (so it works on any OS language), including:

- Logon / Logoff / Special Logon / Account Lockout / Credential Validation → 4624, 4625, 4634, 4672, 4740, 4776
- Process Creation **with command line** → 4688
- User Account / Security Group Management → 4720, 4726, 4732
- Other Object Access (scheduled tasks) → 4698
- Security System Extension (service install) → 4697
- Audit Policy Change → 4719

Also enabled: **PowerShell Script Block Logging** (4104) and larger log sizes (Security 256 MB).

### Sysmon
Configured with the SwiftOnSecurity config. Main event IDs used later: 1 (process), 3 (network), 11 (file create), 13 (registry), 22 (DNS).

### Universal Forwarder
UF 10.4.1 with `renderXml = true` for 7 channels: Security, System, Application, PowerShell/Operational, Windows PowerShell, Defender/Operational → `index=windows`; Sysmon/Operational → `index=sysmon`. See [`splunk/uf_soc_lab_inputs`](../splunk/uf_soc_lab_inputs/local/inputs.conf).

## 4. Field extraction without the Windows add-on

Instead of installing Splunk_TA_windows, I wrote minimal search-time extractions ([props.conf](../splunk/soc_lab_base/local/props.conf), [transforms.conf](../splunk/soc_lab_base/local/transforms.conf)):

```ini
# transforms.conf — every <Data Name='X'>Y</Data> becomes field X=Y
[soclab_xml_data]
REGEX  = <Data Name=['"]([^'"]+)['"]>([^<]*)</Data>
FORMAT = $1::$2
MV_ADD = true
```

```ini
# props.conf — applied per sourcetype
[XmlWinEventLog:Microsoft-Windows-Sysmon/Operational]
KV_MODE = none
REPORT-soclab_xml = soclab_xml_data
EXTRACT-soclab_eventcode = <EventID(?:\s[^>]*)?>(?<EventCode>\d+)</EventID>
EXTRACT-soclab_computer  = <Computer>(?<Computer>[^<]+)</Computer>
```

Because these are **search-time** extractions, a mistake costs nothing: fix the config and existing events parse correctly on the next search. An index-time mistake would be baked into stored data.

## 5. Verification

```spl
index=sysmon EventCode=1 Image="*whoami.exe"
| table _time Computer User Image CommandLine ParentImage
```

| _time | Computer | User | Image | CommandLine | ParentImage |
|---|---|---|---|---|---|
| 2026-12-02 14:21:03 | soclab | soclab\socla | C:\Windows\System32\whoami.exe | "C:\WINDOWS\system32\whoami.exe" /all | …\powershell.exe |

Forwarder connection confirmed in `_internal` (`group=tcpin_connections`, fwdType `uf`, version 10.4.1, source 192.168.56.102).

---

## 6. Troubleshooting log

Real problems hit during the build, and how each was diagnosed.

| # | Symptom | Diagnosis | Fix |
|---|---|---|---|
| 1 | Splunk Web unreachable; ports 8000/8089/9997 closed | Splunk installed but not running; trial license expired after 60 days (search disabled) | Started service; switched license group to **Free** (500 MB/day). Developer license requested for scheduled alerts. |
| 2 | Splunk crash-looped under systemd (restart counter 20) | `journalctl -u Splunkd` → `Permission denied` on `etc/system/local/web.conf`. Splunk had previously been run as **root**, leaving 944 root-owned files the `splunk` user could not read. | `chown -R splunk:splunk /opt/splunk` → 0 root-owned files, stable start. |
| 3 | "Restart Splunk" button in Splunk Web did nothing | Process start time unchanged (`ps -o lstart`). Under systemd-managed mode, splunkd cannot restart its own unit without a polkit rule. | Restart via `sudo systemctl restart Splunkd`. |
| 4 | Sysmon install failed with exit code **1242** (`ERROR_SERVICE_ALREADY_REGISTERED`) | Windows 11 25H2 ships a **built-in Sysmon** optional feature that was already enabled (service name `Sysmon`, not `Sysmon64`). | Script now detects any Sysmon service/driver/feature and updates the existing instance's config instead of installing a second one. |
| 5 | Events arrived but `EventCode=1` returned nothing | Extractions were bound to `source::XmlWinEventLog:*`, but the UF sets `source=WinEventLog:<channel>` and `sourcetype=XmlWinEventLog:<channel>`. | Rebound extractions to each sourcetype. Search-time, so all existing events parsed immediately. |
| 6 | ~3,000 classic-format events in `index=main` | A UF left from an earlier attempt had default inputs. | Lab app inputs override them; flow to `main` stopped after reconfiguration. |

## Takeaways

- **No logs, no detection.** Most of the value came from enabling the right audit categories, not from the SIEM itself.
- **Know your metadata.** `index`, `host`, `source`, `sourcetype` decide where data lands and how it is parsed. Bug #5 was purely a metadata mismatch.
- **Read the logs before guessing.** Every issue above was solved from `journalctl`, process start times, exit codes, or `_internal`.
- **Least privilege.** Splunk runs as a non-root service account, management ports are limited to the lab subnet, and SSH uses keys.

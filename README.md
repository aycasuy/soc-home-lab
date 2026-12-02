# SOC Home Lab — Splunk · Sysmon · Windows 11

A hands-on Security Operations Center lab built on VirtualBox to practice the day-to-day work of a **SOC L1 analyst**: collecting endpoint telemetry, writing SIEM detections, triaging alerts, and documenting incidents.

> Everything here was built and debugged by hand. Each phase has a write-up explaining **what** was done, **why**, and **what broke along the way**.

## Architecture

```mermaid
flowchart LR
    subgraph HOST["Host: Windows 11 + VirtualBox"]
        direction LR
        subgraph NET["Host-only network 192.168.56.0/24"]
            W11["SOC-ENDPOINT-W11<br/>192.168.56.102<br/>Windows 11 25H2<br/>Sysmon + Audit Policy<br/>Splunk Universal Forwarder"]
            SPL["SOC-SPLUNK<br/>192.168.56.10<br/>Ubuntu 24.04<br/>Splunk Enterprise 10.4.1"]
            ATK["Attacker<br/>Ubuntu<br/>(Phase 2)"]
        end
    end
    W11 -- "TCP 9997<br/>XmlWinEventLog" --> SPL
    ATK -. "simulated attacks" .-> W11
    ANALYST(["Analyst<br/>Splunk Web :8000<br/>SPL searches"]) --> SPL
```

| Component | Role |
|---|---|
| **Splunk Enterprise 10.4.1** (Ubuntu 24.04) | Indexer + search head. Indexes: `windows`, `sysmon`, `linux` |
| **Windows 11 25H2** endpoint | Built-in Sysmon (SwiftOnSecurity config), advanced audit policy, PowerShell Script Block Logging |
| **Splunk Universal Forwarder 10.4.1** | Ships 7 event log channels as XML to Splunk on TCP 9997 |
| **Custom field extraction** | `props.conf` / `transforms.conf` parsing Windows XML events without Splunk_TA_windows |

## Progress

| Phase | Topic | Status |
|---|---|---|
| 0 | Lab network & access | ✅ Done — [write-up](docs/phase-0-1-log-pipeline.md) |
| 1 | Log pipeline: Sysmon + Windows logs → Splunk | ✅ Done — [write-up](docs/phase-0-1-log-pipeline.md) |
| 2 | Attack simulation + detection rules (MITRE ATT&CK) | 🔄 In progress |
| 3 | Alert triage, tickets, escalation, playbooks | ⏳ |
| 4 | Threat intelligence enrichment (VirusTotal, AbuseIPDB, OTX) | ⏳ |
| 5 | Network analysis (Wireshark) + IDS (Suricata) | ⏳ |
| 6 | Dashboards & daily/weekly SOC reports | ⏳ |
| 7 | Microsoft Sentinel / KQL | ⏳ |

## Repository layout

```
docs/                       Write-ups for each phase
scripts/                    Setup scripts (Bash for Splunk VM, PowerShell for Windows)
  faz1-splunk-setup.sh        Disk resize, indexes, receiving port, systemd boot-start
  faz1-splunk-fix-perms.sh    Fix root-owned files after switching to a non-root service user
  faz1-windows-setup.ps1      Audit policy, Script Block Logging, Sysmon, Universal Forwarder
  install-ssh-key.ps1         Key-based SSH from host to Splunk VM
splunk/
  soc_lab_base/               Splunk app: indexes, receiving input, XML field extractions
  uf_soc_lab_inputs/          Universal Forwarder inputs.conf for the Windows endpoint
detections/                 SPL detection rules mapped to MITRE ATT&CK (Phase 2)
```

Script comments and console output are in Turkish; write-ups are in English.

## Quick searches

```spl
index=sysmon EventCode=1
| table _time Computer User Image CommandLine ParentImage

index=windows EventCode=4624
| stats count by TargetUserName LogonType IpAddress

index=windows EventCode=4104
| table _time Computer ScriptBlockText
```

## Skills practiced

`Splunk` · `SPL` · `Sysmon` · `Windows Event Logs` · `Universal Forwarder` · `props/transforms` · `Linux administration (systemd, LVM, permissions)` · `VirtualBox networking` · `PowerShell` · `Bash` · `Troubleshooting`

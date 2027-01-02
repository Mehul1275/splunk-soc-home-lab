# Splunk SOC Home Lab

A home SOC environment where I simulate attacks from a Kali machine and detect them in Splunk using Sysmon and Windows event logs. Built to practice the daily work of a Tier-1 SOC analyst: log ingestion, detection, investigation and reporting.

## Goals
- Build a working SIEM pipeline from scratch
- Generate real attack telemetry and detect it
- Write SPL detection queries mapped to MITRE ATT&CK
- Document investigations like a real incident report

## Architecture
Full diagram and VM specs: [architecture/lab-architecture.md](architecture/lab-architecture.md)

| VM | OS | Role | IP |
|---|---|---|---|
| Splunk Server | Ubuntu Server (CLI) | Splunk Enterprise (SIEM) | 192.168.56.103 |
| Victim | Windows 10 | Sysmon + Splunk Universal Forwarder | 192.168.56.102 |
| Attacker | Kali Linux | Attack simulation | 192.168.56.101 |

- **Hypervisor:** VirtualBox
- **Network:** Host-Only (isolated, no attacks leave the lab)

## Data Flow
```
Windows Victim (Sysmon + Event Logs)
        → Splunk Universal Forwarder
        → Splunk Enterprise (index: win_logs)
        → Search, Alerts, Dashboards
```

## Log Sources
- Windows Security Event Log (audit policies enabled)
- Sysmon (process creation, network connections, etc.)

## Setup Guides
1. [Splunk server install]
2. [Windows victim: Sysmon + Forwarder]
3. [Kali attacker + Host-Only network]

## Attack Simulations and Detections
| # | Attack | MITRE ID | Detection | Status |
|---|---|---|---|---|
| 1 | RDP brute force | T1110 | [link](detections/01-rdp-bruteforce.spl.md) | Done |
| 2 | Malicious local account creation | T1136.001 | [link](detections/02-malicious-account-creation.spl.md) | Done |
| 3 | Nmap port scan | T1046 | [link](detections/03-nmap-portscan.spl.md) | Done |
| 4 | Account lockout (brute force vs. policy) | T1110 | [link](detections/04-account-lockout.spl.md) | Done |
| 5 | Scheduled task persistence | T1053.005 | [link](detections/05-scheduled-task-persistence.spl.md) | Done |
| 6 | Credential dumping (Mimikatz) | T1003.001 | [link](detections/06-credential-dumping-mimikatz.spl.md) | Done |
| 7 | System & network discovery | T1082/T1016/T1033/T1087 | [link](detections/07-system-network-discovery.spl.md) | Done |

## Screenshots
| | |
|---|---|
| ![Splunk log sources](screenshots/splunk-sourcetype.png) | ![Sysmon events](screenshots/sysmon-event-in-splunk.png) |
| ![Splunk home](screenshots/splunk-home-page.png) | ![Index win logs](screenshots/splunk-index-win-logs.png) |
| ![Ubuntu Splunk server](screenshots/ubuntu-splunk-server.png) | ![Virtualbox](screenshots/01-virtualbox-vms.png) |

## Repo Structure
- `architecture/` – diagrams and IP plan
- `setup/` – step-by-step build guides
- `attacks/` – attack simulations
- `detections/` – SPL queries and alerts
- `dashboards/` – Splunk dashboards
- `reports/` – incident write-ups

## Progress
- [x] Splunk Enterprise on Ubuntu
- [x] Windows victim with Sysmon, audit policies and forwarder
- [x] Kali attacker VM
- [x] Host-Only network
- [ ] Attack simulations
- [ ] Detection rules and alerts
- [ ] Dashboards
- [ ] Incident reports


## Disclaimer
This lab runs in an isolated virtual network for educational purposes only. Do not use these techniques on systems you don't own or have permission to test.

## Author
**Mehul Chavda** – MCA Cybersecurity student | Aspiring SOC Analyst
[LinkedIn](https://www.linkedin.com/in/mehul-chavda-130071297/) · [GitHub](https://github.com/Mehul1275)
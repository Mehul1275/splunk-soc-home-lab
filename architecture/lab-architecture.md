# Lab Architecture

## Network Diagram

```mermaid
flowchart LR
    subgraph HOST["Host Laptop (Windows) - VirtualBox"]
        direction LR
        subgraph NET["Host-Only Network 192.168.56.0/24 (isolated)"]
            direction LR
            KALI["Kali Linux<br/>Attacker<br/>192.168.56.101"]
            WIN["Windows 10 Victim<br/>Sysmon + Universal Forwarder<br/>192.168.56.102"]
            SPLUNK["Ubuntu Server<br/>Splunk Enterprise (SIEM)<br/>192.168.56.103"]
        end
    end

    KALI -- "Attacks (scan, brute force, PowerShell)" --> WIN
    WIN -- "Logs via Universal Forwarder (TCP 9997)" --> SPLUNK
    ANALYST["Analyst Browser (host)<br/>http://192.168.56.103:8000"] -- "Search, Alerts, Dashboards" --> SPLUNK
```

## VM Specifications

| VM | OS | RAM | Disk | Role | IP |
|---|---|---|---|---|---|
| Splunk Server | Ubuntu Server (CLI) | 2 GB | 30 GB | Splunk Enterprise 10.6.2.5 (SIEM) | 192.168.56.103 |
| Victim | Windows 10 (64-bit) | 2 GB | 40 GB | Sysmon, Windows Security logs, Universal Forwarder | 192.168.56.102 |
| Attacker | Kali Linux | 1 GB | 51 GB | Attack simulation | 192.168.56.101 |

## Network Design

- **Hypervisor:** Oracle VirtualBox
- **Network type:** Host-Only adapter (isolated, attacks never leave the laptop)
- **Subnet:** 192.168.56.0/24
- **Snapshots:** Kali (`Snapshot 1`) and Windows victim (`before-attack`) for quick rollback after attacks

## Ports Used

| Port | Protocol | Purpose |
|---|---|---|
| 8000 | TCP | Splunk Web UI |
| 8089 | TCP | Splunk management |
| 9997 | TCP | Forwarder to Splunk log receiving |

## Data Flow

1. **Windows victim** generates Security events and Sysmon events.
2. **Splunk Universal Forwarder** reads them and sends them to the Splunk server.
3. **Splunk Enterprise** indexes them into `win_logs`.
4. **Analyst** searches, builds alerts and dashboards from the browser.

## Attack to Detection Path

```mermaid
flowchart LR
    A["Kali: attack"] --> B["Windows: Sysmon + Security events"]
    B --> C["Universal Forwarder"]
    C --> D["Splunk: index win_logs"]
    D --> E["SPL detection / alert"]
    E --> F["Incident report"]
```
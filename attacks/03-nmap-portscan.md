# Attack 03 - Nmap Port Scan

## MITRE ATT&CK
- **T1046 - Network Service Discovery**

## Objective
Simulate an attacker performing reconnaissance against the victim to discover open ports and running services before further exploitation.

## Target
- Windows 10 victim: `192.168.56.102`

## Commands

Basic scan (top 1000 ports):
```bash
nmap 192.168.56.102
```

Full scan, no ping, SYN scan, all 65535 ports:
```bash
nmap -Pn -sS -p- 192.168.56.102
```

## Result

Basic scan (4.91 seconds):
```
PORT     STATE SERVICE
135/tcp  open  msrpc
139/tcp  open  netbios-ssn
445/tcp  open  microsoft-ds
3389/tcp open  ms-wbt-server
```

Full scan (104.89 seconds) found two additional open ports not shown by the default scan:
```
135/tcp   open  msrpc
139/tcp   open  netbios-ssn
445/tcp   open  microsoft-ds
3389/tcp  open  ms-wbt-server
7680/tcp  open  pando-pub
49668/tcp open  unknown
```

![Nmap scan from Kali](../screenshots/nmap_scan_kali.png)

## Notes
- The default Nmap scan only checks the 1000 most common ports, so a full `-p-` scan is needed to catch everything.
- `-Pn` skips host discovery (ping), which is useful since Windows Firewall can block ICMP and cause Nmap to mark the host as down.
- This scan generates no Windows Security events by itself — Windows does not log inbound connection attempts to Security by default. Detection instead comes from the **Windows Firewall log**, which records every allowed/blocked connection.

## Next
Detection: [detections/03-nmap-portscan.spl.md](../detections/03-nmap-portscan.spl.md)
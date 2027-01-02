# Attack 07 - System & Network Discovery

## MITRE ATT&CK
- **T1082 - System Information Discovery**
- **T1016 - System Network Configuration Discovery**
- **T1033 - System Owner/User Discovery**
- **T1087 - Account Discovery** (local)

## Objective
Simulate an attacker, after landing on the victim, running standard Windows discovery commands to map the host, network and local accounts before deciding next steps. This normally happens early in a real intrusion, right after initial access.

## Target
- Windows 10 victim, `deadpool` session

## Commands

```powershell
systeminfo
whoami /all
ipconfig /all
net view
net user
net localgroup
```

## Result

`systeminfo` revealed the full host profile: OS build, install date, time zone, domain (`WORKGROUP`), hotfixes, and notably **low available memory** (412 MB of 2,048 MB) - useful recon for an attacker judging host stability.

`whoami /all` and `ipconfig /all` confirmed the logged-in identity, privileges, and network config (IP `192.168.56.102`, DHCP lease details).

`net view` failed (`System error 6118`) since there's no domain/workgroup server to browse - expected in an isolated lab.

`net user` and `net localgroup` enumerated local accounts (`Administrator`, `deadpool`, `Guest`, `WDAGUtilityAccount`, `DefaultAccount`) and every local group on the host.

![System and user discovery](../screenshots/window_discovery_systeminfo.png)
![Network and account discovery](../screenshots/window_discovery_netcommand.png)

## Notes
- None of these commands require elevated privileges - any logged-in user can run all six, which is exactly why discovery is so common early in an attack chain and so hard to prevent outright.
- `net view` failing is itself informative to a real attacker (no visible domain/workgroup peers), so even "failed" recon commands carry signal.

## Next
Detection: [detections/07-system-network-discovery.spl.md](../detections/07-system-network-discovery.spl.md)
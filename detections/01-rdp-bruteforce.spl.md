# Detection 01 - RDP Brute Force (EventCode 4624/4625)

## Maps to
[attacks/01-rdp-bruteforce.md](../attacks/01-rdp-bruteforce.md) — MITRE T1110

## Data source
Windows Security Event Log (`WinEventLog:Security`), ingested into index `win_logs`.

- **4625** = failed logon
- **4624** = successful logon

## SPL Query - Event Timeline

```spl
index=win_logs source="WinEventLog:Security" (EventCode=4624 OR EventCode=4625) Account_Name=labuser
| sort _time
| table _time, Account_Name, EventCode, Source_Network_Address
```

## Result

16 events returned, showing repeated `4625` failures from `192.168.56.101` (the Kali attacker) immediately followed by a `4624` success once the correct password was tried.

![RDP brute force detection](../screenshots/brute-force-splunk-detect.png)

## Why this matters
A burst of `4625` events from the same source IP in a short time window, followed by a `4624`, is a classic brute-force-then-success pattern. In a real SOC this would trigger an alert.

## Detection logic (threshold query)

```spl
index=win_logs source="WinEventLog:Security" EventCode=4625
| stats count by Account_Name, Source_Network_Address
| where count >= 3
```

Result: 4 accounts crossed the threshold, including `labuser` with 6 failed logons from `192.168.56.101` (the Kali attacker). This confirms the logic correctly isolates the attacking source.

![Brute force threshold detection](../screenshots/splunk-bruteforce.png)

## Status
Working detection query, including a threshold-based version. Not yet converted into a saved Splunk alert.
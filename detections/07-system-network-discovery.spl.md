# Detection 07 - System & Network Discovery (EventCode 4688)

## Maps to
[attacks/07-system-network-discovery.md](../attacks/07-system-network-discovery.md) — MITRE T1082 / T1016 / T1033 / T1087

## Data source
Windows Security Event Log (`WinEventLog:Security`), ingested into index `win_logs`. Requires **"Audit Process Creation"** + command-line auditing enabled.

- **4688** = a new process has been created

## SPL Query - Discovery Tool Usage

```spl
index=win_logs source="WinEventLog:Security" EventCode=4688 (New_Process_Name="*systeminfo*" OR New_Process_Name="*whoami*" OR New_Process_Name="*ipconfig*" OR New_Process_Name="*net.exe*")
| table _time, New_Process_Name, Account_Name, Process_Command_Line
```

## Result

37 matching events total across the lab's history, including the full command-line arguments (`net.exe" localgroup`, `ipconfig.exe" /all`, etc.) from this scenario's run on 2027-01-02.

![Discovery tools detected](../screenshots/splunk_discovery_detect.png)

## SPL Query - Discovery Burst Detection

```spl
index=win_logs source="WinEventLog:Security" EventCode=4688 (New_Process_Name="*systeminfo*" OR New_Process_Name="*whoami*" OR New_Process_Name="*ipconfig*" OR New_Process_Name="*net.exe*" OR New_Process_Name="*nslookup*")
| bin _time span=2m
| stats dc(New_Process_Name) as unique_tools values(New_Process_Name) as tools by _time, Account_Name
| where unique_tools >= 3
```

## Result

`deadpool` ran **3 distinct discovery tools** (`ipconfig.exe`, `systeminfo.exe`, `whoami.exe`) within the same 2-minute window - a pattern distinct from normal, spaced-out admin usage of the same commands.

![Discovery burst detected](../screenshots/splunk_discovery_burst.png)

## Why this matters
Any single discovery command is usually harmless - IT staff run `ipconfig` and `whoami` all the time. What's suspicious is **several different discovery tools run in quick succession**, which matches automated or scripted reconnaissance rather than a human troubleshooting one specific issue. This is a low-severity, high-volume signal best used as context for an investigation rather than a standalone critical alert.

## Detection logic (for an alert, future work)

```spl
index=win_logs source="WinEventLog:Security" EventCode=4688 (New_Process_Name="*systeminfo*" OR New_Process_Name="*whoami*" OR New_Process_Name="*ipconfig*" OR New_Process_Name="*net.exe*" OR New_Process_Name="*nslookup*")
| bin _time span=2m
| stats dc(New_Process_Name) as unique_tools by _time, Account_Name
| where unique_tools >= 3
```
Same burst logic as above, set up as a low-priority alert to build a timeline of early-stage reconnaissance rather than trigger urgent response on its own. Not yet converted into a saved Splunk alert.

## Status
Working detection across individual tool matches and burst aggregation. Alert not yet created.
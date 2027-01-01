# Detection 06 - Credential Dumping via Mimikatz (EventCode 4688)

## Maps to
[attacks/06-credential-dumping-mimikatz.md](../attacks/06-credential-dumping-mimikatz.md) — MITRE T1003.001

## Data source
Windows Security Event Log (`WinEventLog:Security`), ingested into index `win_logs`.

- **4688** = a new process has been created

Requires **"Audit Process Creation"** enabled in local/group policy, and ideally command-line auditing enabled for full visibility.

## SPL Query

```spl
index=win_logs source="WinEventLog:Security" EventCode=4688 "mimikatz"
| table _time, New_Process_Name, Account_Name
```

## Result

2 events found, both showing `mimikatz.exe` executed from different paths (`C:\Tools\mimikatz\x64\` and `C:\Tools\x64\`) under the `deadpool` account - confirming the tool ran twice in this session.

![Mimikatz detection in Splunk](../screenshots/splunk_mimikatz_detect.png)

## Why this matters
Matching on the literal string `mimikatz` works for this lab, but real attackers rename the binary to avoid detection (`mimikatz.exe` → `svchost_update.exe`, etc). This query is a **starting point**, not a production-grade detection. Better real-world approaches layer in:
- **Known LSASS-access process behavior** (via Sysmon Event ID 10 - process access - looking for handles opened to `lsass.exe` with suspicious access rights), not just the filename
- **Known-bad hashes** of common credential-dumping tools
- Command-line auditing to catch renamed binaries still calling dumping functions

## Detection logic (for an alert, future work)

```spl
index=win_logs source="WinEventLog:Security" EventCode=4688
| search New_Process_Name="*mimikatz*" OR New_Process_Name="*procdump*" OR New_Process_Name="*sqldumper*"
| table _time, New_Process_Name, Account_Name, host
```
A small watchlist of known credential-dumping tool names as a starting alert, to be expanded with hash-based and LSASS-access-based detections once Sysmon is reliably flowing. Not yet converted into a saved Splunk alert.

## Status
Working detection query based on process name. Filename-based matching only - noted as a limitation above. Alert not yet created.
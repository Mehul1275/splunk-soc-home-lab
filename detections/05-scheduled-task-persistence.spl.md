# Detection 05 - Scheduled Task Persistence (EventCode 4698)

## Maps to
[attacks/05-scheduled-task-persistence.md](../attacks/05-scheduled-task-persistence.md) — MITRE T1053.005

## Data source
Windows Security Event Log (`WinEventLog:Security`), ingested into index `win_logs`.

- **4698** = a scheduled task was created

## SPL Query

```spl
index=win_logs source="WinEventLog:Security" EventCode=4698
| table _time, Task_Name, Subject_Account_Name
```

## Result

3 scheduled-task-creation events total, including `\WindowsUpdateCheck` - the task created in this scenario - alongside two legitimate Windows-created tasks (`\SystemSync`, `\Microsoft\Windows\WaaSMedic\MaintenanceWork`).

![Scheduled task detection](../screenshots/splunk_scheduled_task_detect.png)

## Why this matters
Not every `4698` event is malicious - Windows and installed software create scheduled tasks routinely. What should draw attention is:
- A task name that mimics a system process but isn't a known Windows task
- A task created by an unusual account, or running as SYSTEM when the creating user shouldn't normally need that
- A task pointing to an unexpected binary (`calc.exe`, a script, or a path outside `System32`)

In a real SOC, `4698` events are usually baselined against known-good task names so only new or unrecognized ones get flagged.

## Detection logic (for an alert, future work)

```spl
index=win_logs source="WinEventLog:Security" EventCode=4698
| search NOT (Task_Name="\\Microsoft\\*" OR Task_Name="\\SystemSync")
| table _time, Task_Name, Subject_Account_Name
```
Filters out known-legitimate Windows and lab-baseline tasks, surfacing anything new or unrecognized for review. Not yet converted into a saved Splunk alert.

## Status
Working detection query. Alert not yet created.
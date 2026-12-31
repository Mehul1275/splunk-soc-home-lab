# Attack 05 - Scheduled Task Persistence

## MITRE ATT&CK
- **T1053.005 - Scheduled Task/Job: Scheduled Task**

## Objective
Simulate an attacker establishing persistence by creating a scheduled task that runs automatically, surviving reboots and user logoff.

## Target
- Windows 10 victim

## Command

```powershell
schtasks /create /tn "WindowsUpdateCheck" /tr "C:\Windows\System32\calc.exe" /sc daily /st 09:00 /ru SYSTEM
```

This creates a task disguised with a legitimate-sounding name (`WindowsUpdateCheck`), running daily at 09:00 as **SYSTEM** - the highest privilege level on the host. `calc.exe` stands in for a malicious payload in this lab.

## Result

```
WARNING: The task name "WindowsUpdateCheck" already exists. Do you want to replace it (Y/N)? Y
SUCCESS: The scheduled task "WindowsUpdateCheck" has successfully been created.
```

Verified locally before checking Splunk:
```powershell
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4698} -MaxEvents 3
```
This confirmed 3 separate `4698` (scheduled task created) events generated on the host, going back several days.

![Scheduled task creation](../screenshots/window_scheduled_task_creation.png)

## Notes
- This technique is attractive to attackers because scheduled tasks persist across reboots and can run with SYSTEM privileges without needing a logged-in user.
- A task name like `WindowsUpdateCheck` is a common disguise tactic - it looks like a legitimate Windows process to a casual glance.
- This scenario was initially blocked: `4698` events generated correctly on the victim but weren't reaching Splunk. The root cause was the Splunk Universal Forwarder silently stalling its connection to the indexer after the lab sat idle - fixed with a forwarder service restart (see Lessons Learned in the main README).

## Next
Detection: [detections/05-scheduled-task-persistence.spl.md](../detections/05-scheduled-task-persistence.spl.md)
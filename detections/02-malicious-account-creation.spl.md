# Detection 02 - Malicious Local Account Creation (EventCode 4720/4732)

## Maps to
[attacks/02-malicious-account-creation.md](../attacks/02-malicious-account-creation.md) — MITRE T1136.001 / T1098

## Data source
Windows Security Event Log (`WinEventLog:Security`), ingested into index `win_logs`.

- **4720** = a user account was created
- **4732** = a member was added to a security-enabled local group

## SPL Query 1 - New Account Creation

```spl
index=win_logs source="WinEventLog:Security" EventCode=4720
| table _time, Account_Name, Subject_Account_Name
```

## Result

5 account-creation events total across the lab's history. The relevant one is the `backdoor` account, created under the `deadpool` session:

```
2026-12-22 06:16:40.120   Account_Name=backdoor   Subject_Account_Name=deadpool
```

![Backdoor creation detected](../screenshots/splunk-backdoor-detect.png)

## SPL Query 2 - Group Membership Changes

```spl
index=win_logs source="WinEventLog:Security" EventCode=4732
| table _time, Member_Name, Group_Name, Subject_Account_Name
```

## Result

11 group-membership-change events total. The relevant one shows a member added to **Administrators** at `2026-12-22 06:17:31`, right after the account creation above — matching the attack timeline.

![Group membership change detected](../screenshots/splunk-group-detect.png)

## SPL Query 3 - Correlated Timeline

```spl
index=win_logs source="WinEventLog:Security" (EventCode=4720 OR EventCode=4732)
| sort _time
| table _time, EventCode, Account_Name, Member_Name, Group_Name, Subject_Account_Name
```

16 events returned, placing the `backdoor` creation and its addition to **Administrators** in context with other account activity on the host, including the earlier `labuser` account created for the RDP brute force scenario.

![Full correlation view](../screenshots/splunk-full-correlation.png)

## Why this matters
A new local account immediately followed by that same account being added to a privileged group (Administrators) within a short time window is a strong indicator of **persistence** - an attacker securing long-term access after initial compromise. This pattern is rarely legitimate outside of planned IT provisioning.

## Detection logic (for an alert, future work)

```spl
index=win_logs source="WinEventLog:Security" (EventCode=4720 OR EventCode=4732)
| transaction Account_Name maxspan=5m
| where eventcount=2
```
Groups a 4720 and a 4732 for the same account within a 5-minute window, flagging accounts created and immediately escalated. Not yet converted into a saved Splunk alert.

## Status
Working detection queries across creation, group change and correlated timeline. Alert not yet created.
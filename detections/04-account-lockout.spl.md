# Detection 04 - Account Lockout (EventCode 4625/4740)

## Maps to
[attacks/04-account-lockout.md](../attacks/04-account-lockout.md) — MITRE T1110

## Data source
Windows Security Event Log (`WinEventLog:Security`), ingested into index `win_logs`.

- **4625** = failed logon
- **4740** = a user account was locked out

## SPL Query - Event Timeline

```spl
index=win_logs source="WinEventLog:Security" (EventCode=4625 OR EventCode=4740) Account_Name=locktest
| sort _time
| table _time, EventCode, Account_Name, Source_Network_Address
```

## Result

4 events: three `4625` failed-logon events for `locktest`, immediately followed by a single `4740` lockout event from the host itself (`DESKTOP-PNQHMQM$`), confirming Windows enforced the lockout policy right after the third failure.

![Lockout events](../screenshots/splunk_account_lockout1.png)

## SPL Query - Burst Detection

```spl
index=win_logs source="WinEventLog:Security" EventCode=4625
| bin _time span=10m
| stats count by Account_Name, _time
| where count >= 3
```

## Result

Both the `locktest` account and the anonymous `-` account show **3 failed logons within the same 10-minute bucket**, matching the lockout threshold exactly - confirming the detection logic catches the same burst that triggered the real Windows lockout.

![Lockout burst detection](../screenshots/splunk_account_lockout2.png)

## Why this matters
Seeing repeated `4625` events followed by a `4740` is strong confirmation that both the **attack** (brute-force attempts) and the **defense** (account lockout policy) worked as intended. In a SOC, a `4740` is a useful trigger by itself: it means a real control just fired and the account activity around it is worth reviewing, even though the attacker was blocked this time.

## Detection logic (for an alert, future work)

```spl
index=win_logs source="WinEventLog:Security" EventCode=4740
| table _time, Account_Name, host
```
A standalone alert on every `4740` event is simple and high-value: lockouts are infrequent enough in a normal environment that each one deserves a look. Not yet converted into a saved Splunk alert.

## Status
Working detection across the event timeline and burst-threshold logic. Alert not yet created.
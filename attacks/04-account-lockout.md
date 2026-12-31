# Attack 04 - Account Lockout via Repeated Failed Logons

## MITRE ATT&CK
- **T1110 - Brute Force** (same technique as Scenario 01, this time against an account with a lockout policy enabled)

## Objective
Show what happens when a brute-force-style attack hits an account protected by a Windows account lockout policy, and confirm the policy triggers as expected.

## Target
- Windows 10 victim, local account `locktest`

## Setup: Lockout Policy

```powershell
net accounts /lockoutthreshold:3
net accounts /lockoutduration:10
net accounts /lockoutwindow:10
net user locktest P@ssTest123 /add
```

This sets the account to lock after **3** failed attempts within a **10-minute** window, staying locked for **10 minutes**.

## Attack

```powershell
net use \\localhost\C$ /user:locktest wrongpassword1
net use \\localhost\C$ /user:locktest wrongpassword2
net use \\localhost\C$ /user:locktest wrongpassword3
```

## Result

The first two attempts failed normally:
```
System error 86 has occurred.
The specified network password is not correct.
```

The third attempt triggered the lockout policy:
```
System error 1909 has occurred.
The referenced account is currently locked out and may not be logged on to.
```

![Account lockout policy trigger](../screenshots/window_account_lockout.png)

## Notes
- This is the same brute-force technique as Scenario 01, but here the account has a lockout policy, so the attack is stopped automatically after 3 failures instead of succeeding.
- Note the different system errors: **86** = wrong password (account still open), **1909** = account locked out (further attempts rejected regardless of password).

## Next
Detection: [detections/04-account-lockout.spl.md](../detections/04-account-lockout.spl.md)
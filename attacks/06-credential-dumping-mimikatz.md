# Attack 06 - Credential Dumping via Mimikatz

## MITRE ATT&CK
- **T1003.001 - OS Credential Dumping: LSASS Memory**

## Objective
Simulate an attacker with local admin access using Mimikatz to dump credentials from LSASS memory, a common technique for harvesting passwords and hashes after initial compromise.

## Tools
- Mimikatz 2.2.0 x64 (oe.eo build)

## Target
- Windows 10 victim, logged-in session for `deadpool`

## Commands

```
privilege::debug
sekurlsa::logonpasswords
```

## Result

Mimikatz successfully dumped credentials for the active logon session:
```
User Name    : deadpool
Domain       : DESKTOP-PNQHMQM
NTLM         : 3bc6e149f2b2342bdc1d944c50589891
SHA1         : 1261b7e8bacffac8437243e57a28130d8b143722
```

`wdigest` and `kerberos` password fields returned `(null)` - modern Windows 10 disables plaintext credential caching by default, so only the hashed forms (NTLM/SHA1) were recoverable, not the cleartext password.

![Mimikatz credential dump](../screenshots/window_mimikatz.png)

## Notes
- `privilege::debug` elevates the current process to `SeDebugPrivilege`, required to read another process's (LSASS's) memory.
- An attacker with these hashes could attempt offline cracking or a **pass-the-hash** attack, reusing the NTLM hash directly without ever knowing the plaintext password.
- The fact that plaintext passwords were *not* recoverable here reflects a real Windows 10 protection (WDigest disabled by default since Windows 8.1/Server 2012 R2) - worth calling out as a positive control, not just a gap in the attack.

## Next
Detection: [detections/06-credential-dumping-mimikatz.spl.md](../detections/06-credential-dumping-mimikatz.spl.md)
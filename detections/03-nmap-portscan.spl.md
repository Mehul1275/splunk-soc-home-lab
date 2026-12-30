# Detection 03 - Nmap Port Scan (Windows Firewall log)

## Maps to
[attacks/03-nmap-portscan.md](../attacks/03-nmap-portscan.md) — MITRE T1046

## Data source

Windows Firewall logs connection attempts to `C:\Windows\System32\LogFiles\Firewall\pfirewall.log`, forwarded into index `win_logs` as `sourcetype=fw_log`.

Unlike Security Event Log sources, `fw_log` arrives as **raw space-separated text**, not pre-parsed fields, so detections need `eval`/`split`/`mvindex` to pull out the columns:

```
date time action protocol src-ip dst-ip src-port dst-port size ...
```

## Raw Events

```spl
index=win_logs sourcetype=fw_log
```

12 events over the scan window, each a `DROP` line showing the Kali attacker IP `192.168.56.101` hitting different destination ports on the victim in rapid succession.

![Raw firewall log events](../screenshots/splunk_nmap.png)

## SPL Query - Unique Ports per Source IP

```spl
index=win_logs sourcetype=fw_log "192.168.56.101"
| eval fields=split(_raw, " ")
| eval fw_action=mvindex(fields, 2)
| eval fw_src_ip=mvindex(fields, 4)
| eval fw_dst_port=mvindex(fields, 7)
| where fw_action="DROP" AND fw_src_ip="192.168.56.101"
| stats dc(fw_dst_port) as unique_ports values(fw_dst_port) as ports by fw_src_ip
```

## Result

`192.168.56.101` hit **6 unique destination ports** in the capture window, including high ephemeral ports (49664-49669) and port 5040 - a pattern with no legitimate reason to touch that many distinct ports from one source in seconds.

![Unique ports per source IP](../screenshots/splunk_nmap_uniq_port.png)

## SPL Query - Scan Timing (Timechart)

```spl
index=win_logs sourcetype=fw_log "192.168.56.101"
| eval fields=split(_raw, " ")
| eval fw_action=mvindex(fields, 2)
| eval fw_src_ip=mvindex(fields, 4)
| where fw_action="DROP" AND fw_src_ip="192.168.56.101"
| timechart span=10s count as ports_scanned
```

![Port scan timing](../screenshots/splunk_nmap_timechart.png)

The spike (6 drops in a single 10-second bucket, tapering off over the next 30 seconds) is the signature shape of an automated scan rather than normal user traffic, which would not touch 6+ ports in 10 seconds.

## Why this matters
One source IP generating many `DROP` events across distinct destination ports in a short time window is the classic signature of **port scanning / network service discovery**. Catching this early can flag an attacker's reconnaissance phase before they attempt exploitation.

## Detection logic (for an alert, future work)

```spl
index=win_logs sourcetype=fw_log
| eval fields=split(_raw, " ")
| eval fw_action=mvindex(fields, 2)
| eval fw_src_ip=mvindex(fields, 4)
| eval fw_dst_port=mvindex(fields, 7)
| where fw_action="DROP"
| bucket _time span=1m
| stats dc(fw_dst_port) as unique_ports by _time, fw_src_ip
| where unique_ports >= 5
```
Flags any source IP that touches 5 or more distinct ports within a 1-minute window. Not yet converted into a saved Splunk alert.

## Status
Working detection across raw events, unique-port aggregation and scan timing. Alert not yet created.
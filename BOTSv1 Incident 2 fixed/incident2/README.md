# Splunk BOTS v1, Incident 2: Cerber ransomware

## Summary

On August 24, 2016, the BOTS v1 workstation `we8105desk.waynecorpinc.local` (`192.168.250.100`) showed ransomware activity under `WAYNECORPINC\bob.smith`. Sysmon tied extensive outbound network activity and two local ransom-note launches to the same copy of `osk.exe` running from the user's roaming profile. Server-side share auditing recorded 970 distinct paths ending in `.cerber`.

## Data sources

Sysmon process creation and network events, Windows Security process creation and detailed file-share auditing, Splunk Stream SMB, and Suricata DNS and alerts. Times below are UTC. See [SPL and detection candidates](queries.md) for reproduction and [the investigation log](investigation-log.md) for pivots.

## Timeline

| UTC | Observation |
|---|---|
| 16:42:17 | Registry recorded a USB storage device named `MIRANDA_PRI`. |
| 16:43:12 | Word opened `D:\Miranda_Tate_unveiled.dotm`. |
| 16:43:21 | Word started `cmd.exe` with an obfuscated script, which led to `WScript.exe` running `20429.vbs`. |
| 16:48:21 | `20429.vbs` started `121214.tmp` through `cmd.exe`. |
| 16:48:29 | `121214.tmp` started a second copy of itself. |
| 16:48:41 | The second copy started `osk.exe` from AppData and a command to kill and delete `121214.tmp`. |
| 16:48:50 | That `osk.exe` started another `osk.exe`. |
| 16:49:03 | `AdapterTroubleshooter.exe`, in a random-named `SysWOW64` folder, started `osk.exe`. |
| 16:49:11 | That `osk.exe` started the instance (GUID `D007`) behind the network traffic and ransom notes. |
| 16:49:24 | Suricata alerted on a Cerber check-in. |
| 16:49-17:16 | Large bursts of outbound UDP activity. |
| 17:06 | Ransom-note paths on the file share; successful SMB writes. |
| 17:15:11-12 | The `D007` process opened the local ransom notes. |

## Findings

### Q1. Which workstation, IP, and account were affected?

`we8105desk.waynecorpinc.local`, `192.168.250.100`, and `WAYNECORPINC\bob.smith`. File-server Event 5145 shows the same account and client IP in share access.

![Host and user](screenshots/q1-host-user.png)

### Q2. What started the chain, and how did it arrive?

Word opened `D:\Miranda_Tate_unveiled.dotm`. The registry recorded a USB flash disk named `MIRANDA_PRI` 55 seconds earlier. I assess with high confidence that the document came from this drive. The logs shown do not directly map the device to `D:`, and the macro itself was not examined.

![USB registry events](screenshots/q2-usb-registry.png)

### Q3. Which processes ran?

Word started `cmd.exe`, which ran `20429.vbs`. The script started `121214.tmp`, which launched a second copy of itself and then `osk.exe` from `AppData\Roaming`, borrowing the name of the Windows On-Screen Keyboard. It also ran `taskkill` and `del` to remove itself.

![Word starting cmd](screenshots/q2-process-chain.png)
![Script execution](screenshots/q2-script-execution.png)
![121214.tmp process tree](screenshots/q3-process-tree.png)

There were four `osk.exe` process instances. The one behind the network and ransom-note evidence (`D007`) descends from an instance started by `AdapterTroubleshooter.exe`. **What started `AdapterTroubleshooter.exe` was not determined**, so the link between the first two and the last two instances rests on the shared file path and timing.

![osk.exe instances](screenshots/q3-osk-instances.png)

### Q4. What DNS and network activity followed?

Suricata observed a Cerber-associated DNS lookup for `cerberhhyed5frqa.xmfir0.win` from the workstation to `192.168.250.20`, with an NXDOMAIN response. The Sysmon search scoped to the suspicious ProcessGuid returned the following:

| Transport and destination port | Network events | Distinct destination IPs | Observed range |
|---|---:|---:|---|
| UDP 6892 | 48,196 | 16,384 | `85.93.0.0`–`85.93.63.255` |
| TCP 80 | 1 | 1 | `54.148.194.58` |

The UDP range and distinct count cover the addresses in `85.93.0.0/18`. The counts measure Sysmon events. Server responses, successful communication, and compromise of destination hosts remain unverified by this search.

![Network evidence](screenshots/q4-osk-network-by-port.webp)

### Q5. What impact can be verified?

- **Workstation.** At 17:15:11.871 and 17:15:12.589 UTC, Sysmon Event 1 recorded the suspicious `osk.exe` launching `notepad.exe` and `wscript.exe` with local Desktop paths for `# DECRYPT MY FILES #.txt` and `# DECRYPT MY FILES #.vbs`. Windows Security Event 4688 corroborated both launches.

![Local evidence](screenshots/q5-local-ransom-note-launches.webp)
- **File share.** On `\\WE9041SRV\fileshare`, Windows Security Event 5145 recorded 978 access checks from the workstation involving 970 distinct `.cerber` paths. The audit also showed write-access requests for ransom-note paths in multiple folders. SMB records showed successful writes and set-info operations against the same server around 17:06 UTC. The sampled SMB write records did not identify target filenames.

![Extension counts](screenshots/q5-cerber-extension-counts.webp)



![Ransom-note paths](screenshots/q5-fileshare-ransom-note-paths.webp)



![SMB operations](screenshots/q5-smb-writes.webp)

## MITRE ATT&CK mapping

| Technique | Evidence and confidence |
|---|---|
| T1091 Replication Through Removable Media | USB device recorded just before the document opened (assessed). |
| T1204.002 Malicious File | The user-session Explorer process started Word on the document. |
| T1027 Obfuscated Files or Information | Scrambled `cmd.exe` script. |
| T1070.004 File Deletion | `121214.tmp` deleted itself. |
| T1059.003 Windows Command Shell | Sysmon process chain showed Word spawning `cmd.exe`. |
| T1059.005 Visual Basic | `WScript.exe` ran `20429.vbs` during the execution chain. |
| T1036.005 Match Legitimate Resource Name or Location | The process used the Windows accessibility binary's name from the user's roaming profile. |
| T1486 Data Encrypted for Impact | Ransom-note paths and hundreds of `.cerber` paths strongly support ransomware impact. File contents were outside the available evidence. |

## Containment and prevention

Isolate the workstation and preserve endpoint and share logs. Restrict the affected account's share access while scoping writes and checking backups. Review macro policy and alert on Office applications spawning shells (T1059.003). Monitor unusual executable paths and script-host launches (T1036.005 and T1059.005). Use least-privilege share permissions and test restoration from protected backups (T1486).

## Limitations

The DNS lookup and Suricata check-in have no screenshot here. The SMB destination `192.168.250.20` is treated as `WE9041SRV`; no evidence shown confirms that mapping.

The logs establish local ransom-note activity and strong evidence of ransomware impact on the share. They leave the number of locally encrypted files, the contents of audited `.cerber` paths, and ransomware execution on the file server unverified. Event 5145 is an access check. The 970 figure counts distinct audited paths. The analysis used the BOTS v1 attack-only dataset, which limits normal-activity comparisons.

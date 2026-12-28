# Splunk BOTS v1, Incident 2: Cerber ransomware

## Summary

On August 24, 2016, the BOTS v1 workstation `we8105desk.waynecorpinc.local` (`192.168.250.100`) showed ransomware activity under `WAYNECORPINC\bob.smith`. Sysmon tied extensive outbound network activity and two local ransom-note launches to the same copy of `osk.exe` running from the user's roaming profile. Server-side share auditing recorded 970 distinct paths ending in `.cerber`.

## Data sources

Sysmon process creation and network events, Windows Security process creation and detailed file-share auditing, Splunk Stream SMB, and Suricata DNS and alerts. Times below are UTC. See [SPL and detection candidates](queries.md) for reproduction and [the investigation log](investigation-log.md) for pivots.

## Timeline

| UTC | Observation |
|---|---|
| 16:43:12 | Word launched with `D:\Miranda_Tate_unveiled.dotm`. |
| 16:43:21 | Word spawned `cmd.exe`. |
| 16:49:01 | A temporary executable launched the suspicious `osk.exe` from AppData. |
| 16:49–17:16 | Sysmon recorded large bursts of outbound UDP activity from the suspicious process. |
| 17:06 | File-share auditing showed ransom-note paths, and SMB traffic included successful writes to the file server. |
| 17:15:11–12 | The suspicious process launched Notepad and Windows Script Host with local Desktop ransom-note paths. |

## Findings

### Q1. Which workstation, IP, and account were affected?

`we8105desk.waynecorpinc.local`, `192.168.250.100`, and `WAYNECORPINC\bob.smith`. The workstation process records identify the account. File-server Event 5145 identifies the same account and client IP in share access.

### Q2. What started the chain?

Word opened `D:\Miranda_Tate_unveiled.dotm`. The investigation handoff identified USB as the delivery route. The drive-letter path alone does not establish the media type. A removable-device or volume-mapping event tying that device to `D:` is needed to independently confirm delivery.

### Q3. Which processes ran?

The investigation traced Word to `cmd.exe`, then through a VBScript stage associated with `20429.vbs` and the temporary executable `121214.tmp`. Sysmon identified `121214.tmp` as the parent of the roaming-profile `osk.exe`. The network and ransom-note searches independently identify the same `osk.exe` instance through ProcessGuid `{0F2D76F0-D007-57BD-0000-0010D0C73500}`. The VBScript stage is recorded from the investigation handoff pending attachment of its original process evidence.

### Q4. What DNS and network activity followed?

Suricata observed a Cerber-associated DNS lookup for `cerberhhyed5frqa.xmfir0.win` from the workstation to `192.168.250.20`, with an NXDOMAIN response. The Sysmon search scoped to the suspicious ProcessGuid returned the following:

| Transport and destination port | Network events | Distinct destination IPs | Observed range |
|---|---:|---:|---|
| UDP 6892 | 48,196 | 16,384 | `85.93.0.0`–`85.93.63.255` |
| TCP 80 | 1 | 1 | `54.148.194.58` |

The UDP range and distinct count cover the addresses in `85.93.0.0/18`. The counts measure Sysmon events. Server responses, successful communication, and compromise of destination hosts remain unverified by this search. [Network evidence](screenshots/q4-osk-network-by-port.webp)

### Q5. What impact can be verified?

- **Workstation.** At 17:15:11.871 and 17:15:12.589 UTC, Sysmon Event 1 recorded the suspicious `osk.exe` launching `notepad.exe` and `wscript.exe` with local Desktop paths for `# DECRYPT MY FILES #.txt` and `# DECRYPT MY FILES #.vbs`. Windows Security Event 4688 corroborated both launches. [Local evidence](screenshots/q5-local-ransom-note-launches.webp)
- **File share.** On `\\WE9041SRV\fileshare`, Windows Security Event 5145 recorded 978 access checks from the workstation involving 970 distinct `.cerber` paths. The audit also showed write-access requests for ransom-note paths in multiple folders. SMB records showed successful writes and set-info operations against the same server around 17:06 UTC. The sampled SMB write records did not identify target filenames. [Extension counts](screenshots/q5-cerber-extension-counts.webp) · [Ransom-note paths](screenshots/q5-fileshare-ransom-note-paths.webp) · [SMB operations](screenshots/q5-smb-writes.webp)

## MITRE ATT&CK mapping

| Technique | Evidence and confidence |
|---|---|
| T1059.003 Windows Command Shell | Sysmon process chain showed Word spawning `cmd.exe`. |
| T1059.005 Visual Basic | The suspicious process launched Windows Script Host with a local `.vbs` ransom-note path. |
| T1036.005 Match Legitimate Resource Name or Location | The process used the Windows accessibility binary's name from the user's roaming profile. |
| T1486 Data Encrypted for Impact | Ransom-note paths and hundreds of `.cerber` paths strongly support ransomware impact. File contents were outside the available evidence. |

## Containment and prevention

Isolate the workstation and preserve endpoint and share logs. Restrict the affected account's share access while scoping writes and checking backups. Review macro policy and alert on Office applications spawning shells (T1059.003). Monitor unusual executable paths and script-host launches (T1036.005 and T1059.005). Use least-privilege share permissions and test restoration from protected backups (T1486).

## Limitations

The logs establish local ransom-note activity and strong evidence of ransomware impact on the share. They leave the number of locally encrypted files, the contents of audited `.cerber` paths, and ransomware execution on the file server unverified. Event 5145 is an access check. The 970 figure counts distinct audited paths. The analysis used the BOTS v1 attack-only dataset, which limits normal-activity comparisons.

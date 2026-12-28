# Investigation log

| Pivot | What it established |
|---|---|
| Word process creation → child and parent process GUIDs | Traced the document execution chain to a suspicious roaming-profile executable. |
| Endpoint network events → suspicious ProcessGuid → protocol and port | Reconciled 48,197 events to one process instance, with UDP 6892 accounting for 16,384 distinct destinations. |
| Workstation IP → SMB destinations and commands | Identified the main SMB server and sampled successful write and set-info operations. The sampled records omitted target paths. |
| SMB share paths → server Security Event 5145 | Identified `fileshare`, the client IP and account, ransom-note paths, and 970 distinct `.cerber` paths. |
| Workstation keyword hits → raw 4688 and Sysmon Event 1 records | Corroborated two local ransom-note launches and tied both to the suspicious parent GUID. |

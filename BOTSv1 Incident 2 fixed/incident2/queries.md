# Evidence SPL and detection candidates

Use the BOTS v1 attack-only index. The Q4 evidence screenshot used All time. The Q5 evidence export used epoch bounds `1472040000` through `1472083200` on August 24, 2016 UTC. Detection searches below are starting points for replay and tuning.

## Q1. Host and account

```spl
index=botsv1 earliest=0 sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" "Name='SourceIp'>192.168.250.100"
| rex "Name='User'>(?<user>[^<]+)"
| stats count by host user
```

## Q2. USB device and check-in alert

```spl
index=botsv1 earliest=0 host=we8105desk sourcetype=winregistry friendlyname
| table _time _raw
| sort 0 _time
```

```spl
index=botsv1 earliest=0 sourcetype=suricata alert.signature=*Cerber*
| stats count min(_time) as first by src_ip dest_ip alert.signature
| convert ctime(first)
| sort first
```

## Q3. osk.exe instances and parents

```spl
index=botsv1 earliest=0 host=we8105desk sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" "osk.exe"
| rex "<EventID>(?<eid>[^<]+)"
| rex "Name='Image'>(?<Image>[^<]+)"
| rex "Name='ParentImage'>(?<ParentImage>[^<]+)"
| rex "Name='ProcessGuid'>(?<pguid>[^<]+)"
| rex "Name='ParentProcessGuid'>(?<ppguid>[^<]+)"
| where eid=1 AND like(Image, "%osk.exe")
| table _time Image pguid ParentImage ppguid
| sort 0 _time
```

## Q4. Network activity by process instance

```spl
index=botsv1 host=we8105desk sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational"
| rex "<EventID>(?<eid>[^<]+)"
| rex "Name='ProcessGuid'>(?<pguid>[^<]+)"
| rex "Name='Protocol'>(?<protocol>[^<]+)"
| rex "Name='DestinationIp'>(?<dest_ip>[^<]+)"
| rex "Name='DestinationPort'>(?<dest_port>[^<]+)"
| where eid=3 AND pguid="{0F2D76F0-D007-57BD-0000-0010D0C73500}"
| sort 0 ip(dest_ip)
| stats count AS network_events dc(dest_ip) AS unique_destinations first(dest_ip) AS lowest_ip last(dest_ip) AS highest_ip BY protocol dest_port
```

## Q5. Share paths by extension

```spl
index=botsv1 sourcetype="wineventlog:security" host=we9041srv EventCode=5145 earliest=1472040000 latest=1472083200
| rex "Source Address:[ \t]*(?<client_ip>\S+)"
| rex "Share Name:[ \t]*(?<share_name>[^\r\n]+)"
| rex "Relative Target Name:[ \t]*(?<target_name>[^\r\n]+)"
| where client_ip="192.168.250.100" AND like(lower(share_name), "%fileshare")
| rex field=target_name "\.(?<extension>[A-Za-z0-9]{1,12})$"
| stats count AS access_checks dc(target_name) AS distinct_paths BY extension
| sort - distinct_paths
```

## Detection 1. Office application spawns a shell or script host

Review expected document automation and known parent-child relationships before tuning exclusions.

```spl
index=botsv1 sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational"
| rex "<EventID>(?<eid>[^<]+)"
| rex "Name='Image'>(?<image_path>[^<]+)"
| rex "Name='ParentImage'>(?<parent_image>[^<]+)"
| where eid=1 AND match(lower(parent_image), "(winword|excel|powerpnt)[.]exe$") AND match(lower(image_path), "(cmd|wscript|cscript|powershell)[.]exe$")
| table _time host parent_image image_path
```

## Detection 2. UDP fan-out from one process

The threshold of 100 distinct destinations per minute is an initial tuning choice. Review expected discovery, monitoring, and other high-fan-out sources.

```spl
index=botsv1 sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational"
| rex "<EventID>(?<eid>[^<]+)"
| rex "Name='ProcessGuid'>(?<pguid>[^<]+)"
| rex "Name='Protocol'>(?<protocol>[^<]+)"
| rex "Name='DestinationIp'>(?<dest_ip>[^<]+)"
| rex "Name='DestinationPort'>(?<dest_port>[^<]+)"
| where eid=3 AND lower(protocol)="udp"
| bin _time span=1m
| stats count AS events dc(dest_ip) AS distinct_destinations BY _time host pguid dest_port
| where distinct_destinations>=100
```

## Detection 3. Cerber-associated paths in share audit logs

A match flags a client and path for investigation. Review the access result and corroborate with server or endpoint telemetry.

```spl
index=botsv1 sourcetype="wineventlog:security" EventCode=5145
| rex "Source Address:[ \t]*(?<client_ip>\S+)"
| rex "Share Name:[ \t]*(?<share_name>[^\r\n]+)"
| rex "Relative Target Name:[ \t]*(?<target_name>[^\r\n]+)"
| where match(lower(target_name), "[.]cerber$") OR like(lower(target_name), "%decrypt my files%")
| stats count AS access_checks dc(target_name) AS distinct_paths BY host client_ip share_name
```

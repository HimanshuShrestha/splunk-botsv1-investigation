# Splunk BOTS v1, Incident 1: Joomla website compromise and defacement

## Summary
On 10 August 2016, `40.80.148.42` scanned `imreallynotbatman.com` (192.168.250.70), and `23.22.63.114` brute-forced the Joomla `admin` account. A password tried by the brute-force script was then submitted from `40.80.148.42`, which went on to use the Joomla extension installer and file manager. Two files were uploaded, and one of them (`3791.exe`) executed on the web server. The server later downloaded a suspicious image from the brute-force IP, which I assess is the defacement content.

## Data sources
| Sourcetype | Used for |
|---|---|
| `stream:http` | Web requests to and from the server |
| `XmlWinEventLog:Microsoft-Windows-Sysmon/Operational` | Process execution |

Sysmon fields did not extract in my setup, so I extracted them from the raw XML with `rex`. Times are shown as displayed in my Splunk instance; they match the server's GMT response headers to within about a second.

## Timeline (10 August 2016)
| Time | Event |
|---|---|
| 21:36:45 | First request from `40.80.148.42` |
| 21:45:21 | Password guessing from `23.22.63.114` under way |
| 21:46:33 | Script submits the password that is later reused |
| 21:48:05 | `40.80.148.42` submits the same password |
| 21:48:09 | Server contacts `update.joomla.org` |
| 21:50:31 | Extension installer used |
| 21:51:36 | File manager (eXtplorer) use begins |
| 21:52:47 | `3791.exe` and `agent.php` uploaded |
| 21:56:18 | `3791.exe` executes |
| 22:06:21 | Server requests the image |
| 22:13:46 | Server requests the image again |

## Findings

### Q1. What website and server were targeted?
`imreallynotbatman.com` on `192.168.250.70`: 19,703 requests from 2 source IPs, far more than any other site.

```spl
index=botsv1 earliest=0 sourcetype=stream:http
| stats count dc(src_ip) as unique_sources by site dest_ip
| sort - count
```

### Q2. Which source IPs were involved, and what did each do?

```spl
index=botsv1 earliest=0 sourcetype=stream:http dest_ip=192.168.250.70
| stats count values(http_user_agent) by src_ip
| sort - count
```
![Source IPs](screenshots/q2-source-ips.png)

**`40.80.148.42`: vulnerability scanning.** 17,546 requests in total. Headers identify Acunetix Web Vulnerability Scanner 10.0 (Free Edition). Payloads included SQL injection, cross-site scripting, command injection and path traversal attempts, mostly against `/joomla/index.php/component/search/`. These show attempts, not successful exploitation.

![Acunetix headers](screenshots/q2-acunetix-headers.png)
![Scanned URIs](screenshots/q2-scan-uris.png)
![Scan payloads](screenshots/q2-scan-payloads.png)

**`23.22.63.114`: brute force.** 1,429 requests: 412 POSTs and 823 GETs to `/joomla/administrator/index.php`, and 194 GETs to `/joomla/agent.php`. The speed of the attempts and a `Python-urllib/2.7` user agent indicate a script.

```spl
index=botsv1 earliest=0 sourcetype=stream:http dest_ip=192.168.250.70 src_ip=23.22.63.114
| stats count by http_method uri
| sort - count
```
![Request counts](screenshots/q2-bruteforce-counts.png)
![Login attempts, passwords redacted](screenshots/q2-bruteforce-posts.png)

**`192.168.2.50`:** an internal address with `Nessus` in some user agents. Its role was not investigated.

### Q3. Which account was targeted, and did a login succeed?
The `admin` account received 413 login attempts using 412 unique passwords.

```spl
index=botsv1 earliest=0 sourcetype=stream:http dest_ip=192.168.250.70 http_method=POST form_data=*username*passwd*
| rex field=form_data "username=(?<user>[^&]+)"
| rex field=form_data "passwd=(?<password>[^&]+)"
| stats count dc(password) by user
```
![Attempt count](screenshots/q3-attempt-count.png)

One password appeared twice: from `23.22.63.114` at 21:46:33 and from `40.80.148.42` 92 seconds later.

![Reused password, redacted](screenshots/q3-reused-password.png)

**Assessment: high confidence that a login succeeded**, because the second IP then used admin-panel functions (12 file manager requests from 21:51:36 to 22:21:11). Both submissions received HTTP 303 redirects to the same location, so the response alone does not show which login succeeded.

```spl
index=botsv1 earliest=0 sourcetype=stream:http dest_ip=192.168.250.70 form_data=*com_extplorer*
| stats count min(_time) as first max(_time) as last by src_ip
| convert ctime(first) ctime(last)
```
![File manager activity](screenshots/q3-extplorer-activity.png)

### Q4. Was anything uploaded and run?
Yes. `3791.exe` and `agent.php` were uploaded at 21:52:47. The source IP fields were blank on that event.

```spl
index=botsv1 earliest=0 sourcetype=stream:http dest_ip=192.168.250.70 "multipart/form-data"
| table _time src_ip uri part_filename{}
| sort 0 _time
```
![Uploads](screenshots/q4-uploads.png)

Sysmon on `we1149srv` shows `3791.exe` running from `C:\inetpub\wwwroot\joomla\` at 21:56:18, started by `cmd.exe` as `NT AUTHORITY\IUSR`. This confirms code execution on the server. The process that launched `cmd.exe` was not determined.

```spl
index=botsv1 earliest=0 sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" "3791.exe"
| rex "<EventID>(?<EventCode>\d+)</EventID>"
| rex "Name='Image'>(?<Image>[^<]+)"
| rex "Name='ParentImage'>(?<ParentImage>[^<]+)"
| rex "Name='CommandLine'>(?<CommandLine>[^<]+)"
| rex "Name='User'>(?<User>[^<]+)"
| search EventCode=1 Image="*3791.exe"
| table _time host User ParentImage Image CommandLine
| sort 0 _time
```
![Execution of 3791.exe](screenshots/q4-3791-execution.png)

### Q5. What defaced the site, and where did it come from?
The web server requested `/poisonivy-is-coming-for-you-batman.jpeg` from `prankglassinebracket.jumpingcrab.com:1337` (`23.22.63.114`, the brute-force IP) twice. I assess this image is likely the defacement content.

```spl
index=botsv1 earliest=0 sourcetype=stream:http src_ip=192.168.250.70
| table _time dest_ip site uri
| sort 0 _time
```
![Outbound requests](screenshots/q5-outbound-requests.png)

## MITRE ATT&CK mapping
| Technique | Evidence |
|---|---|
| T1595.002 Vulnerability Scanning | Acunetix traffic |
| T1110.001 Password Guessing | 413 login attempts |
| T1078 Valid Accounts | Admin activity after the reused password |
| T1105 Ingress Tool Transfer | Upload of `3791.exe` |
| T1059.003 Windows Command Shell | `cmd.exe` started `3791.exe` |
| T1491.002 External Defacement | Assessed from the image download |

## Recommendations
**Containment**
1. Isolate `we1149srv` and preserve disk and memory for analysis.
2. Block `40.80.148.42`, `23.22.63.114` and `prankglassinebracket.jumpingcrab.com`.
3. Reset the Joomla `admin` password and end active sessions.
4. Rebuild the server from a known-good backup rather than only deleting the uploaded files.

**Prevention**
1. Require MFA and restrict `/joomla/administrator/` to trusted networks or a VPN.
2. Rate-limit and lock out repeated failed logins, and ban common passwords.
3. Block script and executable uploads and execution in web directories.
4. Restrict outbound connections from web servers.
5. Alert on login bursts, scanner headers and `cmd.exe` running under the web server account.

## Limitations
- The logs do not show the defaced page as visitors saw it.
- What `agent.php` and `3791.exe` did was not analyzed.
- Data theft was neither confirmed nor ruled out.

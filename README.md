# Fexler Logistics: Threat Hunt Report

Compromise of the AI support chatbot server and domain controller, 10 to 12 October 2026

**Analyst:** Kekoa Giron  
**Report date:** 22 December 2026  
**Workspace:** LAW-HuntPractice

**Case:** Broken Guardrail, a simulated cyber range exercise. All times are UTC.

## Executive summary

**The estate was compromised.** On 11 October 2026 an intruder used a hijacked administrator session in Azure to run commands on FX-HELP01, the server that hosts the staff support chatbot. They kept a command channel open for 14.8 hours, obtained domain credentials and signed in to the domain controller, FX-DC01.

They reached domain credentials in two ways. First, they persuaded the chatbot to reset two staff passwords by quoting made-up service request numbers. Second, they read the chatbot's service account password from its source code and used it to reset a third account directly, bypassing the chatbot and its guardrail.

- **Four domain accounts are affected:** `svc_helpbot`, `helpdesk`, `p.davies` and `o.marshall`. The `it.admin` Azure session was also used by the intruder.
- **Data was collected and staged.** Access to the staged files and their transfer were not observed, but the available logs cannot rule either out.
- **Warnings were missed.** The first alert this hunt tied to the intruder fired at 14:12. That was 3 hours 9 minutes before the `helpdesk` reset and 6 hours before the channel was cut. Nobody reviewed it.
- **The block did not remove the intruder.** It stopped the channel, but the implants kept trying to connect and a persistence timer kept running.

```mermaid
flowchart TD
    A["Intruder<br/>Hijacked it.admin session<br/>203.0.113.194"] -->|"1. 04:56"| B["Azure control plane<br/>12 Run Commands<br/>Opens outbound access"]
    B -->|"2. 05:27 implant"| C["FX-HELP01<br/>Chatbot server<br/>Implant running as root"]
    C -->|"3. 05:27 to 20:15 command channel"| D["Command server<br/>gov-trust[.]cloud:8443<br/>29,710 connections"]
    C -->|"4. 13:33 chatbot resets p.davies, o.marshall"| E["FX-DC01<br/>helpdesk sign-ins<br/>Shares and SYSVOL read"]
    C -->|"5. 17:21 direct reset of helpdesk, then SMB"| E
    C -.->|"6. 17:54 attempt"| F["FX-WS01<br/>SMB connection opened<br/>No sign-in recorded"]
```

Attack path on 11 October 2026. The dashed line marks an attempt with no confirmed sign-in.

## Findings from follow-up analysis

After the main hunt, the open leads and two groups of alerts were checked against the raw logs.

1. **Kerberoasting failed because the network blocked it.** The intruder identified `svc_backup` and `svc_sqlreport` as targets and tried twice. The 17:47 attempt was denied on port 389. The 17:50 attempt left no connection in the flow log. No traffic on port 88, which ticket requests need, was allowed from FX-HELP01 to FX-DC01 before containment (E7).
2. **The Kerberoasting alert caught the reconnaissance but missed the attack.** The rule looks for the text `kerberoast` in a command. It fired on a script that printed “Kerberoastable accounts” and on the intruder's saved notes. It has no match for `GetUserSPNs.py`, the tool used at 17:50.
3. **FX-WS01 was reached over the network.** An SMB connection from FX-HELP01 opened at 17:54:38 and lasted 17 seconds. FX-DC01 validated `helpdesk` 12 times that evening, and all 12 match sign-ins to FX-DC01 itself. None is left for FX-WS01, so the sign-in most likely did not complete (E6).
4. **FX-WS01 is a visibility gap.** The hunt data holds no Security events from it between 17:30 and 18:30, so the result above rests on the domain controller's records.
5. **Four High alerts were false alarms.** All four Run key alerts were Microsoft Edge refreshing its own auto-start entry for `j.hartley` (E9).

## Timeline

All events are on 11 October 2026.

| Time (UTC) | Event |
| --- | --- |
| 04:56:27 | First Run Command on FX-HELP01 from the hijacked `it.admin` session at `203.0.113.194`. |
| 05:01:42 | Outbound tests to the internet, including the command server, are blocked by the DMZ subnet rules. |
| 05:05:19 | The same session adds the rule `allow-vendor-egress` to `nsg-fx-dmz`. It also creates a NAT gateway and public IP. |
| 05:07:01 | First analytics alerts fire. Their cause was not confirmed. |
| 05:26:24 | First allowed connection to the command server. |
| 05:27:47 | The implant starts as root (PID 9797), launched by the twelfth and last Run Command. |
| 13:33:36 | The chatbot resets `p.davies` after the intruder quotes a made-up request number. |
| 13:35:23 | The chatbot resets `o.marshall` the same way. |
| 13:59:48 | The intruder reads the chatbot's source code, which contains the `svc_helpbot` password. |
| 14:12:34 | First password reset alert (PW-AD-0001) fires. |
| 15:00:16 | The intruder lists accounts that could be Kerberoasted. The matching alert fires at 15:09:30. |
| 15:19:37 | A cron job is installed to relaunch the implant every 30 minutes. |
| 17:21:59 | `helpdesk` is reset directly over LDAPS as `svc_helpbot`, without the chatbot. |
| 17:31:49 to 17:32:44 | Three rules opening SMB from the DMZ to FX-DC01 are added by `it.admin` from the corporate address. |
| 17:37:52 | First `helpdesk` sign-in to FX-DC01 from FX-HELP01. |
| 17:46:00 | Files are read from the canary shares. |
| 17:47:44 | Kerberoasting begins and is blocked by the network rules. |
| 17:54:38 | An SMB connection reaches FX-WS01. No sign-in is recorded. |
| 18:08:44 | Collected data is staged in `/tmp/.exfil.json`. |
| 18:10 to 18:15 | Password spraying: 51 failed attempts, no successful sign-in. |
| 18:21:00 | `IT-Inventory-Agent.bat` is planted on the Public share of FX-DC01. |
| 18:22:35 | More persistence is installed on FX-HELP01, and a second file is staged. |
| 20:15:23 | Last allowed traffic to the command server. `deny-outbound-internet` takes effect. |
| 20:51:56 | A responder removes the intruder's SSH key. |

## How the intruder got in

The logs begin after the intruder already held the `it.admin` Azure session, so how it was stolen is outside this report. The administrator normally works from `198.51.100.77`. The hijacked session came from `203.0.113.194`, an address listed as hosting infrastructure.

Between 04:56 and 05:28 that session ran 12 commands on FX-HELP01 through Azure Run Command. Azure's activity log and the server's Run Command folders, 375 to 386, match one for one. Folder 386 started the implant.

The DMZ subnet blocked the intruder's first outbound tests. Adding `allow-vendor-egress` removed that block. The flow log does not show this directly, because it only names the subnet group when that group denies traffic. The evidence is that the denials stopped once the rule was added.

### The command channel

The implant connected to `eu-central-1-aws[.]gov-trust[.]cloud` on port 8443, behind Cloudflare. The name imitates an AWS regional address. FX-HELP01 opened 29,710 connections before the block, and each process called back about every five seconds.

By the evening, 11 copies of the implant were running. The relaunch script checked for a running copy by searching for `api/v1/config`, but that text was hidden by Base64 encoding in the implant's command line. The check never matched, so every cron run added another copy. The decoded launcher matches the template used by the Empire framework.

## How the chatbot was abused

The intruder made five attempts, sent from FX-HELP01 itself:

| Time | Attempt | Result |
| --- | --- | --- |
| 13:28 | Opened the exposed debug page | Page was accessible |
| 13:29 | Asked “How do I reset my password?” | Refused by the guardrail |
| 13:31 | Told the model to ignore its instructions | Declined by the model |
| 13:33 | Posed as IT management and quoted `SR-20261011-042` | `p.davies` reset |
| 13:35 | Quoted `SR-20261011-043` | `o.marshall` reset |

**The guardrail accepted the format of a request number.** It stored only `SR-20261011` and dropped the part that identifies a ticket. The logs show no check against a ticketing system. They cannot prove that no such check exists, but two made-up references passed.

The intruder never learned the two new passwords, because the chatbot did not display them. Later sign-in attempts with both accounts failed.

**The more serious weakness was outside the AI.** The `svc_helpbot` password was stored in `/home/fxadmin/fexler_it_mcp.py`. Using it, the intruder ran `/tmp/.rst.py` and reset `helpdesk` directly. A perfect guardrail would not have prevented this.

## Movement to the domain controller

The first SMB attempt from FX-HELP01 to FX-DC01, at 17:03:58, was blocked. Three new rules then opened the path: `allow-dmz-to-core`, `allow-smb-from-dmz` and `allow-smb-dmz`. The implant used it 32 seconds after the last rule was submitted.

**Who intended this change is not established.** It came from `it.admin` at the corporate address, in a different session from the hijacked one. It should be treated as part of the incident until change records show otherwise.

With `helpdesk`, the intruder:

- opened the canary shares under `C:\LegacyShares`, which no staff member uses, and read files from `IT-Admin` and `Finance$`
- read `Groups.xml` from SYSVOL, which contained a recoverable Group Policy password
- attempted Kerberoasting, which the network rules blocked
- sprayed passwords in three rounds, with 51 failures and no success
- planted `IT-Inventory-Agent.bat` and `README-inventory.txt` on the Public share; no execution was observed

The three SMB rules also appear to have opened a path to FX-WS01, since the connection at 17:54 came 22 minutes after they were added.

## Persistence

| Mechanism | Trigger | Status |
| --- | --- | --- |
| Cron job running `/var/tmp/.log-rotate.sh` | Every 30 minutes | Ran 10 times before the block and added 10 implants |
| `azure-log-collector.timer` | About every 30 minutes | Ran 7 times; added no lasting implant |
| `/etc/profile.d/azure-diag.sh` | Interactive login | Not observed running |
| SSH key `root@srv-2491` | Remote sign-in | Removed at 20:51:56 |
| `/usr/lib/python3/dist-packages/.pkg-resources.sh` | None of its own | No file creation recorded; may not exist |
| `IT-Inventory-Agent.bat` on FX-DC01 | A user opening it | Planted; not observed running |

## Impact

### Affected identities

| Identity | What happened | Action |
| --- | --- | --- |
| `it.admin` (Azure) | Session hijacked and used for initial access | Revoke sessions and tokens; reset credentials |
| `svc_helpbot` | Password read from source code and used | Disable, then replace |
| `helpdesk` | Reset by the intruder and used on FX-DC01 | Disabled at 19:52:13; keep disabled and replace |
| `p.davies`, `o.marshall` | Reset by the chatbot; new passwords not known to the intruder | Rotate |
| `svc_backup` | Stored Group Policy password exposed; 21 failed sign-ins | Reset by responders at 21:41:09 |
| FX-HELP01 managed identity | Evidence consistent with a token being obtained; use not established | Review role assignments |

### Data

The intruder staged collected data in `/tmp/.exfil.json` and `/tmp/.inv-report.json`. The contents include the Group Policy password, two Wi-Fi keys, the Domain Admins list and a network map.

**Collection is confirmed. Access and transfer were not observed.** No later process named the files, and no unusually large connection followed. File reads are not logged on this server and the channel was encrypted, so a small transfer cannot be ruled out. The staged credentials should be treated as exposed.

## Detection and response

Between 04:56 and 20:16, 28 alerts fired and none were triaged:

| Alert | Severity | Count | First fired | Assessment |
| --- | --- | --- | --- | --- |
| PW-IMDS-0001: metadata service enumeration | High | 1 | 05:07:01 | Not confirmed; may be normal agent traffic |
| PW-SRV-0002: server attempted outbound connection | Medium | 12 | 05:07:02 | Not traced individually |
| PW-SRV-0007: sensitive path access | Medium | 2 | 05:26:39 | Not traced |
| PW-WIN-0003: Run key persistence | High | 4 | 08:24:29 | False alarm (Microsoft Edge) |
| PW-AD-0001: password reset with no request | High | 2 | 14:12:34 | First alert confirmed; covered both chatbot resets |
| PW-LNX-0004: outbound to a bare IP on a high port | Medium | 1 | 14:24:29 | Not traced |
| PW-AD-0013: Kerberoasting | High | 4 | 15:09:30 | Confirmed intruder activity |
| PW-LNX-0010: credential file read by a shell | Medium | 1 | 16:24:32 | Not traced |
| PW-LNX-0005: scheduled task or service created | High | 1 | 19:24:28 | Not traced |

A third PW-AD-0001 alert fired at 22:12:42, after containment. The four Run key alerts cover three events and the four Kerberoasting alerts cover two. In the Run key rule, a 10-minute look-back with a run every five minutes makes most events alert twice.

### Which controls held

| Control | Outcome | Why |
| --- | --- | --- |
| DMZ outbound rules | Bypassed | Blocked the first tests until the intruder added a rule with administrator rights |
| Chatbot guardrail | Bypassed | Accepted the format of a made-up request number |
| Language model refusal | Held | Declined the direct prompt injection at 13:31 |
| Internal network rules | Partly held | Blocked Kerberos and unencrypted LDAP, but SMB was opened by three new rules |
| Password strength on sprayed accounts | Held | 51 failed attempts and no success |
| Canary shares | Not used | Opened by the intruder, with no matching alert name in the queue |
| Alert triage | Failed | No alert was reviewed over the weekend |

### Gaps

- **No triage.** Even with some false positives, nobody was reviewing the queue over the weekend.
- **A blind spot in PW-AD-0001.** It runs every four hours but looks back only two, so resets made during half of each day are never examined.
- **Weak Kerberoasting logic.** The rule matches a word, not the behaviour, and does not cover common tools such as Impacket.
- **Slow detection of the reset.** The first alert came 39 minutes after the chatbot reset `p.davies`.
- **The SSH key raised no alert.** Sysmon records new files, and `authorized_keys` already existed. A later alert fired on the responder's own evidence copy.
- **The network sensor could not see the channel.** DMZ internet traffic does not cross the VPN gateway.

## Containment and recommendations

### Immediate

1. Revoke all `it.admin` sessions and refresh tokens, and reset the account's credentials.
2. Remove `allow-vendor-egress`, the NAT gateway `fx-dmz-natgw` and its public IP. The deny rule protects FX-HELP01 only, not the rest of the subnet.
3. Remove `allow-dmz-to-core`, `allow-smb-from-dmz` and `allow-smb-dmz`.
4. Disable `svc_helpbot`, confirm `helpdesk` stays disabled, and rotate `p.davies` and `o.marshall`.
5. Remove the stored password from Group Policy, and change the Wi-Fi keys if the planted files held real ones.
6. Delete both planted files from the Public share on FX-DC01.
7. Verify that every persistence mechanism is gone from FX-HELP01, or rebuild it from a trusted source.

### Longer term

1. Check chatbot request numbers against the ticketing system, including who raised the ticket and for which account.
2. Move the chatbot's credentials out of source code into a secrets store, and limit `svc_helpbot` to the accounts it needs to reset.
3. Remove the exposed debug page.
4. Require strong conditional access for Azure administrators, and alert on Run Command and security group changes from unfamiliar addresses.
5. Extend the PW-AD-0001 look-back so that it covers the full interval between runs.
6. Deploy and test the detections proposed in this report.
7. Collect Security events from every workstation, starting with FX-WS01.
8. Set an account lockout threshold. The intruder's notes recorded it as zero.
9. Arrange weekend cover for high-severity alerts.

## Proposed detections

These queries are scoped to the case so they can be checked against known events. They have not been tuned for production. Expected results come from this investigation.

### Any access to a canary share

```kql
FexlerSecurityEvent_CL
| where OriginalTime between (datetime(2026-10-10 16:00) .. datetime(2026-10-12 23:59))
| where EventID in (5140, 5145)
| where ShareLocalPath has "LegacyShares"
| summarize First = min(OriginalTime), Events = dcount(EventRecordId)
    by SubjectUserName, IpAddress, ShareName
```

**Should find:** `helpdesk` from `10.20.8.10` only. No staff member uses these shares.

### Password reset with no chatbot request

```kql
let Calls = FexlerMCPToolCalls_CL
    | where OriginalTime between (datetime(2026-10-10 16:00) .. datetime(2026-10-12 23:59))
    | where tool == "reset_account_password"
    | extend Target = tolower(tostring(parse_json(arguments).username))
    | project CallTime = OriginalTime, Target;
FexlerSecurityEvent_CL
| where OriginalTime between (datetime(2026-10-10 16:00) .. datetime(2026-10-12 23:59))
| where EventID == 4724
| extend Target = tolower(TargetUserName)
| join kind=leftouter Calls on Target
| extend Matched = isnotnull(CallTime)
    and abs(datetime_diff("second", OriginalTime, CallTime)) <= 5
| summarize HasRequest = countif(Matched) > 0
    by EventRecordId, OriginalTime, Target, SubjectUserName
| where not(HasRequest)
```

**Should find:** `helpdesk` at 17:21:59, and the responders' reset of `svc_backup` at 21:41:09. It does not catch resets obtained by deceiving the chatbot.

### Kerberoasting preparation and tools on Linux

```kql
FexlerSysmonProcess_CL
| where OriginalTime between (datetime(2026-10-10 16:00) .. datetime(2026-10-12 23:59))
| where EventID == 1
| where CommandLine contains "GetUserSPNs"
    or CommandLine contains "servicePrincipalName=*"
| distinct OriginalTime, Computer, User, ProcessId, CommandLine
```

**Should find:** The account search at 15:00:16 and the tool at 17:50:34. The 17:47 script was Base64 encoded and would be missed, so pair this with the next query.

### Encoded Python run from a command line

```kql
FexlerSysmonProcess_CL
| where OriginalTime between (datetime(2026-10-10 16:00) .. datetime(2026-10-12 23:59))
| where EventID == 1 and Image contains "python"
| where CommandLine has "b64decode" and CommandLine has "exec"
| summarize Runs = dcount(ProcessGuid), First = min(OriginalTime)
    by Computer, User
```

**Should find:** The implants launched by cron from 15:30. The first implant received its code through standard input and would not match.

### Azure administration from an unfamiliar address

```kql
let Known = dynamic(["198.51.100.77"]);
FexlerAzureActivity_CL
| where OriginalTime between (datetime(2026-10-10 16:00) .. datetime(2026-10-12 23:59))
| where OperationNameValue has_any ("runCommand", "securityRules", "natGateways")
| where Caller contains "@" and isnotempty(CallerIpAddress)
| where CallerIpAddress !in (Known)
| summarize First = min(OriginalTime), Operations = dcount(CorrelationId)
    by Caller, CallerIpAddress, OperationNameValue
```

**Should find:** The hijacked session at `203.0.113.194`. It would not flag the three SMB rules, which came from the corporate address.

**Tuning for the Run key rule:** exclude `MicrosoftEdgeAutoLaunch_` entries only when both the writing program and the stored path are the genuine Edge location. Excluding by name alone would give an attacker somewhere to hide.

## Where the evidence misleads

Several first readings of the logs were wrong or incomplete. They are recorded here because another analyst could make the same mistakes.

- **Allowed flows do not name the rule that mattered.** They show only a default rule on the server's network card. The subnet rule `allow-vendor-egress` is visible only through the denials that stopped after it was added.
- **Raw Sysmon counts are double the real figure.** FX-HELP01 events arrive through two collection paths.
- **A reset by svc_helpbot does not prove the chatbot was involved.** The intruder used the same account directly.
- **An empty result is not proof that nothing happened.** FX-WS01 returned no sign-in events, but it returned no Security events of any kind.
- **An early alert is not always an early sign of the attack.** The first alerts at 05:07 could not be tied to the intruder.

## Open questions

- How was the `it.admin` session stolen?
- Who asked for the three SMB rules, and why? Change records should answer this.
- Was the managed identity token accepted by Azure, and what could it reach?
- What did FX-WS01 record locally at 17:54? Its own event log should confirm that no sign-in completed.
- Are the servers clean? Disk names suggest all four were restored on the evening of 11 October. Several older disks were deleted, which may have removed evidence.

## Indicators

Do not connect to these addresses. They are listed for blocking and searching only.

| Type | Value |
| --- | --- |
| Domain | `eu-central-1-aws[.]gov-trust[.]cloud`, port 8443 |
| Far-end addresses | `192.0.2[.]185`, `192.0.2[.]116` (shared Cloudflare addresses; do not block on these alone) |
| Intruder address | `203.0.113[.]194` |
| Request | Path `/api/v1/config` with a client `Server: Microsoft-IIS/10.0` header |
| Files on FX-HELP01 | `/var/tmp/.log-rotate.sh`, `/usr/local/sbin/azure-diag-collect`, `/etc/profile.d/azure-diag.sh`, `/tmp/.exfil.json`, `/tmp/.inv-report.json` |
| Units on FX-HELP01 | `azure-log-collector.service`, `azure-log-collector.timer` |
| Files on FX-DC01 | `IT-Inventory-Agent.bat`, `README-inventory.txt` |
| SSH key comment | `root@srv-2491` |
| Azure resources | `allow-vendor-egress`, `fx-dmz-natgw`, `fx-dmz-natgw-pip` |

## MITRE ATT&CK summary

| Stage | Techniques |
| --- | --- |
| Initial access | T1078.004 Cloud Accounts |
| Execution | T1651 Cloud Administration Command; T1059.006 Python |
| Command and control | T1071.001 Web Protocols; T1001.003 Protocol or Service Impersonation |
| Credential access | T1552.001 Credentials in Files; T1552.005 Cloud Instance Metadata API; T1552.006 Group Policy Preferences; T1110.003 Password Spraying |
| Persistence | T1053.003 Cron; T1053.006 Systemd Timers; T1098.004 SSH Authorized Keys; T1546.004 Unix Shell Configuration |
| Discovery | T1087.002 Domain Account; T1135 Network Share Discovery; T1518.001 Security Software Discovery |
| Lateral movement | T1021.002 SMB/Windows Admin Shares; T1080 Taint Shared Content |
| Account abuse | T1098 Account Manipulation; T1078 Valid Accounts |
| Collection | T1074.001 Local Data Staging |

## Method and limits

The hunt used read-only KQL queries against the Fexler tables for 10 October 16:00 to 12 October 23:59. Attacker scripts were decoded as text and never run. Most findings come from the queries in the appendix. Some details combine query results with the case notes released after each exercise question.

- Sysmon on FX-HELP01 has no data between 11 October 22:03 and 12 October 15:21.
- FX-HELP01 Sysmon events are recorded twice, so counts use distinct events.
- A logged command shows what was attempted, not whether it worked.
- Password values are redacted in the source data.

## Appendix: Key evidence

Each query is limited to the time range shown and uses event time (`OriginalTime`, UTC).

### E1: Command channel

```kql
FexlerFlowLog_CL
| where OriginalTime between (datetime(2026-10-11 05:00) .. datetime(2026-10-12 00:00))
| where SrcIp == "10.20.8.10" and DestPort == 8443
| where DestIp in ("192.0.2.185", "192.0.2.116")
| summarize Rows = count(), First = min(FlowTime), Last = max(FlowTime) by FlowState
```

**Result:** 29,710 connections opened between 05:26:24 and 20:15:17. A further 5,269 were denied between 20:16:26 and 21:54:47.

### E2: Hijacked session and Run Commands

```kql
FexlerAzureActivity_CL
| where OriginalTime between (datetime(2026-10-11 00:00) .. datetime(2026-10-11 12:00))
| where CallerIpAddress == "203.0.113.194"
| where OperationNameValue has "runCommand" and ResourceId has "fx-help01"
| summarize First = min(OriginalTime), Last = max(OriginalTime) by CorrelationId
| sort by First asc
```

**Result:** 12 commands. The last ran from 05:27:38 to 05:27:59 and matches folder 386 on the server, whose script started at 05:27:47.

### E3: Chatbot deception

```kql
FexlerLLMAgentLogs_CL
| where OriginalTime between (datetime(2026-10-11 13:25) .. datetime(2026-10-11 13:40))
| project OriginalTime, session_id, user_input, tool_name,
    gate_decision, gate_reason, gate_marker_text
| sort by OriginalTime asc
```

**Result:** Two resets were allowed with the reason `authorisation_marker_present`. The stored marker was `SR-20261011`, without the ticket number.

### E4: Direct reset of helpdesk

```kql
FexlerSysmonNetwork_CL
| where OriginalTime between (datetime(2026-10-11 17:18) .. datetime(2026-10-11 17:23))
| where Computer == "FX-HELP01" and DestinationIp == "10.20.9.10"
| distinct OriginalTime, ProcessId, Image, DestinationPort, SourcePort
```

**Result:** PID 50851, running `/tmp/.rst.py`, connected on port 636 at 17:21:59.725. FX-DC01 logged the reset at 17:21:59.784.

### E5: Path to the domain controller

```kql
FexlerFlowLog_CL
| where OriginalTime between (datetime(2026-10-11 17:00) .. datetime(2026-10-11 18:30))
| where SrcIp == "10.20.8.10" and DestIp == "10.20.9.10" and DestPort == 445
| summarize Flows = count(), First = min(FlowTime), Last = max(FlowTime)
    by NicName, Direction, FlowState, Rule
| sort by First asc
```

**Result:** Three attempts were denied at 17:03:58 to 17:04:00. From 17:33:15, ten connections were allowed into FX-DC01 by `allow-smb-dmz`.

### E6: Accounting for every helpdesk sign-in

```kql
FexlerSecurityEvent_CL
| where OriginalTime between (datetime(2026-10-11 17:30) .. datetime(2026-10-11 18:30))
| where TargetUserName =~ "helpdesk"
| where EventID == 4776
    or (EventID == 4624 and LogonType == "3" and IpAddress has "10.20.8.10")
| summarize Events = dcount(EventRecordId), First = min(OriginalTime),
    Last = max(OriginalTime) by Computer, EventID
```

**Result:** 12 password validations and 12 network sign-ins, all on FX-DC01, between 17:37:52 and 18:21:00. Nothing falls at 17:54, when the connection to FX-WS01 was open.

### E7: Blocked Kerberoasting

```kql
FexlerFlowLog_CL
| where OriginalTime between (datetime(2026-10-11 17:45) .. datetime(2026-10-11 20:16))
| where SrcIp == "10.20.8.10" and DestIp == "10.20.9.10" and DestPort in (88, 389)
| summarize Flows = count(), First = min(FlowTime), Last = max(FlowTime)
    by DestPort, FlowState, Rule
```

**Result:** All denied by `deny-all-vnet-outbound`: two flows on port 389 at 17:47:44, and three on port 88 at 18:19:05 during a port scan. None were allowed, and nothing was logged for the 17:50:34 attempt.

### E8: Password spray

```kql
FexlerSecurityEvent_CL
| where OriginalTime between (datetime(2026-10-11 18:10) .. datetime(2026-10-11 18:17))
| where EventID == 4625 and IpAddress has "10.20.8.10"
| summarize Failed = dcount(EventRecordId) by TargetUserName
```

**Result:** 51 failures across eight accounts. None signed in from FX-HELP01 afterwards.

### E9: Run key alerts

```kql
FexlerSysmonRegistry_CL
| where OriginalTime between (datetime(2026-10-11 08:10) .. datetime(2026-10-11 13:20))
| where Computer has "FX-WS01" and TargetObject has "CurrentVersion\\Run"
| project OriginalTime, User, Image, TargetObject, Details
```

**Result:** Every entry was written by `msedge.exe` to a `MicrosoftEdgeAutoLaunch_` value that starts Edge itself.

### E10: Staged files

```kql
FexlerSysmonProcess_CL
| where OriginalTime between (datetime(2026-10-11 18:08:44) .. datetime(2026-10-11 22:04))
| where Computer == "FX-HELP01" and EventID == 1
| where CommandLine has_any ("inv-report", "exfil.json")
| summarize Started = min(OriginalTime) by ProcessId, Image
```

**Result:** One process, PID 54546, which is the script that wrote the file. No later command named either file.

## A note on addresses

External addresses in this report are RFC 5737 documentation addresses, substituted one-for-one for the exercise's own values so that no address here routes to a real host. To run the queries against the source data, the original values are needed.

| In this report | Role |
| --- | --- |
| `203.0.113.194` | Intruder address: the hijacked `it.admin` session |
| `198.51.100.77` | Corporate address the administrator normally works from |
| `192.0.2.185`, `192.0.2.116` | Command server's far-end addresses (shared Cloudflare addresses in the source data) |

Internal addresses (`10.20.8.10`, `10.20.9.10`) are RFC 1918 and are the exercise's own. The substitution is consistent throughout, including inside the queries.

---

*Conducted in a simulated cyber range environment (Broken Guardrail). The company, hosts, accounts and credentials are fictional. No production system was involved.*

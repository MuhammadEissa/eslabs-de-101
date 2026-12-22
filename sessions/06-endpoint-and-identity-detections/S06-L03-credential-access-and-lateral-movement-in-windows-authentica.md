# S06-L03 — Credential access and lateral movement in Windows authentication

## Overview

Once an attacker has one account, the next steps are more credentials and more computers. Both leave traces in authentication events: which account logged on where, from where, in what way, and which Kerberos tickets it asked for. Those events are high in volume and almost entirely routine, so the skill is in choosing what to count and in knowing what each event can and cannot prove. This lesson reads Windows logon and Kerberos events for credential access and lateral movement, including the pattern ATT&CK calls Kerberoasting and the limits of the encryption-type signal it relies on.

## Learning objectives

- **DE101-S06-O3** Detect credential access and lateral movement from Windows authentication events, including Kerberos abuse patterns

## 1. Two tactics and where their evidence is written

ATT&CK describes **Credential Access** (TA0006) as "The adversary is trying to steal account names and passwords" and **Lateral Movement** (TA0008) as "The adversary is trying to move through your environment." **Lateral movement** is, in this course's words, the attacker's use of one compromised system or account to reach others in the same network.

Where the evidence lands decides what you can detect. Session 03 quoted Microsoft: logon events "occur on the computer that was accessed", and for a network logon "events are generated on the computer that hosts the resource that was accessed". Kerberos ticket events are different: Microsoft's page for 4769 states that "This event generates only on domain controllers." So, at Gulf Meridian Bank:

| Evidence | Event | Written on | Reaches the SIEM through |
|---|---|---|---|
| A logon to a server or workstation | 4624, 4625 | The computer logged on to | `gmb_wineventlog` (servers and domain controllers), `gmb_wineventlog_ws` (workstations) |
| A Kerberos service ticket request | 4769 | The domain controller that issued it | `gmb_wineventlog`, since CHG-2026-1240 turned on Kerberos Service Ticket Operations on 29 December 2026 |
| Logons to the domain controllers only, mapped to the CIM | 4624, 4625 | Domain controllers | `gmb_auth`, which GMB-DET-031 reads |

The last row is a trap Session 01 already showed. A detection written against `gmb_auth` sees only domain controller logons; a network logon to a file server is in `gmb_wineventlog`, not there. Before you write a lateral movement detection, decide which hosts' logons you need and which index holds them.

Microsoft gives the volume of Kerberos service ticket auditing as "Very High on Kerberos Key Distribution Center servers" (the domain controllers), and describes the requests it records as "part of service use and access requests by specific accounts". Almost every 4769 is ordinary work. A detection on 4769 must be narrow by design.

## 2. Reading logon events for movement

Session 04 used 4624 and 4625 for brute force. For movement, the same events answer a different question: which account opened a session on which computer, from where, and how. The fields:

- `TargetUserName`: the account that logged on.
- `LogonType`: how. Type 3, **network logon**, is in Microsoft's words "A user or computer logged on to this computer from the network", the logon you see when someone opens a file share or runs a remote administration tool. Type 10 is remote desktop, type 2 interactive at the keyboard, type 5 a service starting, type 7 an unlock.
- `IpAddress`: the address the logon came from. Microsoft notes that "network logons with Kerberos likely have no workstation information", so do not rely on `WorkstationName` for Kerberos network logons; use the address and map it to a host.
- `TargetLogonId`: the session's **logon ID**, which Lesson S06-L02 used to link a later action back to its logon.

At Gulf Meridian Bank most network logons are staff reaching file and print servers, and service accounts doing their jobs. Movement looks different in one of three ways: **breadth** (one account opening sessions on many hosts in a short time), **source** (an account logging on from a host it does not normally use, such as an ordinary user's workstation logging on to a domain controller as a service account), or **sequence** (a logon followed by a privileged action in the same session, found through the logon ID).

ATT&CK maps these to data in its detection strategies. For T1021.002 Remote Services: SMB/Windows Admin Shares (Lateral Movement), strategy DET0530, analytic AN1468, lists Logon Session Creation (DC0067) from WinEventLog:Security EventCode=4624, 4648, alongside Sysmon network connections and process creation on the target. For T1078.002 Valid Accounts: Domain Accounts, strategy DET0210, analytic AN0590, lists Logon Session Metadata (DC0088) from EventCode=4624, 4625, 4768, 4769. This course has not read Microsoft's pages for 4648 or 4768, so it uses only the 4624, 4625 and 4769 rows.

## 3. Kerberos service tickets and event 4769

ATT&CK's T1558 page summarises Kerberos in a domain: clients "request access to a service and through the exchange of Kerberos tickets, originating from KDC, they are granted access after having successfully authenticated", and the Key Distribution Center (KDC), which in a Windows domain runs on the domain controllers, "is responsible for both authentication and ticket granting". An account that has authenticated holds a **ticket-granting ticket** (TGT), and with it asks for a **Kerberos service ticket** for each service it wants to use. ATT&CK's T1558.003 page explains how services are named: "Service principal names (SPNs) are used to uniquely identify each instance of a Windows service", and "Kerberos requires that SPNs be associated with at least one service logon account". A **service principal name (SPN)** is therefore the name under which a service is registered, tied to the account that runs it.

Each service ticket request is recorded on the domain controller as **4769** "A Kerberos service ticket was requested". Its fields, as Microsoft documents them:

| Field | Microsoft's description (in quotation marks), or the course's summary |
|---|---|
| `TargetUserName` | "the user name of the account that requested the ticket in the User Principal Name (UPN) syntax", for example `user@REALM` |
| `TargetDomainName` | The requester's domain |
| `ServiceName` | "the name of the account or computer for which the service ticket was requested" |
| `TicketEncryptionType` | The algorithm the ticket is encrypted with |
| `IpAddress` | The requesting computer's address; Microsoft lists the format `::ffff:IPv4_address` for IPv4 |
| `Status` | `0x0` for success; failures carry a different code |

Two practical points. First, `TargetUserName` here is the **requester**, not the target of anything, and it is written in user-at-realm form, unlike in a logon event; normalise it before you join 4769 with other events. Second, 4769 carries no logon ID: to link a ticket request to a workstation, map `IpAddress` (after removing the `::ffff:` prefix) to the host's address.

The encryption types Microsoft's page lists include:

| Value | Algorithm (Microsoft's table) |
|---|---|
| `0x11` | AES128-CTS-HMAC-SHA1-96 |
| `0x12` | AES256-CTS-HMAC-SHA1-96 |
| `0x17` | RC4-HMAC |
| `0x18` | RC4-HMAC-EXP |
| `0x1`, `0x3` | DES |

and its monitoring recommendation is specific:

> "Starting with Windows Vista and Windows Server 2008, monitor for a Ticket Encryption Type other than 0x11 and 0x12." — Microsoft Learn, 4769(S, F)

The page adds that 0x11 and 0x12 "are the expected values, starting with these operating systems, and represent AES-family algorithms". (A second table on the same page, for the encryption types a client advertises, lists RC4 against a different hexadecimal value; this course uses `0x17` from the ticket encryption table.)

## 4. Kerberoasting, and what RC4 does and does not prove

**Kerberoasting** is ATT&CK's T1558.003 Steal or Forge Kerberos Tickets: Kerberoasting, in the Credential Access tactic: requesting service tickets in order to crack them offline and recover the service account's password. In ATT&CK's words, an adversary with a valid TGT "may request one or more Kerberos ticket-granting service (TGS) service tickets for any SPN ...", and "Portions of these tickets may be encrypted with the RC4 algorithm ...", which makes the service account's password open to offline guessing. Cracked passwords "may enable Persistence, Privilege Escalation, and Lateral Movement ...".

ATT&CK's detection strategy DET0157, analytic AN0444, describes the signal as "anomalous Kerberos TGS requests (Event ID 4769) with RC4 encryption (etype 0x17), accounts requesting an unusual number of service tickets in a short period, or service accounts targeted outside normal usage baselines". Its Log Sources table lists Active Directory Credential Request (DC0084) from WinEventLog:Security EventCode=4769, Process Access (DC0035) from Sysmon event 10, and logon events. Its adjustable elements are a request threshold, a time window, a baseline of expected services per account, and the allowed encryption types, with the note "RC4 (etype 0x17) usage in modern environments is suspicious."

That gives the shape of a detection: **one account, RC4 tickets, many different services, a short time.** Each part does work. Counting distinct `ServiceName` values per requester, not 4769 events, separates an account that asks about many services from one that asks about one service many times (Session 04's `dc()` against `count`). The window separates a burst from a day's ordinary use. The requester, not the domain controller or the source address, is the entity the alert is about.

Before you deploy it, hold four qualifications. They are what keeps the alert honest.

1. **RC4 is a signal, not proof.** Microsoft's 4769 page documents, for both the account and the service, `MSDS-SupportedEncryptionTypes` ("These values indicate what encryption type an account is able to use") and the available keys ("If the domain has a DFL of 2008 or greater and accounts have had at least one password rotation, AES keys are available"). This course reads those fields as meaning that a service account without AES keys, or one whose supported encryption types do not include AES, can legitimately receive RC4 tickets. That reading is the course's, not a sentence on Microsoft's page; it does not make an RC4 ticket legitimate merely because RC4 is among a service's supported types when AES is supported too. The kind of case the course has in mind is an old application whose account has never been moved to AES: it may ask for RC4 tickets often, for the same service, and that alone is not evidence of an attack. This now depends on a setting. Windows updates released on and after 14 April 2026 changed what a domain controller assumes for an account that has no encryption types set: AES only, unless the domain's default has been set explicitly. Microsoft tells administrators who still need RC4 to enable it explicitly, on the service account or, as a last resort, as the domain's default (KB5073381). Microsoft warns that the domain-wide setting leaves every account in the domain vulnerable to CVE-2026-20833. Gulf Meridian Bank still enables RC4 explicitly as its domain default, for its old applications, which is why its files hold RC4 tickets.
2. **A requester can ask for AES tickets.** An attacker who requests AES-encrypted tickets for many services produces no 0x17 at all, and a rule that requires 0x17 misses them. This is a course statement, not from Microsoft's page, and it belongs in the blind spots of every RC4-based rule.
3. **Newer fields would answer the question better, where you have them.** Since an update in January 2025, Microsoft documents additional 4769 fields, including `ServiceSupportedEncryptionTypes` and `ServiceAvailableKeys`, which show what the service account supports and which keys it has. The page's own updated sample shows a service supporting `0x1F (DES, RC4, AES128-SHA96, AES256-SHA96)`. This session's course files deliberately leave those fields out, so in the lab you judge from `TicketEncryptionType` alone. In production, check whether your domain controllers write them; if they do, an RC4 ticket for a service that supports AES is a much stronger signal than an RC4 ticket for one that does not.
4. **"Kerberoasting" is a story the events do not prove.** The events show one account asking for RC4 tickets for many services in a short time. ATT&CK describes the cracking as offline brute force, and nothing in the domain controller's events records it; intent is not recorded either. Name the alert for what it shows ("RC4 service tickets for many services from one account") and let the investigation decide whether it was Kerberoasting.

Every number in such a rule (how many services, how short a window) is the organisation's constant, set from its own baseline. Microsoft recommends watching encryption types other than 0x11 and 0x12; it does not give a threshold.

## 5. From the ticket to the change: following one account

Credential access and lateral movement are rarely visible in one event. The analyst's work, and the engineer's design, is to make the next pivot easy. Three pivots cover most cases in Windows authentication data:

1. **Ticket request to workstation.** From a 4769, take `IpAddress`, remove `::ffff:`, and map the address to a host. That tells you which computer the requester was using.
2. **Account to logons.** For a service account named in a burst of ticket requests, search 4624 for that account as `TargetUserName` in the hours that follow, and look at `LogonType` and `IpAddress`. A service account that normally logs on as a service on its own server, and now opens a network logon on a domain controller from a user's workstation address, has changed its behaviour.
3. **Logon to action.** From that 4624, take `TargetLogonId` and `host`, and find events on the same host whose `SubjectLogonId` matches (Lesson S06-L02): scheduled tasks, group changes, and anything else the session did.

Design your detections to output the fields those pivots need: the requester and address for ticket detections, the account, host, logon type and logon ID for logon detections. Session 04 called these the triage fields; here they are also the investigation's next steps.

## Worked detection

### Requirement

Notice one account opening network logons (logon type 3) on many different computers within a short time, a breadth pattern typical of an attacker using a stolen credential to look around or spread.

### Data source and fields

Windows Security event 4624 in `gmb6-windows-security`. Fields: `windows_event_code` (4624), `LogonType` (3), `TargetUserName` (the account), `host` (the computer logged on to), `IpAddress` (the source) and `timestamp_utc`.

### Logic

The search keeps network logons, drops computer accounts (names ending in `$`), lowers the account name, and for each logon counts the distinct hosts the same account logged on to in the 30 minutes before it (oldest first), keeping logons where that count reaches 5.

```spl
index=de101 sourcetype=de101:security windows_event_code=4624 LogonType=3 NOT TargetUserName="*$"
| eval account=lower(TargetUserName)
| sort 0 _time
| streamstats time_window=30m dc(host) as hosts_30m by account
| where hosts_30m >= 5
| table event_id _time account host IpAddress hosts_30m
```

Session 04 recorded two limits of `streamstats time_window`: Splunk's page does not say how the window edge is treated, or how the window behaves with a `BY` clause, so test this form before relying on it.

Applied to the course files (worked out from the CSV, not run in Splunk), it **selects nothing**. The day has 669 network logons by 40 accounts, all to eight computers, almost all of them the two file servers, the print server and a domain controller. No account reached more than three different hosts in any 30-minute window. That is a useful result, not a wasted one: it is the baseline that justifies the threshold, and it shows the detection does not fire on the bank's ordinary day. It does not show that the detection works; only a test with known activity can do that, which Session 08 will cover. The course files are also a sample of about 45 hosts, so the estate's real breadth may be higher.

### Sigma rule

Sigma expresses this as a base rule for network logons by non-computer accounts and a `value_count` correlation on the host field. As in Session 04, `EventID` would need to be mapped to `windows_event_code`, and the rule has not been converted.

```yaml
title: Network logon by a user or service account
id: 4a7e2c90-1d3b-4f86-a5c2-7b9e0d1f3a64
name: de101_s06_network_logon
status: experimental
description: DE 101 S06 worked detection, base rule. Network logons (type 3) by accounts that are not computer accounts.
logsource:
    product: windows
    service: security
detection:
    selection:
        EventID: 4624
        LogonType: 3
    filter_computer:
        TargetUserName|endswith: '$'
    condition: selection and not filter_computer
level: informational
---
title: One account logs on to many hosts
id: 8c1b5e37-6f2a-4d09-b8e4-3a6c9d2f1e57
status: experimental
description: DE 101 S06 worked detection. Five or more distinct hosts with network logons by one account within 30 minutes.
correlation:
    type: value_count
    rules:
        - de101_s06_network_logon
    group-by:
        - TargetUserName
    timespan: 30m
    condition:
        field: host
        gte: 5
tags:
    - attack.lateral-movement
    - attack.t1021.002
level: medium
```

`host` is the course's field; a real Windows source would need the computer name field mapped to it.

### Why each constant

- **5 distinct hosts.** On the course day no account exceeded three, and staff and service accounts reach a small, stable set of servers. Five leaves a margin above that evidence; it is reviewed if the bank adds servers that many staff use in the same half hour.
- **30 minutes.** Breadth matters when it is fast; an attacker exploring with a stolen credential tends to touch hosts minutes apart. A slower spread is a blind spot (below).
- **Excluding computer accounts.** Computers authenticate to each other constantly; their logons are a different detection's concern.
- **Lowering the account.** The same account can appear in different case; one person should be one group.

### Blind spots

- **Slow movement**, a host every hour or every day.
- **Movement through one host**, such as a jump server, which looks like many logons from one place to one place.
- **Hosts whose logons are not collected**, or are collected into an index the detection does not read.
- **Local accounts**, whose logons do not tell you the same person used them.
- **Logons recorded with `-` as the address**, which hide the source.

### False positives

- Administrators and the bank's monitoring, patching and vulnerability scanning accounts, which legitimately touch many hosts; exclude them by name on an approved list, each with an owner and a review date.
- A new file or print server rollout that briefly sends staff to new hosts.

## Knowledge check

1. A colleague wants to detect Kerberos ticket abuse from the member servers' Security logs, because those are the servers the attacker targets. Why will that not work?

Answer: Event 4769 is written only on domain controllers, which issue the tickets. The member servers record the resulting logons (4624), not the ticket requests, so a ticket detection must read the domain controllers' Security events.

2. Another colleague says "every RC4 ticket is Kerberoasting". Give two reasons why that is wrong.

Answer: First, RC4 tickets can be legitimate: a service account without AES keys, or one whose supported encryption types do not include AES, can receive them where RC4 is still explicitly enabled (the course's reading of the fields on Microsoft's 4769 page, with the default that KB5073381 describes), as old applications often do. Second, the events show only ticket requests; cracking happens offline and intent is not recorded, so the alert can show a pattern, not the attack itself. (A third: an attacker can request AES tickets, so RC4's absence does not mean safety either.)

3. Why should a ticket-burst detection count distinct `ServiceName` values per requester rather than the number of 4769 events?

Answer: Because the behaviour is breadth: one account asking for tickets for many different services. An account that requests a ticket for one service many times produces many events and no breadth; counting events would select it and treat repetition as breadth.

## Key terms

- **Kerberoasting** — ATT&CK T1558.003: requesting Kerberos service tickets for service accounts in order to crack them offline and recover the accounts' passwords; the events show only the requests.
- **Kerberos service ticket** — The ticket a domain controller issues so that an account can use one service, recorded on the domain controller as event 4769.
- **Lateral movement** — An attacker's use of one compromised system or account to reach other systems in the same network.
- **Network logon** — A Windows logon of type 3, in which a user or computer logs on to a computer from the network, for example to open a file share.
- **Service principal name (SPN)** — The name under which a service is registered in a Windows domain, tied to the account that runs it.
- **Ticket encryption type** — The algorithm a Kerberos ticket is encrypted with, recorded in event 4769 as `TicketEncryptionType`, for example `0x12` (AES256) or `0x17` (RC4-HMAC).
- **Ticket-granting ticket (TGT)** — The Kerberos ticket an account holds after it has authenticated, which it presents to request service tickets.

## Summary

- Logon events are written on the computer accessed; Kerberos service ticket events (4769) only on domain controllers. Know which index holds which.
- Movement shows as breadth, an unusual source, or a sequence; build detections around one of them and output the fields the next pivot needs.
- The Kerberoasting signal is one requester, RC4 tickets, many distinct services, a short time. Count services, not events.
- RC4 is a signal, not proof: in the course's reading, an account without AES keys, or one whose supported encryption types do not include AES, can legitimately receive it where RC4 is still explicitly enabled. AES requests escape an RC4 rule (a course statement), newer 4769 fields help where present, and the events never show cracking.
- **Practical takeaway:** name an alert for what its events show, state every constant from your own baseline, and design the output so the analyst can pivot from ticket to host, from account to logon, and from logon to action.

## References

- *Credential Access* (TA0006) and *Lateral Movement* (TA0008), MITRE ATT&CK v20.1, The MITRE Corporation: https://attack.mitre.org/tactics/enterprise/
- *Kerberoasting* (T1558.003) and detection strategy DET0157, MITRE ATT&CK v20.1: https://attack.mitre.org/techniques/T1558/003/ ; https://attack.mitre.org/detectionstrategies/DET0157/
- *SMB/Windows Admin Shares* (T1021.002) and detection strategy DET0530, MITRE ATT&CK v20.1: https://attack.mitre.org/techniques/T1021/002/ ; https://attack.mitre.org/detectionstrategies/DET0530/
- *Domain Accounts* (T1078.002) and detection strategy DET0210, MITRE ATT&CK v20.1: https://attack.mitre.org/techniques/T1078/002/ ; https://attack.mitre.org/detectionstrategies/DET0210/
- *4769(S, F): A Kerberos service ticket was requested*, Microsoft Learn: https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4769
- *How to manage Kerberos KDC usage of RC4 for service account ticket issuance changes related to CVE-2026-20833* (KB5073381, 2026), Microsoft Support: https://support.microsoft.com/help/5073381
- *Audit Kerberos Service Ticket Operations*, Microsoft Learn: https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/audit-kerberos-service-ticket-operations
- *4624(S): An account was successfully logged on*, Microsoft Learn: https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4624
- *Audit Logon*, Microsoft Learn: https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/audit-logon
- *streamstats* command, Splunk Enterprise 10.9 SPL Search Reference, Splunk: https://help.splunk.com/en/splunk-enterprise/search/spl-search-reference/10.9/search-commands/streamstats
- *Sigma correlation rules specification*, v2.1.0 (2025), SigmaHQ: https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-correlation-rules-specification.md

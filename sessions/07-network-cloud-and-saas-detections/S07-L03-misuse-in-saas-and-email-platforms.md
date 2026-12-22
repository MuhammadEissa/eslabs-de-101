# S07-L03 — Misuse in SaaS and email platforms

## Overview

A great deal of what an attacker wants is no longer on a server the organisation runs. It is in mailboxes, document libraries and shared drives hosted by a software provider. There, an intruder with one person's password can quietly forward that person's mail, download a department's files, or share them with the world, all through features built for exactly those purposes. This lesson shows how to read the audit log such a platform keeps, using Microsoft 365 as the worked example, and how to detect the three misuses this objective names: mailbox rules, mass download and external sharing.

## Learning objectives

- **DE101-S07-O3** Detect misuse in SaaS and email platforms: mailbox rules, mass download, external sharing

## 1. The audit log is the only record

**SaaS** (software as a service) is software the organisation uses but does not run: the provider runs the servers, and the customer gets an administration portal and, usually, an audit log. That log is the only record of what happened inside the service. There is no host to put an EDR agent on and no network segment to watch.

**This session's lab data does not include SaaS events.** Everything in this lesson is taught from Microsoft's documentation, and the worked detection at the end has not been run on any course file. The operation and field names below were read on Microsoft's own pages, as recorded in the course's sources.

### The Microsoft 365 unified audit log

Microsoft 365 records user and administrator activity from its services (Exchange Online mail, SharePoint Online and OneDrive document storage, and others) in one **unified audit log**. Each record has a set of common fields; Microsoft's Management Activity API schema names them, including:

| Field | Microsoft's description (abridged) |
|---|---|
| `CreationTime` | "The date and time in Coordinated Universal Time (UTC) when the audit log record was generated." |
| `Operation` | "The name of the user or admin activity", such as `FileDownloaded` or `New-InboxRule` |
| `Workload` | "The Office 365 service where the activity occurred." |
| `UserId` | "The UPN (User Principal Name) of the user who performed the action" |
| `ClientIP` | "The IPv4 or IPv6 address of the device that was used when the activity was logged." |
| `RecordType` | "The type of operation indicated by the record." |
| `ResultStatus` | Whether the action succeeded: Succeeded, PartiallySucceeded or Failed |
| `ObjectId` | For SharePoint and OneDrive, "the full path name of the file or folder accessed by the user" |

The same page adds cautions. `ClientIP` "might be the IP address for a trusted application (for example, Office on the web apps) calling into the service on behalf of a user", not the person's device. In SharePoint, a `UserId` of `app@sharepoint` means the "user" was an application acting with organisation-wide permissions. And two more details matter later. Exchange mailbox records carry the client's address in `ClientIPAddress`, not `ClientIP`. Exchange administrator records carry the arguments of the command that was run in a field called `Parameters`. Before a rule relies on any field, look at a few real records of that operation in your own tenant: the field may be missing, named differently in your SIEM's add-on, or hold its value in a form you did not expect.

### Who collects what

What you can detect depends on which workloads reach your SIEM. The two organisations in this course differ:

- **Gulf Meridian Bank** collects the unified audit log for **SharePoint Online and OneDrive only**, into the index `gmb_m365`, with a delay of 20 to 45 minutes, kept for 180 days. Exchange mailbox audit records (inbox rules, forwarding, mailbox access) and message trace are **not** collected. Request CR-2026-091 to add them was raised on 2026-10-14 and is not yet scheduled.
- **Al Noor Health** collects the Microsoft 365 unified audit log.

So at the bank, today, a detection for malicious inbox rules cannot be written in the SIEM at all. Lesson S07-L05 asks what the bank should do about that; this lesson teaches the detections themselves.

### Other SaaS platforms

The same three questions apply to any SaaS platform's audit log, and every platform answers them differently:

1. **Does it record the activity?** Read the provider's own list of audited activities; do not assume that every action is logged, or logged by default.
2. **How do you get it out?** An API, an export, a connector; at what delay, and kept for how long by the provider.
3. **What does it cost?** Some providers record or keep more for higher licence tiers. Check your own subscription.

## 2. Mailbox rules

An **inbox rule** is a rule in a mailbox that acts on incoming messages automatically: forward them, move them, delete them, mark them as read. Users create them for good reasons. Attackers create them for two bad ones, each with its own ATT&CK sub-technique:

- **To collect.** T1114.003 Email Collection: Email Forwarding Rule (tactic Collection): "Adversaries may set up email forwarding rules to collect sensitive information." A rule that forwards or redirects every message, or every message mentioning payments, to an outside address gives the attacker a copy of the mailbox long after the password is changed.
- **To hide.** T1564.008 Hide Artifacts: Email Hiding Rules (tactic Stealth): "Adversaries may use email rules to hide inbound emails in a compromised user's mailbox." A rule that moves replies from the bank's suppliers, or warnings from the security team, into an obscure folder keeps the real user from noticing a fraud in progress.

### The operations

Microsoft's audit log activities page lists these three Exchange operations for inbox rules, and which one you see depends on how the rule was made:

| Operation | Microsoft's description |
|---|---|
| `New-InboxRule` | "A mailbox owner or other user with access to the mailbox created an inbox rule in the Outlook web app." |
| `Set-InboxRule` | "... modified an inbox rule using the Outlook web app." |
| `UpdateInboxRules` | "... created, modified, or removed an inbox rule by using the Outlook client." |

A detection that watches only one of these sees only one way of making a rule. ATT&CK's detection strategies agree on where to look. DET0576 (for T1114.003) has an Office Suite analytic, AN1591, whose Log Sources table names `m365:unified` with the channel "New-InboxRule, Set-InboxRule", and message trace (`m365:messagetrace`) as a second source for messages that were in fact forwarded. DET0192 (for T1564.008) has an analytic, AN0551, with `m365:unified` "New-InboxRule or Set-InboxRule events recorded in Exchange Online", and a mutable element `SuspiciousKeywords`: "Keywords like 'phish', 'malware', 'suspicious' used in inbox rules to hide emails."

### What makes a rule suspicious

Most rules are harmless. The ones worth an alert usually show one or more of these:

- **The action sends mail outside**: forward, redirect or forward as attachment to an address outside the organisation's domains.
- **The action hides mail**: delete, move to a folder the user rarely opens, or mark as read, especially combined with conditions on words such as "invoice", "payment", "transfer", "security" or "phish".
- **The rule's name is meaningless**: a single character or a few dots, chosen so that it does not stand out in the user's rule list.
- **The context is wrong**: created minutes after a sign-in from a new place or device, by a user who has never made a rule, or for a mailbox that receives payment instructions.

Where those properties are recorded in the audit record (the rule's conditions, actions and target address) depends on the operation and how the rule was made. The schema says Exchange administrator records carry command arguments in `Parameters`; for rules made in the Outlook client, check real records in your tenant before writing a condition on them. The pages read for this course do not settle it.

### Context that helps

A rule on its own is ambiguous. Joined with a sign-in record it becomes much clearer. The Entra ID sign-in log gives `UserPrincipalName`, `IPAddress`, `Location`, `AppDisplayName` and `ClientAppUsed` for the sign-in that preceded the rule. A rule created from an address and country the user has never signed in from, within minutes of that sign-in, is a strong lead.

## 3. Mass download

**Mass download** is one account downloading far more files, in a short time, than it normally does. It is how collection looks in a document platform: a departing employee taking a team's work, or an intruder with a stolen session emptying a finance site before the account is locked.

The operations, from Microsoft's activities page:

- `FileDownloaded`: "User downloads a document from a site."
- `FileSyncDownloadedFull`: "User downloaded a file to their computer from a SharePoint document library or OneDrive using OneDrive sync app (OneDrive.exe)."

The second matters because a sync client is a quiet way to download everything: point it at a library and every file arrives on the laptop, as many sync records rather than browser downloads. A detection that counts only `FileDownloaded` misses it.

ATT&CK maps this to T1530 Data from Cloud Storage (Collection). Its strategy, DET0484, has an analytic (AN1329) with the source `m365:unified` and the channel "FileAccessed, FileDownloaded, ConsentGranted", and another (AN1330) pairing `AnonymousLinkCreated` with `FileDownloaded`. For SharePoint specifically there is T1213.002 Data from Information Repositories: Sharepoint, whose analytic AN1380 lists `FileAccessed`, `FileDownloaded` and `SearchQueried` with mutable elements `TimeWindow` and `DownloadThreshold`. Of those operation names, this course found `FileAccessed` ("User or system account accesses a file") and `FileDownloaded` on Microsoft's own activities page; `ConsentGranted` and `SearchQueried` were not found there, so read Microsoft's list before you use them.

### Count against the person, not against everyone

How many downloads is "mass"? There is no right number for an organisation, because a records officer, a lawyer preparing a case and a branch teller download very different amounts. Three ways to set the line, in order of effort:

1. **One fixed threshold** for everyone: simple, noisy for heavy users and blind for light ones.
2. **A threshold per role or team**, from a few weeks of history.
3. **A per-user baseline**: alert when a user downloads several times their own usual hourly maximum. Session 09 builds baselines like this properly.

Whichever you choose, record the constant with its assumption and evidence, as Lesson S04-L05 taught. A threshold you have not measured is "assumed, not yet measured", and should be written as such.

## 4. External sharing

Document platforms let users share in several ways, and the audit log names each one differently. From Microsoft's activities page:

| Operation | What it means |
|---|---|
| `AnonymousLinkCreated` | "User created an anonymous link to a resource. Anyone with this link can access the resource without having to be authenticated." |
| `SharingInvitationCreated` | "User shared a resource in SharePoint or OneDrive with a user who isn't in your organization's directory." |
| `CompanyLinkCreated` | "User created a company-wide link to a resource. Company-wide links can only be used by members in your organization. They can't be used by guests." |
| `SharingSet` | "User (member or guest) shared a file, folder, or site in SharePoint or OneDrive with a user in your organization's directory." |

Read by risk, the order is roughly: an anonymous link (anyone who has it, no sign-in), then an invitation to someone outside the directory, then a company-wide link, then sharing with a named person inside. A detection for external sharing therefore starts from the first two, and narrows by **what** was shared: a sensitive site, a folder of customer data, a file whose name matches a payment or patient pattern. A lookup of sensitive sites and their owners, maintained by the collaboration team, turns a noisy detection into a precise one.

Two combinations are stronger than either half:

- **A link, then downloads from a new place.** ATT&CK's AN1330 describes "Internal user account accesses shared links outside org followed by mass file download". An anonymous link followed by downloads from addresses never seen for that user is a lead whatever the volume.
- **Sharing in a burst.** One user sending dozens of external invitations in an hour is not ordinary collaboration.

Exfiltration through the platform itself is ATT&CK's T1567 Exfiltration Over Web Service; its detection strategy, DET0548, includes a SaaS analytic for unusual upload activity in `m365:unified`.

## 5. Making SaaS detections work

Four practical limits decide whether these detections fire in time.

- **Latency.** At the bank the unified audit log arrives 20 to 45 minutes after the activity. A forwarding rule may already have sent a morning's mail by the time an alert fires. Plan the response around that delay.
- **Coverage.** Check which workloads arrive. The bank has SharePoint and OneDrive; a mailbox rule there is invisible to the SIEM.
- **Identity.** `UserId` is the account, not the person, and in SharePoint it can be `app@sharepoint`, an application acting for a user. `ClientIP` may be the address of a Microsoft application acting for the user, not the user's device.
- **Ownership.** The collaboration team owns the platform and its settings, and often has the fastest response: removing a rule, revoking a link, signing a user out. Write the runbook with them.

## Worked detection

### Requirement

Notice one account downloading an unusually large number of files from SharePoint or OneDrive within one hour, by browser or by the sync client. This is T1530 Data from Cloud Storage (Collection).

### Data source and fields

The Microsoft 365 unified audit log, SharePoint and OneDrive workloads, as the bank collects it in `gmb_m365`. Fields used: `Operation`, `UserId`, `ClientIP`, `Workload`, `CreationTime` (taken as the event time), all among the fields the bank's inventory lists as used. **No SaaS events are in this session's files, so this logic has not been run on any data, and it selects nothing on the course dataset because there is nothing to select.** That is a reason to test it, not a reason to trust it: Session 08 covers testing a detection with simulated activity.

### Logic

The search keeps the two download operations, groups them into hours per account, and keeps accounts above the threshold, with the number of distinct source addresses as context.

```spl
index=gmb_m365 Operation IN ("FileDownloaded", "FileSyncDownloadedFull")
| eval account=lower(UserId)
| bin _time span=1h
| stats count as downloads dc(ClientIP) as addresses values(Workload) as workloads values(Operation) as operations by _time account
| where downloads>=300
| eval severity=if(addresses>1, "high", "medium"), mitre_technique="T1530"
| table _time account downloads addresses workloads operations severity mitre_technique
```

### Sigma rule

A base rule selects the downloads; a correlation rule counts them per account per hour. The `logsource` values are the course's own choice, not checked against Sigma's taxonomy, and neither rule has been converted.

```yaml
title: SharePoint or OneDrive file download
id: 2c7b9e04-6d1a-4f83-b5e2-8a9d0c3f1e76
name: de101_s07_m365_download
status: experimental
description: DE 101 S07 worked detection, base rule. Browser and sync-client downloads.
logsource:
    product: m365
    service: audit
detection:
    selection:
        Operation:
            - FileDownloaded
            - FileSyncDownloadedFull
    condition: selection
level: informational
---
title: Mass download by one account in one hour
id: 7e1d3a58-0b94-4c26-9f7a-4b2e6d8c1a03
status: experimental
description: DE 101 S07 worked detection. 300 or more downloads by one account in one hour. The threshold is assumed, not measured. Grouped by UserId as recorded; the SPL lowers UserId first, so one known difference is an account whose UserId appears in more than one letter case.
correlation:
    type: event_count
    rules:
        - de101_s07_m365_download
    group-by:
        - UserId
    timespan: 1h
    condition:
        gte: 300
tags:
    - attack.collection
    - attack.t1530
level: medium
```

### Why each constant

- **300 downloads.** Assumed, not yet measured. It is a placeholder for the bank to replace with the measured hourly maximum of its heaviest ordinary users, which nobody has yet computed. Until then the record says so, with a review date.
- **One hour, fixed buckets.** Matches the bank's 15-minute collection interval with room for its 20 to 45 minutes of delay. A burst across a bucket edge is split, as Lesson S04-L01 showed.
- **Two operations.** Browser downloads and the sync client; counting only one leaves the other open.
- **Severity by addresses.** Downloads from more than one address in the same hour for one account are harder to explain innocently.

### Blind spots

- **Slow collection**: a few dozen files an hour for a week never reaches 300 in one hour.
- **Activity recorded under an application's identity**, such as `app@sharepoint`, instead of the user's.
- **Workloads not collected**, such as Exchange at the bank: attachments taken from mail are not seen.
- **Reads and previews**, if the platform records them under operations this rule does not count.

### False positives

- A new laptop's first sync of a user's libraries.
- A migration, a legal hold export or a records officer's routine archive work.
- Staff preparing for an audit or a regulator's request.

## Knowledge check

1. Why can Gulf Meridian Bank's SIEM not detect a malicious inbox rule today, even though it collects the Microsoft 365 unified audit log?

Answer: The bank collects only the SharePoint Online and OneDrive workloads. Exchange mailbox audit records, which include inbox rules, forwarding and mailbox access, and message trace are not collected; the request to add them (CR-2026-091) is not yet scheduled.

2. Why is a per-user baseline usually better than one fixed threshold for everyone in a mass download detection?

Answer: Download volumes vary enormously by role, so one fixed number is noisy for heavy users and blind for light ones. Comparing each account with its own normal maximum catches a large change for that person, at the cost of storing and maintaining the history.

3. A malicious inbox rule can serve two different ATT&CK sub-techniques. Which are they, and what in the rule tells them apart?

Answer: T1114.003 Email Forwarding Rule (Collection), when the rule forwards or redirects messages to an outside address, and T1564.008 Email Hiding Rules (Stealth), when it deletes, moves or marks messages as read so that the user does not see them. The rule's action decides which; one rule can do both.

## Key terms

- **External sharing** — Making a file, folder or site available to people outside the organisation's directory, by an invitation or a link that does not require sign-in.
- **Inbox rule** — A rule in a mailbox that acts automatically on incoming messages, for example by forwarding, moving, deleting or marking them as read.
- **Mass download** — One account downloading far more files in a short period than it normally does.
- **SaaS (software as a service)** — Software an organisation uses but does not run; the provider runs it and offers an administration portal and usually an audit log.
- **Unified audit log** — Microsoft 365's single audit log of user and administrator activity across its services, such as Exchange Online, SharePoint Online and OneDrive.

## Summary

- In a SaaS platform the provider's audit log is the only record; check what it records, how you collect it, with what delay, and at what licence tier.
- Mailbox rules serve collection (forwarding) and stealth (hiding); watch every operation that creates or changes them, including the Outlook client's, and judge a rule by its action, its conditions and its context.
- Mass download needs every download path, including the sync client, and a threshold measured per user or role rather than guessed.
- External sharing runs from anonymous links and outside invitations (highest risk) to internal shares; narrow by what was shared, and combine sharing with downloads from new places.
- **Practical takeaway:** before writing a SaaS detection, confirm the workload reaches your SIEM, read real records of the operation, and write down the delay the response must live with.

## References

- *Audit log activities*, Microsoft Purview, Microsoft Learn (updated 2026): https://learn.microsoft.com/en-us/purview/audit-log-activities
- *Office 365 Management Activity API schema*, Microsoft Learn: https://learn.microsoft.com/en-us/office/office-365-management-api/office-365-management-activity-api-schema
- *SigninLogs table reference*, Microsoft Learn: https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/signinlogs
- *Email Collection: Email Forwarding Rule* (T1114.003), MITRE ATT&CK v20.1: https://attack.mitre.org/techniques/T1114/003/
- *Email Forwarding Rule Abuse Detection Across Platforms* (DET0576), MITRE ATT&CK v20.1: https://attack.mitre.org/detectionstrategies/DET0576/
- *Hide Artifacts: Email Hiding Rules* (T1564.008), MITRE ATT&CK v20.1: https://attack.mitre.org/techniques/T1564/008/
- *Detection Strategy for Email Hiding Rules* (DET0192), MITRE ATT&CK v20.1: https://attack.mitre.org/detectionstrategies/DET0192/
- *Data from Cloud Storage* (T1530), MITRE ATT&CK v20.1: https://attack.mitre.org/techniques/T1530/
- *Multi-Platform Cloud Storage Exfiltration Behavior Chain* (DET0484), MITRE ATT&CK v20.1: https://attack.mitre.org/detectionstrategies/DET0484/
- *Data from Information Repositories: Sharepoint* (T1213.002), MITRE ATT&CK v20.1: https://attack.mitre.org/techniques/T1213/002/
- *Sigma correlation rules specification*, v2.1.0 (2025), SigmaHQ: https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-correlation-rules-specification.md

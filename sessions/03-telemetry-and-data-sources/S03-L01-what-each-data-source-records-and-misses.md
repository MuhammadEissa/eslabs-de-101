# S03-L01 — What each data source records and misses

## Overview

A detection can only find what the data records, and every data source records less than its name suggests. "We collect Windows logs" can mean anything from every process start with its full command line to logons only. This lesson goes through the major sources a SOC relies on, and for each one asks two questions: what does it record when it is configured to, and what does it miss, either by design or because of a setting nobody changed.

## Learning objectives

- **DE101-S03-O1** Describe what each major source records and misses: Windows Security and Sysmon, EDR, Linux auditd, DNS, proxy, firewall, identity provider, cloud audit logs

## 1. Telemetry, and the setting behind every event

**Telemetry** is the data that systems produce about their own activity and send somewhere it can be searched: event logs, audit records, connection records, sign-in records. In this course a **log source** is one stream of that telemetry as the SIEM receives it, such as "Windows Security events from the member servers" or "the web proxy's request log". The data source of Lesson S01-L02 is the kind of record; the log source is where and how your organisation actually collects it.

You already read these sources every day in triage. What changes as a detection engineer is the question you ask of them. An analyst asks "what does this event say?". An engineer asks "what would this source have written if the behaviour had happened, and would it have reached me?". The second question has three parts that this session keeps separate:

1. **What can the source record?** This is a property of the product: the events it is able to write and the fields in them.
2. **What is it set to record?** Almost every source records only what its configuration asks for. A Windows audit subcategory that is not enabled, a Sysmon event type that the configuration file leaves out, or a Linux audit rule nobody wrote means the event is never created. Nothing is lost later, because nothing existed.
3. **What arrives, from where, and when?** A source that is perfectly configured on half the hosts, or that arrives an hour late, or whose parser drops a field, is a gap of a different kind. Lesson S03-L04 deals with these.

**Visibility** is the word this course uses for the result: a behaviour is visible to the SOC when some log source records it, on the systems where it happens, with the fields a detection needs, in time to act. The rest of this lesson is about the first two parts of that sentence, source by source.

One habit makes this work faster: for every source, find the setting that decides what it records, and write down its current value. "We have Sysmon" is a claim. "Sysmon configuration version 3.2 includes process creation and file creation in the Downloads folder" is a fact you can audit.

## 2. Windows Security event log and Sysmon

### Windows Security: one subcategory, a fixed set of events

The Windows Security log is written by Windows itself. What it writes is controlled by the **audit policy**, which is divided into **audit subcategories**. Each subcategory switches on a fixed set of events, for success, for failure or for both. Microsoft documents each subcategory on its own page, and the descriptions follow one pattern: Audit Process Creation, for example, "determines whether the operating system generates audit events when a process is created (starts)". If the subcategory is not enabled on a computer, that computer never generates the event.

These are the subcategories this session uses, with the events Microsoft lists for each:

| Audit subcategory | Events (from Microsoft's pages) | Microsoft's volume note |
|---|---|---|
| Audit Logon | 4624 successful logon, 4625 failed logon, 4648 logon with explicit credentials, 4675 SIDs filtered | "Low on a client computer"; "Medium on a domain controllers or network servers" |
| Audit Credential Validation | 4774 to 4777, including 4776 for credential validation | not used in this lesson |
| Audit Process Creation | 4688 new process, 4696 primary token assigned | "Medium to High, depending on the process activity on the computer" |
| Audit Security System Extension | includes 4697 service installed | not used in this lesson |
| Audit Other Object Access Events | 4698 to 4702 (scheduled task created, deleted, enabled, disabled, updated), plus COM+ and filtering platform events | "Low" |

Three facts from those pages change how you read a Windows inventory.

**Where an event is written.** Logon events "occur on the computer that was accessed". Microsoft's example: "For a network logon, such as accessing a share, events are generated on the computer that hosts the resource that was accessed." Collecting the Security log from domain controllers alone therefore does not give you logons to member servers. As Lesson S01-L04 showed, the domain controller is authoritative for validating domain-account credentials, but the logon session itself is recorded where it was created.

**Optional detail inside an event.** Event 4688 has a `CommandLine` field, and it is empty unless a separate policy setting is enabled: *Administrative Templates\System\Audit Process Creation\Include command line in process creation events*. Enabling Audit Process Creation gives you the program that started; only the second setting gives you what it was told to do. A process creation source without command lines can show that PowerShell ran, but not with which arguments.

**Failure events do not always exist.** Microsoft notes that Audit Process Creation "doesn't have Failure events", while Audit Logon recommends both success and failure. An inventory line that says "Process Creation (Success, Failure)" is not wrong, but the failure half adds nothing.

### Sysmon: a configuration file decides everything

**Sysmon** (System Monitor) is a Microsoft Sysinternals tool: "a Windows system service and device driver" that logs "system activity to the Windows event log", in the Sysmon Operational log. At the time of writing (Dec 2026) Microsoft lists it for Windows 11 and higher and Windows Server 2019 and higher. Its event types include process creation (event 1), network connection (3), image loaded (7), file create (11), registry events (12 to 14), DNS query (22) and others up to 29.

Sysmon records what its **configuration file** tells it to. The file holds a filter for each event type, with `include` and `exclude` rules; in Microsoft's words, "You can filter the output on the host reducing the data to collect." An event type with an `include` filter logs only what matches, and "exclude matches take precedence". Some types are off unless the configuration turns them on: the network connection event "is disabled by default", as is image loading, which Microsoft warns "will generate a significant amount of logging" if collected in full. Microsoft's own example of a default installation is "process images hashed with SHA1 and no network monitoring".

What Sysmon gives you that the Security log does not: process creation "with full command line for both current and parent processes", file hashes (SHA1 by default; MD5, SHA256 or IMPHASH if configured), a process GUID that survives process ID reuse, and network connections linked to the process that made them. What it misses:

- **Anything the configuration leaves out.** A configuration written to keep volume down may include process creation for every program but file creation only in two folders, and no DNS queries at all. Read the configuration, not the product page.
- **Hosts it is not installed on**, and hosts older than the supported versions.
- **Analysis.** Microsoft states that "Sysmon does not provide analysis of the events it generates, nor does it attempt to hide itself from attackers." It records; your detections decide.

Sysmon event timestamps "are in UTC standard time". Keep that in mind for Lesson S03-L04.

## 3. EDR and Linux auditd

### EDR: what the product sees against what you receive

**EDR** (endpoint detection and response) is a category of commercial endpoint agent, not one product. No vendor's documentation was checked for this course, so what follows is the course's own description of what the category typically offers, not a statement about any product. An EDR agent usually records process, file, network and registry activity on the endpoint, keeps that telemetry in the vendor's console for a period, raises its own detections, and lets responders isolate a host or end a process.

For a detection engineer the important question is not what the agent sees but what reaches the SIEM. Common arrangements are:

- **Detections only.** The SIEM receives the EDR's alerts (name, severity, host, file) but not the telemetry behind them. You can correlate the EDR's verdicts with other sources, but you cannot write your own detection on its process data in the SIEM.
- **Telemetry streaming.** Some or all raw telemetry is sent on, often as a separately licensed feature, and at a volume that has to be paid for.
- **Console search only.** The telemetry can be searched in the vendor's console, by hand, for as long as the console keeps it.

So an inventory that says "EDR on every endpoint" tells you about protection and about what responders can see in the console. It does not tell you that your SIEM detections can read endpoint process data. Ask which of the three arrangements is in place, and record the console's retention.

### Linux auditd: rules or nothing

The Linux audit system is the kernel's auditing framework with the **audit daemon (auditd)** in user space, maintained as the linux-audit project. It records what its **audit rules** ask for. The project's man page for `audit.rules` says the rules "come in 3 varieties": control rules that configure the audit system, file system rules ("sometimes called watches") and system call rules.

- A **watch** records access to a named file or directory, with the kinds of access you choose: read, write, execute or attribute change. The man page's example watches `/etc/shadow` for writes and attribute changes.
- A **syscall rule** records calls the kernel makes on behalf of programs, in the general form `-a action,list -S syscall -F field=value -k keyname`. Program starts are recorded through the `execve` system call, which "executes the program referred to by path" (Linux man-pages). On systems that run both 32-bit and 64-bit programs, the man page says a rule needs one version with `-F arch=b32` and one with `-F arch=b64`.
- A **key** (`-k`) labels a rule so you can find its events later. The man page's advice: "use keys in both the watches and system call rules to give the rule a meaning."

Here is a rule written in that documented general form, recording every 64-bit program start with the key `exec`; it has not been tested:

```text
-a always,exit -F arch=b64 -S execve -k exec
```

What auditd misses is everything without a rule. A host with watches on three sensitive files records changes to those files and nothing about the programs that ran. Two further points from the project's documentation:

- Syscall rules have a price: "it is very important to only use syscall rules when you have to since these affect performance." This is why many systems run with few of them.
- On many systems auditd is installed with an `-a never,task` rule which, in the auditctl man page's words, "causes every new process to skip all audit rule processing". If rules that should match produce nothing, look for it in the loaded rule list (`auditctl -l`).

Even with no rules loaded, some events are still written; the man page gives logon and logoff as the example of events sent "as a convenience". A Linux host in an inventory with "auditd: enabled" may therefore produce logon records and nothing else.

Audit records can carry the **audit user ID** (`auid`), which the auditctl man page defines as "the original ID the user logged in with". That is what lets a detection tie a command to the person who first logged in, not only to the account the command ran as.

## 4. DNS, proxy and firewall logs

These three are named after the role of the device, not a product, and every product writes them differently. Field names, formats and options **depend on the product**, so this section describes what each kind of log can and cannot contain in principle. Check your own product's documentation for the fields and settings.

**DNS logs.** A DNS server that logs queries can record which client asked for which name, the query type and the answer. That is the best record of what names your hosts look up, and it sees lookups even for connections that are later blocked. What it misses:

- **Vantage point.** A server only logs the queries it receives. If workstations ask an internal server that forwards to an upstream resolver, the upstream resolver sees the internal server as the client, not the workstation.
- **Query logging is often off**, or limited to errors, because of volume. Check the setting before assuming it exists.
- **Lookups that do not reach your servers**: hosts configured with an outside resolver, or names resolved by other means.

An endpoint can also record its own lookups: Sysmon's event 22 "is generated when a process executes a DNS query, whether the result is successful or fails, cached or not", which adds the process that asked. It exists only where Sysmon runs and the configuration includes it.

**Web proxy logs.** A proxy that clients use for web traffic can record the user (if it authenticates them), the client address, the destination host, the URL, the method, the response status, the bytes in each direction and its own category for the site. What it misses:

- **Traffic that does not use the proxy**: hosts or applications that go direct, or protocols the proxy does not handle.
- **Encrypted detail.** For HTTPS, the proxy sees the destination name, but the full URL path and the content only if it inspects (decrypts) the traffic; many organisations exempt some site categories from inspection.
- **The process.** The proxy knows the client host and perhaps the user, not the program that made the request.

**Firewall logs.** A firewall can record each connection it allows or denies: source and destination address and port, protocol, bytes and the rule that decided. What it misses:

- **Anything that does not cross it.** An internet-edge firewall does not see traffic between two internal hosts.
- **Who and what.** A connection record has addresses, not users, processes or domain names. Address translation can also hide the internal address unless the log records it before translation.
- **Content.** The firewall records that 40 MB went to an address on port 443, not what it was.

The pattern is the same for all three: each sees only what passes the point where it sits, and records addresses and names rather than people and programs. Endpoint sources answer "which process?"; network sources answer "where did it go, and how much?". A good detection often needs one of each.

## 5. Identity provider sign-in logs and cloud audit logs

### Identity provider sign-in logs

An **identity provider (IdP)** is the service that authenticates users for many applications, such as Microsoft Entra ID. Its **sign-in log** records each attempt to sign in. Microsoft's `SigninLogs` table, as documented for Azure Monitor Logs, includes `CreatedDateTime` ("The date and time the sign-in was initiated", "always in UTC"), `UserPrincipalName`, `IPAddress`, `ResultType` ("0 indicates success; other values are failures"), `AppDisplayName`, `Location` (a two-letter country code), `ConditionalAccessStatus` and `ClientAppUsed`. The `IsInteractive` column marks whether the user provided an authentication factor or a client signed in on their behalf with a token. Microsoft notes that risk fields such as `RiskLevelDuringSignIn` carry detail only for Premium P2 customers, and `MfaDetail` is marked deprecated.

What a sign-in log misses: what the user did after signing in (that is in each application's own audit log, such as the Microsoft 365 unified audit log), and sign-ins to systems that do not use this identity provider. It also arrives by whatever route your SIEM collects it, which may be slower than the sign-ins themselves; Lesson S03-L04 measures that.

### Cloud audit logs

A **cloud audit log** records calls to a cloud provider's management interface. Two providers' own pages make the same key distinction, between the **control plane** (managing resources) and the **data plane** (using them).

**AWS CloudTrail.** AWS describes **management events** as "visibility into management operations that are performed on resources in your AWS account. These are also known as control plane operations", for example IAM `AttachRolePolicy` or CloudTrail's own `CreateTrail`. Sign-ins to the console appear as a management event too: "CloudTrail logs the `ConsoleLogin` event." **Data events** "provide information about the resource operations performed on or in a resource", such as reading an object from S3 with `GetObject`. The default matters: "By default, trails and event data stores log management events and don't include data or Insights events", and "Additional charges apply for data events." Each record carries fields such as `eventTime`, `eventName`, `eventSource`, `userIdentity`, `sourceIPAddress` and `errorCode`. A default trail therefore shows that someone changed a bucket's policy, and not that someone downloaded every object in it.

**Azure activity log.** Microsoft describes the activity log as a record of "management operations", "also called control plane operations"; "Resource logs capture data plane operations" and "aren't collected by default and require configuration with a diagnostic setting." Three more statements from the same page shape what you can detect:

- "The activity log doesn't typically capture read operations."
- "Activity Log isn't an authentication or authorization audit log": requests rejected during authentication or authorisation before an operation starts produce no entry.
- "Azure retains activity log events for 90 days and then deletes them"; longer retention needs a diagnostic setting, for example to a Log Analytics workspace, where the entries are in the `AzureActivity` table. Microsoft states entries are "usually available for analysis and alerting within 3 to 20 minutes of the event occurring", before your own collection adds its delay.

Activity log records carry fields such as `caller`, `operationName`, `status` and `resourceId`, and operations have names like `Microsoft.Authorization/roleAssignments/write`.

## 6. The whole picture on one page

| Source | Records (when configured) | Commonly misses | The setting that decides |
|---|---|---|---|
| Windows Security | Logons, process starts, service installs, scheduled tasks and more, by subcategory, on the computer where they happen | Any event whose subcategory is off; 4688 command lines unless the extra policy is set; logons to hosts you do not collect from | Audit policy (subcategories) and the command-line policy |
| Sysmon | Process starts with full command lines and hashes, network connections, file, registry, DNS and more | Whatever the configuration excludes; hosts without it; network connections unless turned on | The configuration file |
| EDR | Rich endpoint telemetry in the vendor console; the product's own detections (course description) | In the SIEM, often everything except the detections | The integration and its licence |
| Linux auditd | File access through watches; program starts and other system calls through syscall rules | Everything without a rule; everything if a never,task rule is first | The loaded rule set |
| DNS server | Client, name, type, answer | Clients hidden behind forwarders; lookups that bypass it; logging off | Query logging settings (product-specific) |
| Web proxy | User, host, URL, bytes, category | Direct traffic; URL paths of uninspected HTTPS; the process | Proxy logging and inspection settings (product-specific) |
| Firewall | Addresses, ports, bytes, decision at its boundary | Internal traffic, users, processes, names, content | Logging settings per rule (product-specific) |
| IdP sign-in log | Each sign-in attempt and its result | What happened after sign-in; other identity systems | Export of the sign-in log to your SIEM |
| Cloud audit log | Control plane actions with identity and source | Data plane actions unless enabled (and paid for); for Azure, rejected requests and most reads | Trail or diagnostic settings |

Read every row as a pair: what the source can give you, and the setting that decides whether it does. When you inherit an inventory, the right-hand column is where the gaps hide.

## Knowledge check

1. A colleague installs Sysmon on a test server with no configuration file and asks why no network connection events appear. What do you tell them?

Answer: That Sysmon's network connection event (3) is disabled by default; Microsoft's own example of a default installation is SHA1 hashing "and no network monitoring". The configuration file must include the NetworkConnect event, ideally with filters so that the volume stays manageable.

2. An internet-edge firewall log shows a workstation's address sending 300 MB to an external address on port 443. Which two things that an investigation needs can this record not tell you, and where would you look for them?

Answer: It cannot tell you which program sent the data or which user was behind it (and not what the data was). The process comes from an endpoint source such as Sysmon network connection events or EDR telemetry; the user may come from the proxy log, if the traffic went through it, or from logon records for that workstation.

3. A cloud engineer reads a secret from an Azure key vault. Would you expect the subscription's activity log to show it?

Answer: Not by default. Microsoft classes getting a secret from a key vault as a data plane operation, recorded in resource logs, which are not collected unless a diagnostic setting is configured; the activity log records control plane (management) operations and does not typically capture reads.

## Key terms

- **Audit policy** — The Windows settings that decide which security events a computer writes to its Security log, divided into audit subcategories.
- **Audit rule** — A Linux audit system instruction that tells the kernel what to record; rules are control rules, file watches or system call rules.
- **Audit subcategory** — One switch in the Windows advanced audit policy, such as Audit Logon, that turns on a fixed set of Security events for success, failure or both.
- **auditd** — The Linux audit daemon, which receives audit records from the kernel and writes them to the audit log according to the loaded audit rules.
- **Cloud audit log** — A cloud provider's record of calls to its management interface, such as AWS CloudTrail or the Azure activity log.
- **Control plane** — The operations that create, configure and delete cloud resources, recorded by default in AWS CloudTrail management events and the Azure activity log.
- **Data plane** — The operations performed on or in a cloud resource, such as reading an object or a secret, recorded only when data events or resource logs are enabled.
- **EDR (endpoint detection and response)** — A category of commercial endpoint agent that records endpoint activity, raises its own detections and lets responders act on the host.
- **Identity provider (IdP)** — The service that authenticates users for many applications, such as Microsoft Entra ID.
- **Log source** — One stream of telemetry as the SIEM receives it, defined by the system it comes from, what is collected and where it lands.
- **Sign-in log** — An identity provider's record of each attempt to sign in, with the account, source, application and result.
- **Sysmon (System Monitor)** — A Microsoft Sysinternals service and driver that records process, network, file, registry and other activity to the Windows event log, as its configuration file directs.
- **Telemetry** — The data systems produce about their own activity and send to where it can be searched, such as event logs, audit records and connection records.
- **Visibility** — The state in which a behaviour is recorded by some log source, on the systems where it happens, with the fields a detection needs, in time to act.
- **Watch** — A Linux audit file system rule that records access to a named file or directory.

## Summary

- Every source records only what it is set to record. For each source, find the setting that decides (audit subcategory, configuration file, audit rules, trail or diagnostic settings) and write down its current value.
- Windows writes an event only if its audit subcategory is enabled, on the computer where the activity happened; 4688 command lines need a separate policy setting.
- Sysmon and auditd record what their configuration or rules include; EDR telemetry often stays in the vendor's console; network logs see only what passes their point and record addresses, not people or programs.
- Cloud audit logs record control plane actions by default; data plane actions need data events or resource logs, which cost more.
- **Practical takeaway:** for each source in your SOC, write one line: what it can record, what it is set to record, and the setting that decides.

## References

- *Audit Process Creation*, Microsoft Learn (Windows security auditing reference): https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/audit-process-creation
- *Audit Logon*, Microsoft Learn (Windows security auditing reference): https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/audit-logon
- *Audit Other Object Access Events*, Microsoft Learn (Windows security auditing reference): https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/audit-other-object-access-events
- *4688(S): A new process has been created*, Microsoft Learn: https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4688
- *Sysmon*, Microsoft Sysinternals (published December 2026): https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon
- *audit.rules(7)* and *auditctl(8)*, linux-audit project: https://github.com/linux-audit/audit-userspace/tree/master/docs
- *execve(2)*, Linux man-pages 6.20: https://man7.org/linux/man-pages/man2/execve.2.html
- *SigninLogs* table reference, Microsoft Learn (Azure Monitor): https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/signinlogs
- *Logging management events* and *Logging data events*, AWS CloudTrail User Guide: https://docs.aws.amazon.com/awscloudtrail/latest/userguide/logging-management-events-with-cloudtrail.html and https://docs.aws.amazon.com/awscloudtrail/latest/userguide/logging-data-events-with-cloudtrail.html
- *Activity Log in Azure Monitor*, Microsoft Learn: https://learn.microsoft.com/en-us/azure/azure-monitor/platform/activity-log

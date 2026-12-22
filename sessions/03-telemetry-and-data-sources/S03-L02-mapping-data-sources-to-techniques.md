# S03-L02 — Mapping data sources to techniques

## Overview

A detection requirement names a behaviour; a log inventory names sources. Between the two sits a question that teams often answer by instinct: can this source reveal this technique at all? This lesson gives you a method for answering it on evidence, using ATT&CK's own model of detection data, and shows why a technique can be "covered" on a coverage map while being invisible in practice.

## Learning objectives

- **DE101-S03-O2** Map data sources to the techniques they can and cannot reveal

## 1. From technique to trace

Session 02 introduced MITRE ATT&CK as the vocabulary for behaviours. At the time of writing (Dec 2026) the current version is **ATT&CK v20.1** (13 October 2026). Since version 18 (October 2025), ATT&CK has described how to detect a technique through a chain of objects:

- a **technique** (for example T1059.001 PowerShell);
- one or more **detection strategies** (identifiers `DET####`), which ATT&CK describes as "high-level approaches for detecting specific adversary techniques";
- platform-specific **analytics** (`AN####`), which "contain platform-specific detection logic";
- **data components** (`DC####`), which "identify the specific properties/values relevant to detecting a given ATT&CK technique or sub-technique."

The older "data sources" objects were deprecated in v18 and kept only for reference. When this course says data component, it means the ATT&CK object; when it says log source, it means a stream your SIEM actually receives (Lesson S03-L01).

As Lesson S02-L01 showed, the place to start is the detection strategy's page. Each analytic on it has a **Log Sources** table with three columns: the data component, a log source name and a channel. For T1053.005 Scheduled Task, for example, the strategy is **DET0441** "Detection of Suspicious Scheduled Task Creation and Execution on Windows", and its analytic AN1221 lists these rows:

| Data component | Name | Channel |
|---|---|---|
| Scheduled Job Creation (DC0001) | WinEventLog:Security | EventCode=4698 |
| Scheduled Job Modification (DC0012) | WinEventLog:Security | EventCode=4702 |
| Process Creation (DC0032) | WinEventLog:Sysmon | EventCode=1 |
| File Creation (DC0039) | WinEventLog:Sysmon | EventCode=11 |
| Windows Registry Key Modification (DC0063) | WinEventLog:Sysmon | EventCode=13, 14 |

That table is the bridge between a technique and your inventory: it says which kinds of data the analytic reads and which ATT&CK log source labels carry them. A data component also has its own page; the page for **DC0032 Process Creation** defines it as "the event in which a new process (executable) is initialized by an operating system" and lists log sources from several platforms, among them `auditd:SYSCALL` with "execve".

The Name and Channel columns are ATT&CK's own labels and event codes, as Session 02 warned: check each against the product's documentation and translate it into the names your SIEM uses. And ATT&CK tells you what kind of data would help, not whether your copy of it exists: AN1221 lists 4698, but a server whose audit policy omits Audit Other Object Access Events never writes 4698 at all. Closing that distance is what the rest of this lesson, and this session, is about.

## 2. A method: steps, traces, sources, conditions

The method has four columns. It works for any technique and any inventory.

1. **Steps.** Break the technique into what the attacker actually does, in the order they do it. "Remote Desktop Protocol" is a name; "authenticate to the target over RDP, create a session, run programs in it" are steps.
2. **Traces.** For each step, ask where it leaves a record and what kind of record: a logon session on the target, a connection across a network boundary, a process start on a host, an API call at a cloud provider. Take the data components from the Log Sources table of the technique's detection strategy, and add any trace the strategy does not list as your own addition, marked as such.
3. **Sources.** For each trace, list the log sources that could record it, from Lesson S03-L01's table and your inventory.
4. **Conditions.** For each source, write the conditions under which it does record the trace: the subcategory, configuration entry or rule that must be on; the hosts it must cover; the fields that must be present; the vantage point it needs.

The result is a **visibility map**: for each technique, which sources can reveal which steps, under which conditions. It is different from a coverage map (Session 02), which records which detections exist. A coverage map says "we have a rule"; a visibility map says whether the rule has anything to read.

Apply it in three degrees, not two:

- **Direct.** The source records the step itself. A 4697 event records a service being installed.
- **Indirect.** The source records a consequence or a side effect. A Sysmon registry event for the services key, or a process start of the service's program, shows a service exists without recording its installation.
- **None.** The source cannot see the step, however it is configured, because the step does not pass through it.

Indirect visibility is real but weaker: the detection must reason from the side effect, and the attacker may avoid it. Record which degree you are relying on.

## 3. Three worked mappings

These three techniques are not in this session's lab. Each shows a different reason a source can or cannot reveal a technique.

### T1021.001 Remote Services: Remote Desktop Protocol (Lateral Movement)

**Steps and traces.** The attacker, holding valid credentials, connects from one internal host to another over RDP, authenticates, gets an interactive session and runs programs.

The strategy is **DET0327** "Multi-event Detection Strategy for RDP-Based Remote Logins and Post-Access Activity". Its Windows analytic, AN0931, lists Logon Session Creation (DC0067) from `WinEventLog:Security` "EventCode=4624, 4648"; Logon Session Metadata (DC0088) from `WinEventLog:Security` "EventCode=4778, EventCode=4779"; Network Connection Creation (DC0082) from `WinEventLog:Sysmon` "EventCode=3, 22"; and Process Creation (DC0032) from `WinEventLog:Sysmon` "EventCode=1". Mapped to steps:

| Step | Data component (DET0327, AN0931) | Sources that could record it | Conditions |
|---|---|---|---|
| Network connection to the target's RDP port | Network Connection Creation (DC0082) | Sysmon event 3 on the source host; a firewall, if one sits between the hosts (the course's addition, not in AN0931) | Sysmon configuration that includes the port; an internal firewall that logs allowed connections |
| Authentication and session on the target | Logon Session Creation (DC0067); Logon Session Metadata (DC0088) | Windows Security 4624 on the **target** (logon type 10 is RemoteInteractive), and the other Security events AN0931 lists | Audit Logon (Success) enabled on the target; the target's Security log collected |
| Programs run in the session | Process Creation (DC0032) | Sysmon event 1 (as AN0931 lists), or 4688, on the target | Sysmon or Audit Process Creation on the target; command line if the detection needs arguments |

**What the map shows.** The decisive trace is on the target, because Microsoft states logon events "occur on the computer that was accessed". A SOC that collects the Security log from domain controllers only sees the credential being validated but not the RDP session being created on the server. An internet-edge firewall cannot see this movement at all: both hosts are inside. Visibility here depends on collecting from the targets, not on any network source.

### T1098.001 Account Manipulation: Additional Cloud Credentials (Persistence, Privilege Escalation)

**Steps and traces.** ATT&CK notes that adversaries may "use the `CreateAccessKey` API in AWS" to add a key to an account they want to keep using. The step is one API call to the cloud provider, made from wherever the attacker is.

The strategy is **DET0531** "Detection Strategy for Additional Cloud Credentials in IaaS/IdP/SaaS". Its IaaS analytic, AN1470, lists the data component Active Directory Object Creation (DC0087) with the log source `AWS:CloudTrail` and the channel "CreateAccessKey, ImportKeyPair, CreateLoginProfile, CreateKeyPair"; the same strategy uses User Account Modification (DC0010) for other providers. The component's name may look odd for an AWS key; use the table as ATT&CK gives it, and let the channel tell you what to collect.

| Step | Data component (DET0531, AN1470) | Sources | Conditions |
|---|---|---|---|
| Call `CreateAccessKey` for an IAM user | Active Directory Object Creation (DC0087) | AWS CloudTrail management event with `eventName` `CreateAccessKey` | A trail logging management (write) events in the account and region; the trail's records collected by the SIEM |
| Later use of the new key | API calls by that identity | CloudTrail, `userIdentity` of later events | As above, and a way to link the new key to its later use |

**What the map shows.** This is a control plane action, and AWS states that trails "log management events" by default. So a trail that exists in every account and region reveals the step directly. Endpoint sources reveal **nothing**, however good they are: if the attacker calls the API from their own machine with stolen credentials, no host of yours runs a process or opens a connection. A bank with excellent endpoint telemetry and a trail missing in one account is blind in that account for this technique.

### T1078.002 Valid Accounts: Domain Accounts

**Steps and traces.** The attacker logs on with a real domain account whose password they have stolen, and uses it as its owner would.

The strategy is **DET0210** "Abuse of Domain Accounts". Its Windows analytic, AN0590, lists Logon Session Metadata (DC0088) from `WinEventLog:Security` "EventCode=4624, 4625, 4768, 4769", Process Creation (DC0032) and Network Connection Creation (DC0082) from Sysmon.

| Step | Data component (DET0210, AN0590) | Sources | Conditions |
|---|---|---|---|
| Logon with the stolen credentials | Logon Session Metadata (DC0088) | 4624 and 4625 on the computer accessed, and the other Security events AN0590 lists | Audit Logon enabled; collection from the hosts accessed, and from domain controllers for events written there |
| Ordinary use of the account | Whatever the owner normally does | Every source the owner's activity touches | As usual |

**What the map shows.** Every source records the logon perfectly, and none can say on its own that the person is not the owner. This is the third reason a source can fail to reveal a technique: not missing data, but **indistinguishable** data. The visibility map should say so, and the detection requirement must add something that makes the difference visible, such as a source address, time or host the account has never used, or a behaviour its owner never shows. That is a logic question for later sessions; the data question is whether the fields that carry those differences (source address, logon type, host) are recorded and populated.

## 4. Why a source cannot reveal a technique

Across many mappings, the "cannot" answers fall into a few families. Naming the family makes the gap easier to explain and to fix.

| Family | What it means | Example |
|---|---|---|
| **Wrong vantage point** | The step does not pass the point where the source sits | An internet-edge firewall and movement between two internal hosts; a proxy and an application that connects directly |
| **Wrong plane** | The step happens in a plane the source does not record | Endpoint logs and a cloud API call made from outside; a CloudTrail trail with management events only and object reads from a bucket (data events are not logged by default) |
| **Not switched on** | The source could record it, but the setting that decides is off | 4698 without Audit Other Object Access Events; Sysmon network connections without a NetworkConnect include; auditd without an `execve` rule |
| **Detail missing** | The event exists but lacks the field the detection needs | 4688 without `CommandLine`; proxy records of uninspected HTTPS without the URL path |
| **Hidden in the content** | The source sees the activity but not its meaning | A firewall's byte count for an encrypted upload; a DNS log showing a name but not the data encoded in it |
| **Indistinguishable** | The source records the step exactly as it records legitimate use | A logon with valid, stolen credentials |

The first two families need a different source; the next two need a configuration change to an existing source (Lesson S03-L05); the last two need better logic, context or a second source that adds the missing meaning. A coverage report that does not separate them invites the wrong fix, such as buying a new tool for a gap that one policy setting would close.

## 5. From a visibility map to an honest coverage claim

The point of the map is the claim you can make afterwards. Compare three statements about the same technique:

1. "We have a detection for T1021.001."
2. "We can see T1021.001 on the hosts that send their Security log."
3. "We can see the session creation step of T1021.001 on all 380 servers that send their Security log with Audit Logon (Success); we cannot see it on the 40 servers not yet onboarded, or on workstations, whose Security log we do not collect; the network step is invisible because there is no internal firewall logging between the server networks."

The first is a coverage claim with no evidence. The second is better but vague. The third is what a visibility map lets you write: it names the step, the source, the condition, the scope and the gap. It also tells the reader exactly what to fix and what it would buy. (The numbers here are an illustration, not any organisation's real inventory.)

Three practical rules keep the map honest:

- **Map per host group, not per organisation.** "Sysmon: yes" is meaningless if Sysmon is on one building's workstations. Write the scope beside every source.
- **Record the degree.** Direct, indirect or none. An indirect trace often survives in a report as if it were direct.
- **Date it.** Visibility changes when policies, images, licences and parsers change. A map is a record of a day, and Lesson S03-L04's checks keep it true.

In the lab you will do exactly this for ten requirements against Gulf Meridian Bank's inventory, without the ATT&CK identifiers doing the work for you: each requirement names its technique, and the evidence is in the inventory's columns.

## 6. From a backlog to an audit table

A backlog of requirements is the usual starting point for this work: each requirement names a behaviour, its scope, the data it needs and how fast the response must be. Turning that into a visibility judgement for each requirement is a short, repeatable procedure. It is the procedure the lab uses.

1. **Read the data needed as a list of facts.** "Process starts with the full program path, the full command line and the parent program" is three facts per event. Each is a field some source must fill.
2. **Find every candidate source.** Use the source table from Lesson S03-L01 and your inventory. Include sources that give indirect visibility, and mark them as such.
3. **Check each candidate against the conditions.** For each source: is the event switched on (subcategory, configuration, rules, trail settings)? Does it cover the requirement's whole scope, and how many systems of how many? Is each needed field recorded and correctly parsed? Does it arrive in time for the requirement's timing? Is it kept long enough for the requirement's look-back?
4. **Decide the verdict.** This course uses three:
   - **Supported**: at least one source meets every condition for the whole scope.
   - **Partly supported**: some data exists, but it fails a condition for part of the scope, for one needed field, or for the timing; a detection could be built for part of the requirement, or would work only after a fix.
   - **Not supported**: no source records the behaviour's trace at all in the scope, or none records the fields that define it.
5. **Write the gap with its evidence.** Name the source, the column or setting, and the value that fails, for example "source X covers 150 of 180 hosts (covered and in-scope counts)". A gap without evidence is an opinion; a gap with evidence is something the data owner can check and fix.

Two rules prevent the common mistakes. Judge each requirement **against its own scope and timing**, not against the inventory in general: a source that is fine for a daily report can fail a 15-minute requirement. And **do not let a nearby source stand in for the right one**: an endpoint agent's own alerts are not the process telemetry a custom detection needs, and a firewall's connection to a resolver is not a DNS query log.

The output is an **audit table**: one row per requirement, with the sources, the verdict and the gaps. It feeds straight into Lesson S03-L05, because each gap that a setting could close is a candidate logging change request.

## Knowledge check

1. A SOC collects the Windows Security log only from its domain controllers. Can it see an attacker opening an RDP session on a file server with a stolen domain password? Explain which trace is missing.

Answer: Only partly. The domain controller can record the credential being validated, but the logon session (4624 with logon type 10) is written on the file server, the computer that was accessed, and the SOC does not collect that log. The programs run in the session are also recorded only on the file server.

2. Give one technique step that no endpoint log source can reveal, however well it is configured, and name the family of reason.

Answer: For example, an attacker calling a cloud provider's API (such as AWS `CreateAccessKey`) from their own machine with stolen credentials. It is the wrong plane: the action happens at the cloud provider's control plane and never runs on a host the organisation monitors; only the cloud audit log can reveal it.

3. What is the difference between a coverage map and a visibility map?

Answer: A coverage map records which detections exist for which techniques. A visibility map records which log sources can reveal which steps of each technique, under which conditions and on which systems. A technique can be "covered" by a rule and still invisible because the data the rule needs is not recorded or not collected.

## Key terms

- **Analytic** — In ATT&CK, an object (id AN followed by four digits) that holds platform-specific detection logic for a detection strategy, with its log sources and mutable elements.
- **Data component** — In ATT&CK, an object (id DC followed by four digits) that identifies the specific properties or values relevant to detecting a technique, such as Process Creation (DC0032).
- **Detection strategy** — In ATT&CK, an object (id DET followed by four digits) that describes a high-level approach for detecting a technique and groups the platform-specific analytics that implement it.
- **Indirect visibility** — A source that records a consequence or side effect of a technique step rather than the step itself.
- **Vantage point** — The place in a system or network where a source records activity; a source sees only what passes that place.
- **Visibility map** — A record, for each technique, of which log sources can reveal which of its steps, under which conditions, on which systems, and to what degree.

## Summary

- ATT&CK v20.1 links techniques to detection strategies, analytics and data components; read the strategy's Log Sources table for the data components and ATT&CK's log source labels, then check whether your own sources record them.
- Map a technique by steps, traces, sources and conditions, and record the degree of visibility: direct, indirect or none.
- Sources fail to reveal techniques for six families of reason: vantage point, plane, not switched on, detail missing, hidden in content, indistinguishable. Each family has a different fix.
- **Practical takeaway:** replace "we cover T-number" with a sentence that names the step, the source, the condition, the scope and the gap.

## References

- *Data Components*, MITRE ATT&CK v20.1, The MITRE Corporation: https://attack.mitre.org/datacomponents/
- *Process Creation* (DC0032), MITRE ATT&CK v20.1: https://attack.mitre.org/datacomponents/DC0032/
- *Detection Strategies*, MITRE ATT&CK v20.1: https://attack.mitre.org/detectionstrategies/
- *Detection of Suspicious Scheduled Task Creation and Execution on Windows* (DET0441), MITRE ATT&CK v20.1: https://attack.mitre.org/detectionstrategies/DET0441/
- *Multi-event Detection Strategy for RDP-Based Remote Logins and Post-Access Activity* (DET0327), MITRE ATT&CK v20.1: https://attack.mitre.org/detectionstrategies/DET0327/
- *Detection Strategy for Additional Cloud Credentials in IaaS/IdP/SaaS* (DET0531), MITRE ATT&CK v20.1: https://attack.mitre.org/detectionstrategies/DET0531/
- *Abuse of Domain Accounts* (DET0210), MITRE ATT&CK v20.1: https://attack.mitre.org/detectionstrategies/DET0210/
- *Remote Services: Remote Desktop Protocol* (T1021.001), MITRE ATT&CK v20.1: https://attack.mitre.org/techniques/T1021/001/
- *Account Manipulation: Additional Cloud Credentials* (T1098.001), MITRE ATT&CK v20.1: https://attack.mitre.org/techniques/T1098/001/
- *Valid Accounts* (T1078), MITRE ATT&CK v20.1: https://attack.mitre.org/techniques/T1078/
- *Audit Logon*, Microsoft Learn (Windows security auditing reference): https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/audit-logon
- *Logging management events*, AWS CloudTrail User Guide: https://docs.aws.amazon.com/awscloudtrail/latest/userguide/logging-management-events-with-cloudtrail.html

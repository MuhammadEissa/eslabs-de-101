# S06-L02 — Persistence and privilege escalation on Windows

## Overview

Code that runs once is an incident; code that comes back after every reboot, or an account that quietly gains administrator rights, is a foothold. Persistence and privilege escalation leave records that are often easier to detect than the first execution, because they change something that is meant to stay. This lesson covers four of those changes on Windows: services, scheduled tasks, registry run keys, and account and group changes, with the events that record each and the conditions that separate the attacker from the administrator.

## Learning objectives

- **DE101-S06-O2** Detect persistence and privilege escalation: services, scheduled tasks, registry run keys, account and group changes

## 1. Two tactics, four mechanisms, and whether the bank records them

ATT&CK describes **Persistence** (TA0003) as "The adversary is trying to maintain their foothold" and **Privilege Escalation** (TA0004) as "The adversary is trying to gain higher-level permissions." Many techniques sit in both, because the same change often does both: a service that runs as SYSTEM at every start keeps the attacker in and raises them up.

For a detection engineer each mechanism comes down to two questions: which event records the change, and is that event written on the hosts you care about? Before you write any logic, check the second question against the audit policy and the Sysmon configuration, as Session 03 taught. At Gulf Meridian Bank, after audit change CHG-2026-1240 of 29 December 2026:

| Mechanism | Record | Setting that produces it | Where the bank records it |
|---|---|---|---|
| New service | Windows Security 4697 | Audit Security System Extension | All 420 member servers (since 2026-11-09), domain controllers and workstations |
| New scheduled task | Windows Security 4698 | Audit Other Object Access Events | Member servers and workstations, since CHG-2026-1240; **not** the domain controllers, whose policy does not include it |
| Registry run key | Sysmon event 13 (registry value set) | Sysmon configuration | Run and RunOnce keys on the head office group workstations; Run, RunOnce and Services keys on the core servers |
| Group membership change | Windows Security 4728, 4732, 4756 (added), 4729, 4733, 4757 (removed) | Audit Security Group Management | Domain controllers, member servers and workstations, since CHG-2026-1240 |

Read the "not" in the scheduled task row as a blind spot that belongs in the documentation of every scheduled task detection the bank writes. Session 03's inventory, recorded on 15 December 2026, showed Other Object Access Events not enabled on member servers; any detection built on 4698 before 29 December 2026 would have been silent for want of data, not for want of attacks.

## 2. Services

Session 04's lab detected new services through event 4697 ("A service was installed in the system") whose `ServiceFileName` lay outside the folders where the bank installs software, and Session 01 introduced the bank's own version of that idea, GMB-DET-038. ATT&CK catalogues the technique as T1543.003 Create or Modify System Process: Windows Service, in the Persistence and Privilege Escalation tactics. Its detection strategy DET0552, analytic AN1527, lists four Log Sources rows: Service Creation (DC0060) from WinEventLog:Security EventCode=4697; Process Creation (DC0032) from Sysmon event 1, which shows the command that created the service (for example `sc.exe`); Windows Registry Key Modification (DC0063) from Sysmon events 13 and 14, for changes under the services key; and Driver Load (DC0079) from Sysmon event 6.

The rows remind you that 4697 is the record of a service being installed. Changing the program path of an existing service is a different action, and a detection built on 4697 should not assume it records one; ATT&CK's registry row is where such a change may show, as a write under the services key, which the bank's server Sysmon configuration collects and its workstation configuration does not. Write that into the blind spots of any service detection, with the hosts it applies to.

## 3. Scheduled tasks

Event **4698** "A scheduled task was created" is written by the Audit Other Object Access Events subcategory. Microsoft's page states: "This event generates every time a new scheduled task is created." The fields that matter:

| Field | What it holds |
|---|---|
| `SubjectUserName`, `SubjectDomainName` | The account that created the task |
| `SubjectLogonId` | The logon session the account was in when it created the task (section 6) |
| `TaskName` | The task's path and name, in Microsoft's format `\task_path\task_name`; the page's sample is `\Microsoft\StartListener` |
| `TaskContent` | "the XML content of the new task", which includes who it runs as and the command it runs |

Inside `TaskContent`, three elements carry the detection's evidence: `Principals/Principal/UserId` (whom the task runs as), `LogonType` (how it logs on), and `Actions/Exec/Command` (the program it runs). In the course files `TaskContent` is shortened to one line holding those elements; real task XML is longer and may span lines, which matters when you write a pattern against it.

Microsoft's monitoring recommendations for 4698 are unusually specific:

> "Monitor for new tasks located in the Task Scheduler Library root node, that is, where Task Name looks like '\TASK_NAME'." — Microsoft Learn, 4698(S)

The page also recommends alerting when `TaskContent` contains `<LogonType>Password</LogonType>`, a task that stores a password to run as an account. The **Task Scheduler Library root** is the top folder of the task library: a task whose `TaskName` is `\Something`, with no further backslash, sits there. Software usually files its tasks in its own folder, such as `\Microsoft\...` or a vendor folder, so a new task in the root is worth a look.

ATT&CK catalogues the technique as T1053.005 Scheduled Task/Job: Scheduled Task, in three tactics: Execution, Persistence and Privilege Escalation. Its detection strategy DET0441, analytic AN1221, lists Scheduled Job Creation (DC0001) from WinEventLog:Security EventCode=4698, Scheduled Job Modification (DC0012) from EventCode=4702, Process Creation from Sysmon event 1 and File Creation from Sysmon event 11, and registry key modification from Sysmon events 13 and 14. Among its adjustable elements are the user context and a task name pattern.

Microsoft's root-node advice is a good start but not a detection on its own: administrators also create root tasks, sometimes for sound reasons. The worked detection at the end of this lesson combines it with a second condition, the folder the task's program runs from, and shows what each condition removes on the course day.

## 4. Registry run keys

Microsoft's developer documentation describes the mechanism plainly: "Use Run or RunOnce registry keys to make a program run when a user logs on." There are four such keys:

```text
HKEY_LOCAL_MACHINE\Software\Microsoft\Windows\CurrentVersion\Run
HKEY_LOCAL_MACHINE\Software\Microsoft\Windows\CurrentVersion\RunOnce
HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Run
HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\RunOnce
```

A **registry run key** is one of those keys; a value written under it holds a command line, which the page says is "no longer than 260 characters". ATT&CK catalogues the technique as T1547.001 Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder, in the Persistence and Privilege Escalation tactics: "Adding an entry to the "run keys" in the Registry or startup folder will cause the program referenced to be executed when a user logs in." Its detection strategy DET0365, analytic AN1032, lists Windows Registry Key Modification (DC0063) from Sysmon events 13 and 14, Process Creation from Sysmon event 1, and File Creation for the Startup folder.

Sysmon event 13 is "RegistryEvent (Value Set)". Microsoft's Sysmon page says it "identifies Registry value modifications" and that "The event records the value written for Registry values of type DWORD and QWORD." A run key's value is a command line, not a number, so do not assume the event shows the command the value will run: check a sample from your own Sysmon before you rely on it. The page also says Sysmon writes registry root keys in abbreviated form (for example `HKLM` for `HKEY_LOCAL_MACHINE` and `HKU` for `HKEY_USERS`), so match the part of the path after the root. In Microsoft's Sysmon manifest (schema 4.90) event 13 carries the fields `RuleName`, `EventType`, `UtcTime`, `ProcessGuid`, `ProcessId`, `Image`, `TargetObject`, `Details` and `User`; this course reads `TargetObject` as the registry path written and `Image` as the program that wrote it.

That shapes a resilient design. Instead of reading the value, alert on **who wrote** it: a value set under a run key by a program outside the approved folders, or by a script host or LOLBin. AN1032 itself describes a multi-event detection: "registry modification followed by process execution from non-standard directories or abnormal parent-child process relationships". Pairing the write with a later process start of the program the value names is this course's own suggestion of how to apply that. The search below expresses the first half; it is a sketch for a Sysmon source the course files do not include:

```spl
index=gmb_sysmon EventID=13 TargetObject="*\\CurrentVersion\\Run*"
| eval writer=lower(Image)
| where NOT (like(writer, "c:\\windows\\%") OR like(writer, "c:\\program files\\%") OR like(writer, "c:\\program files (x86)\\%"))
| table _time host User Image TargetObject Details
```

Three warnings. First, the leading wildcard on `TargetObject` is costly (Session 04) and is used here only for readability; in production you would anchor it on the four key paths. Second, `EventID` as the field that holds the Sysmon event number in the bank's `gmb_sysmon` index is an assumption; check how your own Sysmon data is parsed. Third, this version misses a run key written by a LOLBin inside `C:\Windows\`; a second condition on the writer's file name (as in Lesson S06-L01) covers that. **This session's lab data has no registry events**: the course files contain only Sysmon event 1, so no run key detection is tested here. The bank does collect event 13 for these keys on the head office group workstations and the core servers, so the detection is buildable at the bank; it is not demonstrable in this session.

## 5. Account and group changes

The quickest route to more privilege is often not malware but a group membership. An account added to Domain Admins needs no exploit to act as an administrator. ATT&CK catalogues this as T1098.007 Account Manipulation: Additional Local or Domain Groups, in the Persistence and Privilege Escalation tactics: "An adversary may add additional local or domain groups to an adversary-controlled account to maintain persistent access to a system or domain."

Windows records membership changes through the Audit Security Group Management subcategory, whose volume Microsoft gives as "Low". Microsoft documents event 4732 in full and states that 4728 and 4756 are the same event for global and universal groups ("All event fields, XML, and recommendations are the same"), and likewise for the removals:

| Added | Removed | Group scope |
|---|---|---|
| 4728 | 4729 | Security-enabled global group (domain groups only) |
| 4732 | 4733 | Security-enabled local group, including the built-in groups such as Administrators |
| 4756 | 4757 | Security-enabled universal group |

The same field names mean different things here from in a logon event, so read them carefully:

- `SubjectUserName`: in Microsoft's words, "the name of the account that requested the 'add member to the group' operation". This is **who made the change**.
- `TargetUserName`: "the name of the group to which new member was added". This is **the group**, not a user.
- `MemberName`: the "distinguished name of account that was added to the group"; Microsoft notes that "For local groups this field typically has '-' value, even if new member is a domain account". `MemberSid` identifies the member in that case.
- `TargetDomainName`: the group's domain; for built-in groups Microsoft gives the value as "Builtin".

Microsoft's monitoring recommendations name the groups to watch and the condition to apply. Examples of critical groups "are built-in local administrators group, domain admins, enterprise admins, and so on", and the page recommends an account allow-list: "review the 'Subject\Security ID' for accounts that are outside the allowlist." ATT&CK's detection strategy for T1098.007, DET0310, analytic AN0865, lists User Account Modification (DC0010) from WinEventLog:Security EventCode=4728, 4729, 4732, 4733, 4756, 4757, with adjustable elements for the target groups and the user context.

That gives a detection with three decisions, each a constant to justify:

1. **Which events.** Additions only, all three scopes. A rule on 4728 alone sees only global groups and misses every addition to a built-in local group such as Administrators, and every universal group.
2. **Which groups.** A **privileged group** is a group whose members hold administrative rights over systems or the directory. The list is the organisation's, whole names compared exactly. A pattern such as "contains Admin" both misses privileged groups without the word and catches ordinary groups that happen to contain it.
3. **Who may change them.** An **approved account** is an account that the organisation's policy allows to perform a sensitive action, recorded in the detection as an allow-list. The detection alerts on everyone else. One caution about ATT&CK's own adjustable element, which suggests filtering "known automated processes or provisioning systems": an automated account that can change any group is exactly the account an attacker wants. Exclude it only if it is on the approved list for that action, and document why.

Removals (4729, 4733, 4757) are worth recording but answer a different question. An attacker who removes members is usually covering tracks or disrupting, not escalating; a rule for additions should not count them.

## 6. Where did the change come from? The logon session

A group change or a new task tells you which account acted. It does not tell you from where. The link is the **logon ID**: a hexadecimal number that identifies one logon session on one computer. Event 4624 records the new session's id in `TargetLogonId`; Microsoft describes it as a "hexadecimal value that can help you correlate this event with recent events that might contain the same Logon ID ...". The 4698 and group membership events record the acting session in `SubjectLogonId`.

So the pivot is: take the event's `SubjectLogonId` and `host`, and find the 4624 on the same host whose `TargetLogonId` has the same value. That logon event gives you the `LogonType` (Session 04: 2 interactive, 3 network, 10 remote desktop) and the `IpAddress` the session came from. A privileged group change made in a network logon from an ordinary user's workstation reads very differently from one made at an administrator's jump server.

In this session's course files the ids are kept consistent: an action's `SubjectLogonId` equals the `TargetLogonId` of that account's earlier 4624 on the same host. Match the host as well as the id, because the logon event you want is the one recorded on the computer where the action happened: the id match on that host decides, not which logon came last.

## Worked detection

### Requirement

Notice a scheduled task created in the root of the Task Scheduler Library whose program runs from outside the folders where the bank installs software (`C:\Windows\`, `C:\Program Files\`, `C:\Program Files (x86)\`).

### Data source and fields

Windows Security event 4698 in `gmb6-windows-security`. Fields: `windows_event_code`, `TaskName` (for the root condition), `TaskContent` (for the command between `<Command>` and `</Command>`), and for triage `host`, `SubjectUserName`, `SubjectLogonId` and `timestamp_utc`.

### Logic

The search extracts the command from the task XML, removes a leading double quote, lowers it, counts the parts of the task name separated by backslashes (two parts means one leading backslash and no other, so the task is in the root), and keeps root tasks whose command is not under an approved folder.

```spl
index=de101 sourcetype=de101:security windows_event_code=4698
| rex field=TaskContent "<Command>(?<command>[^<]*)</Command>"
| eval command=lower(ltrim(command, "\"")), depth=mvcount(split(TaskName, "\\"))
| where depth=2 AND NOT (like(command, "c:\\windows\\%") OR like(command, "c:\\program files\\%") OR like(command, "c:\\program files (x86)\\%"))
| table event_id _time host SubjectUserName SubjectLogonId TaskName command
```

Applied to the course files (worked out from the CSV, not run in Splunk): the day has 16 events 4698. Six of them are in the root, and five of those run a program from the bank's software folders, such as the deployment agent's health check and an administrator's log clean-up tool on the file servers. Nine tasks run from users' own profile folders, but eight of those belong to the bank's signature tool and are filed in the bank's `\Meridian\` task folder, not the root. One event meets both conditions: a task in the root, created on an operations workstation by its own user, running an update program from that user's roaming profile. On investigation it belongs to a remote-support tool that is not the bank's approved one (the approved tool is installed under Program Files). The detection was right; the outcome was a policy breach by a member of staff, not an intrusion.

### Sigma rule

Sigma has no way to count the parts of a name, so the root condition is a regular expression: one backslash, then no other. The folder condition is written as an exclusion on the text `<Command>` followed by each approved folder, with and without a leading quote.

```yaml
title: Root scheduled task running from outside the software folders
id: 6d2f8b41-9c3e-4a75-b0e6-2f4a8c1d7e35
status: experimental
description: DE 101 S06 worked detection. Event 4698 for a task in the Task Scheduler Library root whose command is not under Windows or Program Files.
logsource:
    product: windows
    service: security
detection:
    selection:
        EventID: 4698
        TaskName|re: '^\\[^\\]+$'
    filter_folders:
        TaskContent|contains:
            - '<Command>C:\Windows\'
            - '<Command>C:\Program Files\'
            - '<Command>C:\Program Files (x86)\'
            - '<Command>"C:\Windows\'
            - '<Command>"C:\Program Files\'
            - '<Command>"C:\Program Files (x86)\'
    condition: selection and not filter_folders
falsepositives:
    - Software that files its tasks in the root and installs itself in a user profile, until it is approved or excluded
tags:
    - attack.persistence
    - attack.t1053.005
level: medium
```

### Why each constant

- **The root condition.** Microsoft's recommendation for 4698, quoted in section 3. On its own it selected six tasks on the course day, five of them routine.
- **The three approved folders.** The bank installs software only there (Session 04). On its own the folder condition selected nine tasks, eight of them a normal signature tool that runs from each user's profile. Together the two conditions selected one.
- **Lower case and a leading quote removed.** A command path can be quoted and written in any case; neither changes where it runs from.

### Blind spots

- **A task filed in a subfolder.** An attacker who names the task `\Microsoft\Something` passes the root condition.
- **A program planted inside an approved folder**, which needs administrator rights but then passes the folder condition.
- **Tasks changed rather than created**, which write 4702, not 4698.
- **The domain controllers**, where the bank does not audit Other Object Access Events.
- **Long or multi-line task XML** that the extraction does not handle, in real data rather than the course's shortened form.

### False positives

- Legitimate software that installs per user and registers a root task: expected rarely, and each one is either approved (and excluded by name with a review date) or removed.
- Administrators testing a tool from their own profile.

## Knowledge check

1. A new detection for additions to Domain Admins excludes every account whose name starts with `svc-`, "because service accounts are automated". What is wrong with that exclusion?

Answer: It excludes accounts by what they are, not by whether they are approved to make the change. An automated account that may change groups is a valuable target, and the exclusion makes any misuse of it invisible. Exclude only the accounts named on the approved list for that action, and keep the list documented and reviewed.

2. Microsoft recommends watching for scheduled tasks in the Task Scheduler Library root. Why is a second condition usually needed before this becomes an alert?

Answer: Because administrators and some software also create root tasks, so the root condition alone mixes routine and unusual tasks. A second condition that captures what makes a task suspicious, such as the folder its program runs from or the account it runs as, separates them. Each condition needs its own stated assumption.

3. Microsoft's page describes two kinds of run key, Run and RunOnce. What is the difference, and why does it matter when you investigate an alert on a RunOnce value?

Answer: In Microsoft's words, "The Run key makes the program run every time the user logs on, while the RunOnce key makes the program run one time, and then the key is deleted." By the time you look at the computer, a RunOnce value may already be gone, so the event that recorded the write (Sysmon event 13) may be the only evidence that it existed.

## Key terms

- **Approved account** — An account that the organisation's policy allows to perform a sensitive action, recorded in a detection as an allow-list.
- **Logon ID** — A hexadecimal number that identifies a logon session, recorded as `TargetLogonId` in event 4624 and as `SubjectLogonId` in events the session later causes, used to link an action to the logon behind it.
- **Privileged group** — A group whose members hold administrative rights over systems or the directory, such as Domain Admins or the built-in Administrators group.
- **Registry run key** — One of the Windows registry keys whose values name programs to run when a user logs on, such as `HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Run`.
- **Task Scheduler Library root** — The top folder of the Windows task library; a task whose name is `\Something`, with no further backslash, is in the root.

## Summary

- Services (4697), scheduled tasks (4698), run keys (Sysmon event 13) and group changes (4728, 4732, 4756) each need their own setting; check it is on where you need it before you write logic.
- At the bank, CHG-2026-1240 (29 December 2026) turned on scheduled task and group auditing; the domain controllers still do not record 4698.
- For group changes, read `SubjectUserName` as who acted and `TargetUserName` as the group; alert on additions to the organisation's privileged groups by anyone not on the approved list.
- Pivot from `SubjectLogonId` to the 4624 on the same host to see how and from where the acting session logged on.
- **Practical takeaway:** combine a documented recommendation (root tasks, critical groups) with a second condition that captures what makes the change suspicious, and give every list and folder a stated assumption.

## References

- *Persistence* (TA0003) and *Privilege Escalation* (TA0004), MITRE ATT&CK v20.1, The MITRE Corporation: https://attack.mitre.org/tactics/enterprise/
- *Windows Service* (T1543.003) and detection strategy DET0552, MITRE ATT&CK v20.1: https://attack.mitre.org/techniques/T1543/003/ ; https://attack.mitre.org/detectionstrategies/DET0552/
- *Scheduled Task* (T1053.005) and detection strategy DET0441, MITRE ATT&CK v20.1: https://attack.mitre.org/techniques/T1053/005/ ; https://attack.mitre.org/detectionstrategies/DET0441/
- *Registry Run Keys / Startup Folder* (T1547.001) and detection strategy DET0365, MITRE ATT&CK v20.1: https://attack.mitre.org/techniques/T1547/001/ ; https://attack.mitre.org/detectionstrategies/DET0365/
- *Additional Local or Domain Groups* (T1098.007) and detection strategy DET0310, MITRE ATT&CK v20.1: https://attack.mitre.org/techniques/T1098/007/ ; https://attack.mitre.org/detectionstrategies/DET0310/
- *4698(S): A scheduled task was created*, Microsoft Learn: https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4698
- *4732(S): A member was added to a security-enabled local group*, Microsoft Learn: https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4732
- *Audit Security Group Management*, Microsoft Learn: https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/audit-security-group-management
- *4624(S): An account was successfully logged on*, Microsoft Learn: https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4624
- *Run and RunOnce Registry Keys*, Microsoft Learn (Win32): https://learn.microsoft.com/en-us/windows/win32/setupapi/run-and-runonce-registry-keys
- *Sysmon manifest* (schema 4.90), Microsoft SysmonCommon repository: https://github.com/microsoft/SysmonCommon/blob/main/manifest.xml

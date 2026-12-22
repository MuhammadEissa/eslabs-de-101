# S06-L01 — Execution and defence evasion on the endpoint

## Overview

Most intrusions that start with a document or a link reach the same moment: something on the endpoint starts a program it should not. Attackers prefer programs that are already there, signed and trusted, so the program's name alone rarely tells you anything. This lesson shows how to detect script interpreters, built-in Windows programs used for an attacker's ends, and unusual parent and child processes, using the context around the process start rather than the program itself.

## Learning objectives

- **DE101-S06-O1** Detect execution and defence evasion: script interpreters, living-off-the-land binaries, parent-child process anomalies

## 1. This session's data, and two ATT&CK tactics

Session 04 gave you one working day of Gulf Meridian Bank logs and three detections to write. This session does the same for a different day, Tuesday 12 January 2027, with a wider set of sources. The bank's SOC has been given three files, each shipped as JSON lines and as a CSV of the same events:

- `gmb6-sysmon`: Sysmon event 1 (process creation) from workstations and core servers.
- `gmb6-windows-security`: Windows Security events from domain controllers, member servers and workstations: 4624 and 4625 (logons), 4698 (a scheduled task was created), the group membership events 4728, 4729, 4732, 4733, 4756 and 4757, and 4769 (a Kerberos service ticket was requested).
- `gmb6-entra-signin`: sign-ins to the bank's cloud identity provider, Microsoft Entra ID, with columns named like Microsoft's `SigninLogs` table.

The fields follow the same pattern as Session 04: `event_id` is the course's id for one event, which you cite; `windows_event_code` is the Windows event number; `timestamp_utc` is the time in UTC. The other columns carry Microsoft's own field names for each event.

Some of these Security events are new to the bank. Session 03's inventory recorded the bank as it stood on 15 December 2026, when member servers did not record scheduled task creation. On 29 December 2026 the bank applied audit policy change CHG-2026-1240: member servers and workstations now audit Other Object Access Events and Security Group Management, and the domain controllers audit Security Group Management and Kerberos Service Ticket Operations. That change is why the January files contain 4698, group membership and 4769 events at all. As Session 03 taught, Windows writes an event only when the audit subcategory that produces it is enabled.

When the lessons show SPL against these files, they assume an index named `de101` with the source types `de101:sysmon`, `de101:security` and `de101:signin`. These are course names, not names a Splunk add-on creates. None of the SPL in this session has been run in Splunk; where a lesson says what a detection selects, that was worked out from the files.

Two ATT&CK tactics frame this lesson. **Execution** (TA0002) is, in ATT&CK's words, "The adversary is trying to run malicious code or instructions on a system." The objective's other half, defence evasion, needs a note: the tactic with id TA0005 is called Defense Evasion on the pages for ATT&CK v17 and v18, and the current site (v20.1 at the time of writing, Dec 2026) calls it **Stealth**: "The adversary is trying to hide and conceal their actions, appearing as normal behavior." The objective keeps the older words. When you tag a detection, use the id and the name the site shows today.

## 2. Script interpreters and script hosts

A **script interpreter** is a program that runs instructions written as text, such as PowerShell, the Windows command shell or a script host. ATT&CK groups them under T1059 Command and Scripting Interpreter, in the Execution tactic, with sub-techniques for each language: T1059.001 PowerShell (Session 04), T1059.005 Visual Basic and T1059.007 JavaScript, among others.

On Windows, VBScript and JavaScript files are usually run by a **script host**: `wscript.exe` or `cscript.exe`. ATT&CK's analytic AN0733, under detection strategy DET0264 for T1059.007, describes the pattern it looks for as "Detects JavaScript execution through WSH (wscript.exe, cscript.exe) or HTA (mshta.exe), particularly when spawned from Office macros, web browsers, or abnormal user paths." The analytic's Log Sources table names Process Creation (DC0032) from Sysmon event 1. The Visual Basic analytic AN0209 (DET0076, T1059.005) describes a chain: "Office or HTML container spawns script host > script host spawns PowerShell, network connections, or process injection".

What Sysmon event 1 gives you for a script host start:

| Field | What it tells you |
|---|---|
| `Image` | The full path of the program that started, for example `C:\Windows\System32\cscript.exe` |
| `CommandLine` | The command line, which usually names the script file the host was told to run |
| `ParentImage` and `ParentCommandLine` | The program that started it, and how that program was itself started |
| `User` and `LogonId` | The account, and the logon session the process belongs to |
| `ProcessGuid` and `ParentProcessGuid` | Unique ids that link this process to its parent's own start event |

A script host starting is not suspicious in itself. In most Windows estates script hosts run every day: logon scripts, inventory and monitoring scripts, small administrative tools. The useful question is never "did a script host run?" but "who started it, with which script, from where?". A script in the bank's own program folder, started by a scheduled job on a server, is routine. A script in a user's temporary folder, started by a document, is not. Detection logic has to say which of those it means, in fields.

## 3. Living-off-the-land binaries

A **living-off-the-land binary (LOLBin)** is a program that comes with the operating system, or is otherwise trusted and already installed, which an attacker uses to do their work so that they need not bring their own tools. ATT&CK uses the phrase in its procedure examples ("living off the land binaries or "LOLBins""), and catalogues the main pattern as T1218 System Binary Proxy Execution:

> "Several Microsoft signed binaries that are default on Windows installations can be used to proxy execution of other files or commands." — MITRE ATT&CK, T1218 (v20.1)

**Proxy execution** here means using a trusted program to run the attacker's code for them. T1218 sits in the Stealth tactic, which says why attackers bother: a signed Windows program running looks like normal activity. Three of its sub-techniques matter for this session:

| Sub-technique | ATT&CK's description (first sentence) | Detection strategy and analytic | Process creation row in its Log Sources |
|---|---|---|---|
| T1218.005 Mshta | "Adversaries may abuse mshta.exe to proxy execution of malicious .hta files and Javascript or VBScript through a trusted Windows utility." | DET0506, AN1397 | WinEventLog:Security, EventCode=4688 |
| T1218.010 Regsvr32 | "Adversaries may abuse Regsvr32.exe to proxy execution of malicious code." | DET0282, AN0785 | WinEventLog:Security, EventCode=4688 |
| T1218.011 Rundll32 | "Adversaries may abuse rundll32.exe to proxy execution of malicious code." | DET0475, AN1308 | WinEventLog:Sysmon, EventCode=1 |

All three analytics also list Sysmon network connection (event 3) and, for two of them, image load (event 7) rows. The process creation rows differ between Windows Security 4688 and Sysmon 1, but both are the Process Creation data component (DC0032), and the parent strategy for T1218, DET0081 with analytic AN0226, lists Sysmon event 1. For a detection engineer the point is that either source can feed these detections where it is collected with command lines. At Gulf Meridian Bank that decides the source: the workstation audit policy has no Process Creation at all, and the member servers' policy has it without command lines, so on the head office workstations Sysmon (and, for the SOC's existing content, the EDR) is where these starts are visible.

A fourth built-in program appears in this session's worked detection. **certutil** is, in ATT&CK's software entry S0160, "a command-line utility that can be used to obtain certificate authority information and configure Certificate Services." Microsoft's command reference documents its `-URLCache` option as "Displays or deletes URL cache entries." ATT&CK records a different use under T1105 Ingress Tool Transfer: "certutil can be used to download files from a given URL." The documented purpose and the abused purpose use the same option. That gap is what makes LOLBins hard.

What the three analytics look at, in their own words, is the context rather than the name. AN1397 looks for mshta.exe "where command-line arguments reference remote or local HTA/script content ...". AN0785 looks for regsvr32.exe with "command-line arguments invoking /i or /u with suspicious file references ...", network connections or DLL loads. AN1308 looks for rundll32.exe "invoked with atypical arguments ...". AN1397 lists among its adjustable elements a set of suspicious parent processes, "(e.g., Office applications, script interpreters)".

Why can the name alone not carry the detection? Because the legitimate copy and the abused copy are the same file. A hash of `rundll32.exe` matches every computer in the estate. A watchlist entry for "rundll32.exe" alerts on Windows itself. Lesson S06-L05 returns to this with the Pyramid of Pain.

## 4. Parent-child process anomalies

Every process has a **parent**: the process that started it. The chain of parents back to the first one is the **process lineage**. Sysmon event 1 records the parent's path and command line in every process start, and `ParentProcessGuid` equals the parent's own `ProcessGuid`, so you can walk a lineage upwards one start event at a time. Microsoft's Sysmon page explains why the GUID rather than the process id: "The ProcessGUID field is a unique value for this process across a domain to make event correlation easier."

A **parent-child process anomaly** is a process start whose parent and child together are unusual for the environment, even though each program on its own is normal. The best-known example is an Office program starting a script host or a LOLBin. Word, Excel and PowerPoint open documents; in most organisations they rarely need to start `mshta.exe`, `regsvr32.exe` or a script host. When a document does make them do so, it is usually because the document contains code that is now running. ATT&CK describes this under T1204.002 User Execution: Malicious File (Execution). Its Windows analytic AN0819 (DET0294) describes the handler application that "spawns a new or unusual child process (e.g., powershell.exe, wscript.exe, cmd.exe, regsvr32.exe, rundll32.exe, msiexec.exe)", with Sysmon event 1 as its process creation source.

Gulf Meridian Bank already has a detection of this kind. Session 01's GMB-DET-027 "Office application starts a script interpreter" alerts when the parent is Word, Excel, PowerPoint or Outlook and the new process is PowerShell, cmd, wscript, cscript or mshta, on EDR process events, with one documented exclusion for the finance add-in. Its record in Session 01 shows it documented, tested and with response steps that work. But read its child list again with this lesson in mind. It names script interpreters. It does not name `regsvr32.exe` or `rundll32.exe`. A document that makes Word start `rundll32.exe` to load a library would match the behaviour GMB-DET-027 exists to catch, and GMB-DET-027 would stay silent, because its list does not contain the program. Every program left off a list like this is a blind spot, and belongs in the detection's documentation.

That is the main design lesson for parent-child detections: **the lists are the detection.** Two lists, parents and children, decide what it can see. Each needs a stated assumption ("these are the Office programs installed here"; "these are the programs a document has no business starting"), an owner, and a review when attackers' habits or the estate change. This session's lab gives you the bank's lists for a related rule, built to sit beside GMB-DET-027 rather than replace it.

Four implementation choices decide whether the lists work:

1. **Compare the file name, not the full path.** The rule cares which program started, not which folder it was in. A full-path comparison misses the same program run from any folder you did not list. Take the text after the last backslash of `Image` and `ParentImage` and compare that.
2. **Compare without regard to letter case.** Do not assume one spelling of a name: a value written in different case from the one in your list defeats a case-sensitive comparison. Session 04 called this **case evasion**. Lower both sides before comparing, or use a comparison that ignores case.
3. **Know what the name cannot tell you.** A renamed copy of a program has a different file name. ATT&CK catalogues renaming as T1036.003 Masquerading: Rename Legitimate Utilities (Stealth), and its analytic AN0012 (DET0005) looks for executables where "the on-disk filename does not match PE metadata such as OriginalFilename or InternalName". Sysmon event 1 has an `OriginalFileName` field, and ATT&CK lists Sysmon event 1 as that analytic's process creation source. The course files leave the field out, so a renamed copy is a blind spot you write down rather than one you can test here.
4. **Expect the rule to find the first step, not the whole chain.** A parent-child rule fires when the Office program starts the child. Whatever that child then starts has the child, not Office, as its parent, so the same rule does not select it. The analyst finds the rest of the chain by pivoting on `ProcessGuid`: search for starts whose `ParentProcessGuid` equals the alert's `ProcessGuid`, then repeat.

## 5. Which endpoint source to build on

Process starts reach the SIEM from more than one source, and each covers different hosts. This course describes EDR (endpoint detection and response) as Session 03 did: a category of commercial endpoint agent, whose behaviour depends on the product; no vendor's documentation was checked, so what follows is the course's own description. At the bank:

| Source | What reaches the SIEM | Hosts covered |
|---|---|---|
| EDR process events (`gmb_endpoint`) | Process name and path, command line, parent, user, host, SHA-256 hash | 1,650 of 1,850 workstations, 300 of 420 member servers, all 6 domain controllers |
| Sysmon (`gmb_sysmon`) | Event 1 for every process, with command lines, parent command lines and SHA256 hashes | The 1,240 head office group workstations, 38 core servers and the 6 domain controllers |
| Windows Security 4688 | Process starts, with command lines on the domain controllers and without them on member servers; nothing from workstations | Member servers and domain controllers |

The same detection written on Sysmon sees fewer hosts than one written on EDR events, and the gap is the 610 branch workstations, of which the EDR covers 410. That is why GMB-DET-027 runs on EDR data, and why the lab's Sysmon rule is a second line rather than a replacement. When you choose a source, write down the hosts it does not cover as a blind spot of the detection, not as a footnote.

## Worked detection

### Requirement

Notice `certutil.exe` started with its URL cache option, the form ATT&CK records for downloading a file with this built-in program (S0160, under T1105 Ingress Tool Transfer). The bank's policy is that staff download tools only through the software catalogue, so any such start needs review, whoever runs it.

### Data source and fields

Sysmon event 1 in `gmb6-sysmon`. Fields: `windows_event_code` (1), `Image` (to find the program by its file name), `CommandLine` (for the option), and, for triage, `host`, `User`, `ParentImage` and `timestamp_utc`.

### Logic

The search keeps process starts whose program file name is `certutil.exe` and whose command line contains the URL cache option written with a dash or a slash. Values in `search` are matched without regard to case (Session 04), and inside quotation marks `\\` stands for one literal backslash.

```spl
index=de101 sourcetype=de101:sysmon windows_event_code=1 Image="*\\certutil.exe" (CommandLine="*-urlcache*" OR CommandLine="*/urlcache*")
| table event_id _time host User ParentImage CommandLine
```

Applied to the course files (worked out from the CSV, not run in Splunk), `certutil.exe` started 40 times that day. Thirty-nine of those starts used other options: 35 computed a file hash with `-hashfile`, and the rest were certificate administration on the bank's certificate server. One start matches: an IT support technician on a head office workstation used the option to fetch a diagnostic tool archive from an outside web address into their own Downloads folder. The triage outcome was a policy breach, not an intrusion: the detection was right, and the person was not an attacker. A detection that finds behaviour finds everyone who does it.

### Sigma rule

The same logic as a Sigma rule. Sigma values match without regard to case by default; `EventID` would need to be mapped to the course's `windows_event_code` when the rule is converted, which this course has not done.

```yaml
title: certutil downloading a file
id: 3e8c4a17-5b2d-4f60-9a8e-1c7d2b4e6f90
status: experimental
description: DE 101 S06 worked detection. certutil started with the URL cache option, written with a dash or a slash.
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        Image|endswith: '\certutil.exe'
        CommandLine|contains:
            - '-urlcache'
            - '/urlcache'
    condition: selection
falsepositives:
    - Authorised use by the certificate administrators, if they use this option
tags:
    - attack.t1105
level: medium
```

### Why each constant

- **`certutil.exe` by file name.** The program is built into Windows, so a hash or path adds nothing; the name is what identifies it. Renamed copies are a blind spot (below).
- **The URL cache option.** This is the option ATT&CK's software entry ties to downloading, and the option Microsoft documents for URL cache entries. On the course day, every other use of the program (hashing files, certificate administration) left it out, which is the evidence that the option, not the program, separates the behaviour.
- **A dash or a slash.** The rule does not rely on which prefix the program accepts, so it allows both. As Session 04 quoted, Sigma's specification notes that "Windows command line flags can often be indicated by both characters", and its `windash` modifier exists for this.

### Blind spots

- **A renamed or copied `certutil.exe`.** The file name no longer matches. A comparison with the file's metadata name, as ATT&CK's AN0012 makes, could catch it; the course files do not include `OriginalFileName`.
- **Other download methods.** T1105 lists "copy, finger, certutil, and PowerShell commands ..." among the utilities used on Windows. This detection covers one of them.
- **Hosts without Sysmon**, which at the bank includes the branch workstations.
- **Command lines written to defeat the substring match**, for example with characters a command shell ignores. Session 04 covered this family of evasions.

### False positives

- Certificate administrators who use the option for its documented purpose on the certificate server.
- IT staff who download tools outside policy, as on the course day: correct detections whose outcome is a policy conversation, not an incident.

## Knowledge check

1. A colleague proposes a detection that alerts on every start of `rundll32.exe` on workstations. Why is that a weak detection, and what would you add to it?

Answer: `rundll32.exe` is part of Windows and ordinary software uses it, so its name alone separates nothing and the alerts would be mostly routine. Add the context that marks abuse: an unusual parent (such as an Office program), the command line (which library it loads and from which folder), and the user. Then state the assumption behind each added condition.

2. Why does a parent-child rule compare the file name after the last backslash, without regard to letter case, instead of comparing full paths exactly?

Answer: Because the rule cares which program started, not which folder it ran from or how its name was capitalised. An exact full-path comparison misses the same program run from another folder, and a case-sensitive comparison misses a name written in different case. Both are easy for an attacker, or ordinary software, to produce.

3. An alert shows Excel starting a script host. How do you find what the script host itself started next, using Sysmon event 1?

Answer: Take the alert's `ProcessGuid` (the script host's own id) and search for process starts whose `ParentProcessGuid` equals it; repeat for each child found. The parent-child rule selects only the first step, so the rest of the chain is found by this pivot.

## Key terms

- **Living-off-the-land binary (LOLBin)** — A program that comes with the operating system, or is otherwise trusted and already installed, which an attacker uses to do their work so that they need not bring their own tools.
- **Parent-child process anomaly** — A process start whose parent and child together are unusual for the environment, although each program on its own is normal, such as an Office program starting a script host.
- **Process lineage** — The chain of parent processes that led to a process, followed in Sysmon event 1 by matching each `ParentProcessGuid` to the parent's `ProcessGuid`.
- **Proxy execution** — Using a trusted program to run an attacker's code or commands on their behalf, catalogued in ATT&CK as T1218 System Binary Proxy Execution.
- **Script host** — A Windows program that runs script files, such as `wscript.exe` or `cscript.exe`.
- **Script interpreter** — A program that runs instructions written as text, such as PowerShell, the Windows command shell or a script host.

## Summary

- The s06 day (12 January 2027) adds Sysmon process starts, new Windows Security audit events from CHG-2026-1240, and Entra ID sign-ins.
- ATT&CK's TA0005 is now called Stealth; the v17 and v18 pages called it Defense Evasion. Script interpreters are Execution (T1059); LOLBin abuse is mostly T1218 and its sub-techniques.
- A script host or LOLBin start is not suspicious by name. Detect it by context: parent, command line, user and folder.
- Parent-child detections are only as good as their two lists. GMB-DET-027's child list has no `regsvr32.exe` or `rundll32.exe`, so it cannot see a document starting either.
- **Practical takeaway:** compare file names after the last backslash, ignore case, write down renamed copies and uncovered hosts as blind spots, and pivot on `ProcessGuid` to find the rest of the chain.

## References

- *Execution* (TA0002) and *Stealth* (TA0005), MITRE ATT&CK v20.1, The MITRE Corporation: https://attack.mitre.org/tactics/enterprise/
- *Stealth* (TA0005) in ATT&CK v18, The MITRE Corporation: https://attack.mitre.org/versions/v18/tactics/TA0005/
- *System Binary Proxy Execution* (T1218), MITRE ATT&CK v20.1: https://attack.mitre.org/techniques/T1218/
- *Mshta* (T1218.005), *Regsvr32* (T1218.010) and *Rundll32* (T1218.011), MITRE ATT&CK v20.1: https://attack.mitre.org/techniques/T1218/005/ ; https://attack.mitre.org/techniques/T1218/010/ ; https://attack.mitre.org/techniques/T1218/011/
- *JavaScript* (T1059.007) and detection strategy DET0264, MITRE ATT&CK v20.1: https://attack.mitre.org/techniques/T1059/007/ ; https://attack.mitre.org/detectionstrategies/DET0264/
- *User Execution: Malicious File* (T1204.002) and detection strategy DET0294, MITRE ATT&CK v20.1: https://attack.mitre.org/techniques/T1204/002/ ; https://attack.mitre.org/detectionstrategies/DET0294/
- *Rename Legitimate Utilities* (T1036.003), MITRE ATT&CK v20.1: https://attack.mitre.org/techniques/T1036/003/
- *Ingress Tool Transfer* (T1105) and *certutil* (S0160), MITRE ATT&CK v20.1: https://attack.mitre.org/techniques/T1105/ ; https://attack.mitre.org/software/S0160/
- *certutil*, Windows Commands reference, Microsoft Learn: https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/certutil
- *Sysmon*, Microsoft Sysinternals (published December 2026): https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon
- *Sigma rules specification*, v2.1.0 (2025), SigmaHQ: https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-rules-specification.md

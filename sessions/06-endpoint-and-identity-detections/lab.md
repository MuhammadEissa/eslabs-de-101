# Lab 06 — Three detections on endpoint and authentication logs

## Objectives

By the end of this lab you will be able to:

- **DE101-S06-O1** Detect execution and defence evasion: script interpreters, living-off-the-land binaries, parent-child process anomalies.
- **DE101-S06-O2** Detect persistence and privilege escalation: services, scheduled tasks, registry run keys, account and group changes.
- **DE101-S06-O3** Detect credential access and lateral movement from Windows authentication events, including Kerberos abuse patterns.
- **DE101-S06-O5** Choose the most resilient observable for a technique, not the easiest one.

Time: about 60 minutes of work in class, followed by a 10-minute debrief, or about 2 to 2.5 hours on your own. No SIEM is needed.

## Scenario

Gulf Meridian Bank is a fictional UAE bank. On Wednesday 13 January 2027 its SOC lead, Karim Nassar, told the detection team that the bank may have had an intrusion the day before. An outside party may have reached staff mailboxes, and the incident responders want to know whether it went further on the bank's own network. Nobody has told the detection team what happened, on which computers or under which accounts.

Rana Saleh, the bank's detection engineer, had already drafted three detection requirements for stages that such an intrusion would pass through. Karim has approved them, and you are to write them, test them on the day's logs and report exactly what each one selects:

1. An Office program starting a script host or one of the bank's watched built-in Windows programs. It sits beside the bank's existing GMB-DET-027 (Session 01), which runs on EDR process events, as a second rule on Sysmon data with a different list of programs.
2. A member added to one of the bank's privileged groups by an account that is not approved to make that change.
3. One account requesting Kerberos service tickets with RC4 encryption for many different services in a short time.

The day is a real-looking working day. Most of it is ordinary work, and some of the ordinary work looks a lot like the behaviours above. Your detections have to say whether each behaviour happened, and exactly which events show it.

## Before you start

**Files.** Download these from this lesson's resources. Each set of events comes as a CSV and as JSON lines; the two files of a set hold the same events with the same `event_id` values, so use whichever suits your tool.

- `gmb6-sysmon.csv` and `gmb6-sysmon.json`: Sysmon event 1 (process creation) from workstations and core servers.
- `gmb6-windows-security.csv` and `gmb6-windows-security.json`: Windows Security events 4624 (an account was successfully logged on), 4625 (an account failed to log on), 4698 (a scheduled task was created), 4728, 4732 and 4756 (a member was added to a security-enabled global, local or universal group), 4729, 4733 and 4757 (a member was removed from such a group), and 4769 (a Kerberos service ticket was requested).
- `gmb6-entra-signin.csv` and `gmb6-entra-signin.json`: sign-ins to the bank's Entra ID tenant. No task uses this file; Lessons S06-L04 and S06-L05 use it, and you may use it to investigate further.
- `sigma-template.txt`: a Sigma rule template to copy for each task.

**Why these events exist.** The scheduled task, group membership and Kerberos events are recorded because of the bank's audit policy change CHG-2026-1240 of 29 December 2026 (Lesson S06-L01). Session 03's inventory, recorded on 15 December 2026, predates it.

**Time window.** The files cover 12 January 2027 (a Tuesday) from 00:00:00 UTC up to, but not including, 13 January 2027 00:00:00 UTC. Every time in the files is UTC, in the `timestamp_utc` column, written `YYYY-MM-DD HH:MM:SS`. The bank's offices work 08:00 to 17:00 Gulf Standard Time (UTC+4), which is 04:00 to 13:00 UTC.

**Columns.** Each file has a header row.

- `event_id` is the course's id for one event, such as `GMB6-SEC-000123`, `GMB6-SMN-000123` or `GMB6-IDP-000123`. These are the ids you report. They are not Windows event numbers.
- `windows_event_code` is the Windows event number (1 in the Sysmon file; 4624, 4625, 4698, 4728, 4729, 4732, 4733, 4756, 4757 or 4769 in the Security file).
- `host` is the computer that logged the event. Kerberos events 4769 are logged by the domain controllers.
- The other columns are named as in Microsoft's documentation for each event. A column that does not apply to an event is empty, and some fields hold `-` where there is no value. The same name can mean different things in different events: `TargetUserName` is the account logging on in 4624 and 4625, the group's name in 4728, 4732 and 4756, and the account requesting the ticket, written `user@GMB.LOCAL`, in 4769.

**Method without a SIEM.** Open each CSV in a spreadsheet (or the JSON lines in a text editor or script, if you prefer). Before you start:

- Freeze the header row and turn on filters for every column.
- Check that `timestamp_utc` has been read as a date and time, not as text: sort it and check that the order is correct, and that a formula such as adding one minute to a cell gives a sensible result. If it is text, convert the column with your spreadsheet's date conversion before using any time comparison.
- Keep the original order recoverable: the `event_id` values are in time order, so sorting by `event_id` restores it.
- Several of the bank's rules compare names without regard to letter case. Check how your spreadsheet's text filters treat case before you rely on them: in two empty cells of one column type `C:\Test\SAMPLE.EXE` and `C:\Test\sample.exe`, then filter that column for values ending in `\sample.exe` and see whether both remain. If your program treats case as different, add helper columns that lower the names with a `LOWER` function and filter those instead.
- A helper column holding the file name after the last backslash makes the file-name rules easy to apply. If your spreadsheet has a function that returns the text after the last occurrence of a character, use it on `Image` and `ParentImage`; otherwise the "ends with" filters below give the same result, provided you include the backslash.

Each task below gives the bank's rule for that detection, exactly. Your result must follow the rule as written: where a rule says "exactly", "at least", "whole value" or "itself included", it means it.

## Tasks

### Task 1: an Office program starts a script host or watched built-in program

**The bank's rule.** Detect a process start (Sysmon event 1) where an Office program started a script host or one of the bank's watched built-in Windows programs.

- **The program** is the file name at the end of `Image` (the text after the last backslash). It must be one of: `mshta.exe`, `wscript.exe`, `cscript.exe`, `regsvr32.exe`, `rundll32.exe`.
- **The parent** is the file name at the end of `ParentImage`. It must be one of: `winword.exe`, `excel.exe`, `powerpnt.exe`, `outlook.exe`.
- Compare file names without regard to letter case, and ignore the folder: System32 and SysWOW64 copies both count, and so do 64-bit and 32-bit Office.
- PowerShell and cmd are not in this rule's list; GMB-DET-027 covers them on EDR data.

**Spreadsheet method.** In `gmb6-sysmon.csv`, filter `Image` with the text filter "ends with" for each of `\mshta.exe`, `\wscript.exe`, `\cscript.exe`, `\regsvr32.exe` and `\rundll32.exe` (or filter your helper column holding the text after the last backslash). Then filter `ParentImage` the same way for `\winword.exe`, `\excel.exe`, `\powerpnt.exe` and `\outlook.exe`. Confirm that your filters ignore letter case (see Before you start).

1. Write the detection logic in SPL, ending with the triage fields, a severity and an ATT&CK technique tag (Session 04, Lesson S04-L04).
2. Write the same detection as a Sigma rule from `sigma-template.txt`.
3. Apply the rule to `gmb6-sysmon` and record the number of matching process starts and the `event_id` of each one.
4. Justify your logic (see What to submit).

### Task 2: a member added to a privileged group by an unapproved account

**The bank's rule.** Detect a member added to one of the bank's privileged groups by an account that is not approved to do so.

- **Events:** 4728, 4732 and 4756 (a member was added to a security-enabled global, local or universal group). Removals (4729, 4733, 4757) are not part of the rule.
- In these events `TargetUserName` is the group's name and `SubjectUserName` is the account that made the change.
- **Privileged groups** (whole names, as written): `Domain Admins`, `Enterprise Admins`, `Schema Admins`, `Administrators`, `Account Operators`, `Backup Operators`.
- **Approved accounts** (whole names, compared without regard to letter case): `adm-iam01` and `adm-iam02` (the identity team) and `svc-build` (the workstation build process). An addition made by any other account matches.

**Spreadsheet method.** In `gmb6-windows-security.csv`, filter `windows_event_code` for 4728, 4732 and 4756. Then filter `TargetUserName` by ticking the six privileged group names exactly (not a "contains" filter). Then filter `SubjectUserName` to untick the three approved accounts.

1. Write the detection logic in SPL, ending with the triage fields, a severity and an ATT&CK technique tag.
2. Write the same detection as a Sigma rule from `sigma-template.txt`.
3. Apply the rule to `gmb6-windows-security` and record the number of matching events and the `event_id` of each one.
4. Justify your logic (see What to submit).

### Task 3: RC4 service tickets for many services in a short time

**The bank's rule.** Detect an account requesting Kerberos service tickets with RC4 encryption for many different services in a short time.

- **Events:** 4769 (a Kerberos service ticket was requested). `TargetUserName` is the requesting account (written `user@GMB.LOCAL`) and `ServiceName` is the service account the ticket is for.
- `Status`, `TicketOptions` and `IpAddress` are not part of the rule.
- **Report every 4769 event that matches**, not only the account.

A 4769 event E **matches** when all three of these hold:

1. E's `TicketEncryptionType` is `0x17`.
2. Take the 4769 events with `TicketEncryptionType` `0x17` and the same `TargetUserName` as E (whole value, as written) whose `timestamp_utc` is within 10 minutes either side of E's: at or after E's time minus 10 minutes, and at or before E's time plus 10 minutes. **E itself is included.**
3. Those events name **at least 5 different** `ServiceName` values (whole values, as written).

**Spreadsheet method.** In `gmb6-windows-security.csv`, filter `windows_event_code` for 4769 and `TicketEncryptionType` for `0x17`. Make a pivot table of the filtered rows with `TargetUserName` and then `ServiceName` as rows (count of `event_id` as the value) to see how many different services each account asked for during the day. For each account with 5 or more, filter to that account, sort by `timestamp_utc`, and read which rows fall within 10 minutes, either side, of rows for at least 5 different services. An account with 5 or more services in the day does not match unless they fall within the window; check each candidate row against the rule.

**Before you justify this one**, reread Lesson S06-L03, section 4. RC4 is a signal, not proof: some service accounts legitimately receive RC4 tickets where RC4 is still explicitly enabled, as it is at the bank, and a requester can ask for AES tickets, which this rule misses (both are Lesson S06-L03's statements: the course's reading of Microsoft's 4769 page, not sentences on it); the 4769 fields that show what a service supports are left out of the course files, so you judge from `TicketEncryptionType` alone; and the events show ticket requests, not what anyone did with the tickets.

1. Write the detection logic in SPL, ending with the triage fields, a severity and an ATT&CK technique tag.
2. Write the same detection as a Sigma rule from `sigma-template.txt`. Sigma can count distinct values per account over a time span with a correlation rule; it cannot list every matching event. Express what you can and state in the description what it does not express.
3. Apply the rule to `gmb6-windows-security` and record the number of matching 4769 events and the `event_id` of each one.
4. Justify your logic (see What to submit).

## What to submit

**The limit.** One answer holds at most 20,000 characters, counting spaces and line ends, and no attachment. Text beyond that is lost, and you may see no warning. Keep yours under 18,000.

Submit one answer through the practical "Lab 06 deliverable" on the platform. For each of the three detections, give:

1. **The logic in SPL**, laid out one command per line as in Lesson S04-L05, ending with the triage fields, a severity and an ATT&CK technique tag.
2. **The Sigma rule**, copied from your filled-in template.
3. **The result on the course dataset**: the count, and the `event_id` value of every matching event.
4. **A short justification** (about 150 to 250 words), covering the four points below.

The justification for each detection covers:

- the assumption behind each constant (each list, the window and the threshold);
- at least two kinds of look-alike event in the file (events that resemble the behaviour closely enough for a simpler version of the logic to select them, but are not it) and the condition of yours that excludes each;
- one blind spot;
- the observable your rule rests on, where it sits on the Pyramid of Pain, and why it is more resilient than an indicator-based alternative an analyst could have used instead, such as an address, a hash, a file name or one account's name (Lesson S06-L05).

The SPL is marked as written logic. You do not need to have run it, and you do not need Splunk for any part of the lab.

## If you have Splunk

This section is optional. Everything above can be completed from the files alone, and the correct answers are the same whichever path you use.

- Load `gmb6-sysmon.json`, `gmb6-windows-security.json` and `gmb6-entra-signin.json` into an index named `de101`, with the source types `de101:sysmon`, `de101:security` and `de101:signin`. These are course names, not source types created by a Splunk add-on. See Splunk's own documentation on getting data in for how to upload a file and set its index and source type.
- Take each event's time from `timestamp_utc`, which is UTC in the format `%Y-%m-%d %H:%M:%S`. After loading, check that the first row of each file shows the right time, and that the event count matches the number of rows in the file, before you write any search.
- Search with the time range set to cover 12 January 2027 from 00:00 to 24:00 UTC, or to All time, since the index holds only that day. If the times Splunk displays differ from `timestamp_utc`, compare with `timestamp_utc`.
- If your search gives a different result from your spreadsheet, treat the difference as a finding: work out which event is in one result and not the other, and which of the two methods applied the bank's rule correctly.

## References

- *Sysmon*, Microsoft Sysinternals: https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon
- *4732(S): A member was added to a security-enabled local group*, Microsoft Learn: https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4732
- *Audit Security Group Management* (4728, 4756 and the removal events), Microsoft Learn: https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/audit-security-group-management
- *4769(S, F): A Kerberos service ticket was requested*, Microsoft Learn: https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4769
- *4624(S): An account was successfully logged on*, Microsoft Learn: https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4624
- *MITRE ATT&CK* (Enterprise, v20.1), The MITRE Corporation: https://attack.mitre.org/
- *Sigma rules specification*, v2.1.0 (2025), SigmaHQ: https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-rules-specification.md
- *Sigma correlation rules specification*, v2.1.0 (2025), SigmaHQ: https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-correlation-rules-specification.md
- David J Bianco, *The Pyramid of Pain*, 2013 (revised 2014): https://detect-respond.blogspot.com/2013/03/the-pyramid-of-pain.html

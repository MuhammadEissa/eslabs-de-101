# Lab 04 — Write three detections

## Objectives

By the end of this lab you will be able to:

- **DE101-S04-O1** Build detections from the core SPL patterns: filter, aggregate, threshold, first-seen, rare-value, time-window.
- **DE101-S04-O3** Avoid the common logic errors: wrong time window, unbounded wildcards, case and encoding evasion, counting the wrong thing.
- **DE101-S04-O4** Add context at search time: asset and identity lookups, severity, technique tags.
- **DE101-S04-O5** Write logic another analyst can read, with a stated assumption for every constant.

Time: about 60 minutes of work in class, followed by a 10-minute debrief, or about 2 hours on your own. No SIEM is needed.

## Scenario

Gulf Meridian Bank is a fictional UAE bank. Its SOC lead, Karim Nassar, has approved three detection requirements from the team's backlog and wants them written, tested and ready for review by the end of the week:

1. A successful logon that follows a run of failed logons for the same account from the same source.
2. PowerShell started with an encoded command by anything other than the bank's approved deployment agent.
3. A new Windows service whose program file is outside the folders where the bank installs software.

The bank has given you one working day of logs from its servers and workstations to build against: 17 November 2026, a Tuesday. It is a real-looking day. Most of it is ordinary work, and some of the ordinary work looks a lot like the behaviours above. Nobody has told you whether any of the three behaviours happened that day. Your detections have to say so, and say exactly which events.

You are the detection engineer. For each requirement you write the logic in SPL and as a Sigma rule, apply the logic to the day's events, and justify what it selects and what it leaves out.

## Before you start

**Files.** Download these from this lesson's resources. Each set of events comes as a CSV and as JSON lines; the two files of a set hold the same events with the same `event_id` values, so use whichever suits your tool.

- `gmb-windows-security.csv` and `gmb-windows-security.json`: Windows Security events 4624 (an account was successfully logged on), 4625 (an account failed to log on) and 4697 (a service was installed in the system).
- `gmb-sysmon.csv` and `gmb-sysmon.json`: Sysmon event 1 (process creation).
- `sigma-template.txt`: a Sigma rule template to copy for each task.

**Time window.** The files cover 17 November 2026 from 00:00:00 UTC up to, but not including, 18 November 2026 00:00:00 UTC. Every time in the files is UTC, in the `timestamp_utc` column, written `YYYY-MM-DD HH:MM:SS`. The bank's offices work 08:00 to 17:00 Gulf Standard Time (UTC+4), which is 04:00 to 13:00 UTC.

**Columns.** Each file has a header row.

- `event_id` is the course's id for one event, such as `GMB-SEC-000123` or `GMB-SMN-000123`. These are the ids you report. They are not Windows event numbers.
- `windows_event_code` is the Windows event number (4624, 4625 or 4697 in the Security file; 1 in the Sysmon file).
- `host` is the computer that logged the event.
- The other columns are named as in Microsoft's documentation for each event, for example `TargetUserName`, `IpAddress`, `LogonType`, `ServiceName` and `ServiceFileName` in the Security file, and `Image`, `CommandLine`, `User` and `ParentImage` in the Sysmon file. A column that does not apply to an event is empty, and some fields hold `-` where there is no value.

**Method without a SIEM.** Open each CSV in a spreadsheet (or the JSON lines in a text editor or script, if you prefer). Before you start:

- Freeze the header row and turn on filters for every column.
- Check that `timestamp_utc` has been read as a date and time, not as text: sort it and check that the order is correct, and that a formula such as adding one minute to a cell gives a sensible result. If it is text, convert the column with your spreadsheet's date conversion before using any time comparison.
- Keep the original order recoverable: the `event_id` values are in time order, so sorting by `event_id` restores it.
- Several of the bank's rules compare names without regard to letter case. Check how your spreadsheet treats case before you rely on a filter or a count-if: in two empty cells type `ADM-TEST` and `adm-test` and count one with a count-if whose condition is the other. If your program does not treat them as equal, add helper columns that lower the names with a `LOWER` function and compare those instead.

Each task below gives the bank's rule for that detection, exactly. Your result must follow the rule as written: where a rule says "exactly", "at least" or "before", it means it.

## Tasks

### Task 1: successful logon after repeated failures

**The bank's rule.** Detect a successful logon (event 4624) that is preceded, in the 10 minutes before it, by at least 10 failed logons (event 4625) for the same account from the same `IpAddress`.

- "The same account" means the same `TargetUserName`, compared without regard to letter case.
- "The same `IpAddress`" means exactly the same value in the `IpAddress` column.
- "In the 10 minutes before it" means a failure whose time is at or after the success's time minus 10 minutes, and before the success's time.
- `Status`, `SubStatus` and `LogonType` are not part of the rule.
- The result is the successful logons. The failed logons are evidence for each result, not results themselves.

**Spreadsheet method.** In `gmb-windows-security.csv`, add a helper column. On each row whose `windows_event_code` is 4624, it counts the rows with `windows_event_code` 4625, the same `TargetUserName`, the same `IpAddress`, and a `timestamp_utc` at or after this row's time minus 10 minutes and before this row's time. A count-if function with several conditions does this. In a spreadsheet where `timestamp_utc` is column B, `windows_event_code` column D, `TargetUserName` column H and `IpAddress` column R (check your own header row), the formula in row 2 is:

```text
=IF(D2=4624, COUNTIFS($D:$D, 4625, $H:$H, H2, $R:$R, R2, $B:$B, ">="&(B2-TIME(0,10,0)), $B:$B, "<"&B2), "")
```

Fill it down, then filter the helper column for 10 or more. Alternatively, pivot the 4625 rows by `TargetUserName` and `IpAddress` to find the large groups, then, for each large group, sort its rows by time and check each 4624 for that account and address, counting the failures in the 10 minutes before it.

1. Write the detection logic in SPL, ending with the triage fields, a severity and an ATT&CK technique tag (Lesson S04-L04).
2. Write the same detection as a Sigma rule from `sigma-template.txt`. Sigma's core rule format cannot say "followed by" on its own; express what you can (for example with a correlation rule) and state in the rule's description what it does not express.
3. Apply the rule to `gmb-windows-security` and record the number of qualifying successful logons and the `event_id` of each one.
4. Justify your logic: give the assumption behind each constant (the 10 failures, the 10 minutes, the choice of what to group by), name at least two kinds of event in the file that a simpler version of the logic would have selected and say which condition of yours excludes each, and name one blind spot.

### Task 2: encoded PowerShell outside the deployment agent

**The bank's rule.** Detect a process start (Sysmon event 1) where all three of these hold:

- **The program is PowerShell**: the file name at the end of `Image` (after the last backslash) is `powershell.exe` or `pwsh.exe`, in any letter case.
- **The command line uses the encoded-command parameter**: a word in `CommandLine` (words are separated by spaces; ignore double quotes) is `-EncodedCommand` or any shortened form of it from `-enc` upwards, in any letter case. So `-enc`, `-enco`, `-encod` and so on up to `-encodedcommand` all count; a word that starts `-enc` but then differs from `-encodedcommand`, or a word shorter than `-enc`, does not.
- **The parent is not the approved agent**: `ParentImage` is not exactly `C:\Program Files\Meridian\DeployAgent\mdagent.exe`, compared without regard to letter case. That full path is the only approved source of encoded commands at the bank.

**Spreadsheet method.** In `gmb-sysmon.csv`, filter `Image` for values ending in `powershell.exe` or `pwsh.exe`. Then filter `CommandLine` for text containing `-enc`. Read each remaining command line and check whether the matching word is the parameter as the rule defines it. Finally, remove the rows whose `ParentImage` is exactly the approved agent path, character for character apart from letter case.

1. Write the detection logic in SPL, ending with the triage fields, a severity and an ATT&CK technique tag (Lesson S04-L04).
2. Write the same detection as a Sigma rule from `sigma-template.txt`.
3. Apply the rule to `gmb-sysmon` and record the number of matching process starts and the `event_id` of each one.
4. Justify your logic: give the assumption behind each constant (the program names, the parameter forms, the approved parent), name at least two kinds of event in the file that a simpler version of the logic would have selected and say which condition of yours excludes each, and name one blind spot.

### Task 3: new service outside the approved folders

**The bank's rule.** Detect a new service (event 4697) whose `ServiceFileName` does not start with one of the approved folders: `C:\Windows\`, `C:\Program Files\` or `C:\Program Files (x86)\`. Ignore a leading double quote at the start of `ServiceFileName`, and ignore letter case. A service whose file is anywhere else needs review.

**Spreadsheet method.** In `gmb-windows-security.csv`, filter `windows_event_code` for 4697. Then read, or filter, `ServiceFileName` for values that do not begin, after any leading double quote, with one of the approved folders.

1. Write the detection logic in SPL, ending with the triage fields, a severity and an ATT&CK technique tag (Lesson S04-L04).
2. Write the same detection as a Sigma rule from `sigma-template.txt`.
3. Apply the rule to `gmb-windows-security` and record the number of matching new-service events and the `event_id` of each one.
4. Justify your logic: give the assumption behind each constant (the three folders, the quote and case handling), name at least two kinds of event in the file that a simpler or differently written version of the logic would have selected and say which part of yours excludes each, and name one blind spot.

## What to submit

**The limit.** One answer holds at most 20,000 characters, counting spaces and line ends, and no attachment. Text beyond that is lost, and you may see no warning. Keep yours under 18,000.

Submit one answer through the practical "Lab 04 deliverable" on the platform. For each of the three detections, give:

1. **The logic in SPL**, laid out one command per line as in Lesson S04-L05, ending with the triage fields, a severity and an ATT&CK technique tag.
2. **The Sigma rule**, copied from your filled-in template.
3. **The result on the course dataset**: the count, and the `event_id` value of every matching event.
4. **A short justification** (about 150 to 250 words): the assumption behind each constant, the look-alike events your logic had to exclude (events that resemble the behaviour closely enough for a simpler version of the logic to select them, but are not it) and the condition that excludes each, and one blind spot.

The SPL is marked as written logic. You do not need to have run it, and you do not need Splunk for any part of the lab.

## If you have Splunk

This section is optional. Everything above can be completed from the files alone, and the correct answers are the same whichever path you use.

- Load `gmb-windows-security.json` and `gmb-sysmon.json` into an index named `de101`, with the source type `de101:security` for the Security events and `de101:sysmon` for the Sysmon events. These are course names, not source types created by a Splunk add-on. See Splunk's own documentation on getting data in for how to upload a file and set its index and source type.
- Take each event's time from `timestamp_utc`, which is UTC in the format `%Y-%m-%d %H:%M:%S`. After loading, check that an event such as the first row of each file shows the right time, and that the event count matches the number of rows in the file, before you write any search.
- Search with the time range set to cover 17 November 2026 from 00:00 to 24:00 UTC, or to All time, since the index holds only that day. The `timestamp_utc` field is always UTC; if the times Splunk displays differ from it, compare with `timestamp_utc` rather than the displayed time.
- If your search gives a different result from your spreadsheet, treat the difference as a finding: work out which event is in one result and not the other, and which of the two methods applied the bank's rule correctly.

## References

- *4624(S): An account was successfully logged on*, Microsoft Learn: https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4624
- *4625(F): An account failed to log on*, Microsoft Learn: https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4625
- *4697(S): A service was installed in the system*, Microsoft Learn: https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4697
- *Sysmon*, Microsoft Sysinternals: https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon
- *about_PowerShell_exe* (Windows PowerShell 5.1), Microsoft Learn: https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_powershell_exe?view=powershell-5.1
- *Sigma rules specification*, v2.1.0 (2025), SigmaHQ: https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-rules-specification.md
- *Sigma correlation rules specification*, v2.1.0 (2025), SigmaHQ: https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-correlation-rules-specification.md
- *streamstats* command, Splunk Enterprise 10.9 SPL Search Reference, Splunk: https://help.splunk.com/en/splunk-enterprise/search/spl-search-reference/10.9/search-commands/streamstats

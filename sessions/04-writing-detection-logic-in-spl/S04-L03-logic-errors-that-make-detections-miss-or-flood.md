# S04-L03 — Logic errors that make detections miss or flood

## Overview

Most broken detections are not broken by a typing mistake. They are broken by logic that does exactly what it says and not what its author meant: a window that is too short, a wildcard that matches far more than intended, a comparison that is fooled by capital letters, or a count of the wrong thing. These errors make a detection miss the attack it was built for, or drown the SOC in alerts about something else. This lesson names the four families of logic error, shows how each one happens in SPL and Sigma, and gives you a checklist to run before any detection leaves your hands.

## Learning objectives

- **DE101-S04-O3** Avoid the common logic errors: wrong time window, unbounded wildcards, case and encoding evasion, counting the wrong thing

## 1. Wrong time window

A **logic error** is a flaw in detection logic that makes it select something other than the behaviour it was written for, even though the query runs without any error message. Time is where most of them start, in four ways.

**The search range and the schedule do not fit together.** A detection that runs every 15 minutes over the last 10 minutes never sees 5 minutes out of every 15. A detection that runs every 10 minutes over the last 60 reads each event six times and can alert on the same activity six times. The search range should cover the schedule interval, plus a margin for events that arrive late, and the logic or alert settings should stop a single event raising repeated alerts.

**The window is shorter than the behaviour.** A threshold of "ten in five minutes" says nothing about an attacker who makes ten attempts in fifteen. Every window is a bet on how fast the behaviour happens. Write down the speed you are betting on, and the evidence for it, as you would for any constant.

**Fixed buckets split the behaviour.** Lesson S04-L01 showed that `bin` puts events into buckets that start at fixed clock times, so a burst across a bucket edge can be split and missed. Sigma's correlation specification makes the same point about rules converted with fixed boundaries: they "could cause false negatives".

**Clock and time zone.** Splunk stores `_time` "in UNIX time, even though it displays in a human readable format". That is a single, unambiguous instant. The trouble starts when a detection turns that instant into an hour of the day, a working day or a date, because then it has to choose a time zone. Office hours are local; many logs, including this course's files, record time in UTC. Gulf Meridian Bank's offices work 08:00 to 17:00 Gulf Standard Time, which is UTC+4, so 08:00 in Dubai is 04:00 in the logs. A detection written with local hours against UTC data is wrong by four hours in every comparison, which the worked detection below shows on the course data.

## 2. Unbounded wildcards

An **unbounded wildcard** is a wildcard with nothing to stop it at one or both ends, such as `*net*`, so it matches the intended value and anything else that happens to contain the same characters. It causes two problems at once.

**It matches too much.** Suppose a detection is meant to notice the Windows `net.exe` command and is written as `Image="*net*"`. It matches `net.exe`, but also `netsh.exe`, `netstat.exe`, any program in a folder whose name contains "net", and any path with "Internet" in it. The detection floods, the analysts learn to ignore it, and the one `net.exe` that mattered is lost in the noise.

**It costs too much.** Splunk's Search Manual advises "Avoid using wildcards at the beginning of search terms" and warns that wildcards in the middle of a string, especially next to punctuation such as `-` or `_`, "might cause inconsistent results". An unbounded wildcard is both.

The fix is to say where the value must sit:

| Intent | Unbounded | Bounded in SPL | Bounded in Sigma |
|---|---|---|---|
| The program is `net.exe` | `Image="*net*"` | `Image="*\\net.exe"` | the `endswith` modifier on `Image`, value `\net.exe` |
| The path is under one folder | `Image="*Temp*"` | `Image="C:\\Users\\*\\AppData\\Local\\Temp\\*"` | the `startswith` modifier with the full folder, or `contains` with a backslash on both sides |
| A command-line switch is present | `CommandLine="*-s*"` | Split the command line into words and compare whole words | the `contains` modifier with the full switch and a leading space, or the `re` modifier |

Two of these rows still have a leading wildcard, because the start of a path varies. That is acceptable when the search has already been narrowed by index, source type and event code, and when the wildcard is bounded on the other side by a backslash or a full file name. What is never acceptable is a wildcard that is unbounded on both sides of a short string.

Sigma is clearer than SPL here, because its modifiers say the intent in words: `startswith`, `endswith` and `contains`, which "Puts `*` wildcards around the values". When you find yourself writing `contains` on a short value, ask whether you mean `endswith` or `startswith`.

## 3. Case and encoding evasion

**Case evasion** is when an attacker, a tool or simply a different log source writes a value in different letter case, so that a case-sensitive comparison misses it. **Encoding evasion** is when the same behaviour is written in a different form, such as an encoded command, a shortened parameter or a different separator, so that a literal match misses it.

### Know where SPL is case-sensitive

SPL is not consistent about case, and the differences are documented:

- **`search` terms and field values: not case-sensitive.** "By default, searches are case-insensitive." The `CASE()` directive asks for a case-sensitive match when you need one.
- **Field names: case-sensitive.** "Field names are case sensitive, but field values are not."
- **`where` and `eval`: case-sensitive.** The `where` reference states "The <eval-expression> is case-sensitive", and the `like()` function "performs a case-sensitive match".
- **CSV lookups: case-sensitive by default.** In the lookup definition, the "Case sensitive match" option is "Selected by default".

So a detection that filters with `search` terms is safe from case evasion, and the same logic moved into a `where` clause or matched against a lookup is not. The standard defence is to **normalise** before comparing: convert the value and the thing you compare it with to lower case with `lower()`, and store lookup keys in lower case. Then the logic reads the same whatever the source does.

The search below keeps successful logons by two named administrator accounts, whatever case the events record them in, by lowering the field before comparing it with lower-case names:

```spl
index=de101 sourcetype=de101:security windows_event_code=4624
| eval account=lower(TargetUserName)
| where in(account, "adm-it01", "adm-it03")
```

In Sigma the default is already the safe one. The specification says "All values are treated as case-insensitive strings", and the `cased` modifier exists for the rare case where you want a case-sensitive match. Regular expressions are the exception: "Regex is matched case-sensitive by default", and the `re|i` modifier makes them case-insensitive. When a Sigma rule is converted to SPL, check that the converted query keeps the case-insensitive meaning, especially if it uses `where`.

### Allow for more than one spelling

The same behaviour can be written in several ways, and detections that match one exact string miss the others. Four common forms:

- **Encoded content.** PowerShell's `-EncodedCommand` parameter "Accepts a base-64-encoded string version of a command", and Microsoft states "The string must be formatted using UTF-16LE character encoding". The command an analyst cares about is therefore not readable in the command line at all. Detections look for the parameter, or decode the content, rather than for the hidden words. Sigma has modifiers for searching inside encoded text: `base64`, `base64offset` and `utf16le`.
- **Parameter names in different forms.** A command line can name the same parameter in more than one way, and in different case; Microsoft's PowerShell page notes that "All parameters are case-insensitive". Which shortened forms a program accepts is a question for that program's own documentation, so a detection's requirement should list the forms it must cover, and its tests should include each one.
- **Different separators.** Sigma's `windash` modifier exists because, in the specification's words, "Windows command line flags can often be indicated by both characters", meaning `-` and `/`, and it also covers dash-like characters such as the en dash.
- **Quotes and spacing.** A path can be quoted or not, and a command line can have extra spaces. Strip a leading quote before comparing a path, and compare whole words rather than raw positions.

The principle behind all four: decide what the behaviour is (a program started with a particular capability), then match every way of writing it that your requirement names, and test each.

## 4. Counting the wrong thing

A threshold is only as good as what it counts. Three versions of this error are common.

**Counting events instead of entities.** `count` counts events; `dc()` counts distinct values. A detection for "one source trying many accounts" that uses `count` cannot tell 30 accounts tried once from one account tried 30 times, as Lesson S04-L01 showed. Before you write `count`, say aloud what one unit is: an event, an account, a host, a source address, a command line.

**Counting the evidence instead of the subject.** The alert should be about the thing an analyst must act on. A detection whose real question is "did a risky change succeed?" should produce one result per successful change, with the earlier events as context, not one result per earlier event. Otherwise one incident raises twenty alerts, and the alert count stops meaning anything.

**Counting with missing or empty values.** Grouping by a field assumes every event has a sensible value in it. Splunk's `stats` page does not say what happens to events that lack a `BY` field, so do not rely on either behaviour: give the field a value first, with `fillnull` ("Replaces null values with a specified value") or `coalesce` (which "returns the first value that is not NULL"), or filter those events out deliberately. Placeholder values cause the opposite problem. Windows logon events in this course's data record `-` in `IpAddress` for local logons, so every local failure on a server groups under the same "address" and can push it over a threshold that was meant for one remote source.

The same caution applies to filters. Splunk's `search` reference notes that `fieldA!="value2"` returns only events where `fieldA` exists, while `NOT fieldA=*` returns the events where it does not. An exclusion written with `!=` silently drops every event that lacks the field.

## 5. A pre-release checklist

Run these questions against every detection before it is reviewed. Each one maps to an error above.

| Question | Error it catches |
|---|---|
| Does the search range cover the schedule interval, with a margin for late events? | Gaps and repeats |
| What speed does each window assume, and what is the evidence? | Window shorter than the behaviour |
| Could the behaviour straddle a bucket edge? | Fixed-bucket splits |
| Is every time-of-day or date comparison in the right time zone? | Time zone error |
| Is every wildcard bounded on at least one side, and does it mean what it says? | Unbounded wildcards |
| Is any comparison done in `where`, `eval` or a lookup, and is the value normalised first? | Case evasion |
| Does the requirement list the spellings to cover, and does the test include each? | Encoding evasion |
| What is one unit of the count, and is it the thing the alert is about? | Counting the wrong thing |
| What happens to events where a grouped or filtered field is missing or `-`? | Missing values |

## Worked detection

### Requirement

Notice an interactive logon or an unlock on a bank workstation outside the bank's extended working hours, which the SOC sets as 06:00 to 20:00 Gulf Standard Time (UTC+4). Someone at a teller's desk at 02:00 may be a cleaner who found a written-down password, an insider, or a remote intruder on a workstation they have taken over. ATT&CK v20.1 lists the use of stolen legitimate credentials under T1078 Valid Accounts, with sub-technique T1078.002 Domain Accounts.

### Data source and fields

Windows Security event 4624 (successful logon) in `gmb-windows-security`, from the bank's workstations, whose `host` names start `GMB-WKS-`. Fields: `windows_event_code`, `LogonType` (2 is an interactive logon at the keyboard and 7 an unlock, in Microsoft's list), `TargetUserName`, `host`, and `timestamp_utc`, which is UTC.

### Logic

The detection keeps interactive logons and unlocks on workstations, takes the hour from the UTC timestamp, and keeps those before 02:00 or from 16:00 UTC, which is outside 06:00–20:00 in Gulf time. It then summarises by account and workstation.

```spl
index=de101 sourcetype=de101:security windows_event_code=4624 (LogonType=2 OR LogonType=7) host="GMB-WKS-*"
| eval utc_hour=tonumber(substr(timestamp_utc, 12, 2))
| where utc_hour < 2 OR utc_hour >= 16
| eval account=lower(TargetUserName)
| stats count as logons min(timestamp_utc) as first_utc max(timestamp_utc) as last_utc by account host
```

`substr(timestamp_utc, 12, 2)` takes the two characters of the hour from text such as `2026-11-17 13:40:00` (Splunk's `substr` counts from 1), and `tonumber` turns them into a number. Taking the hour from the UTC text keeps the logic independent of the time zone the search is displayed in.

Now the error. An earlier draft wrote the working hours as they appear on the bank's office door, `utc_hour < 6 OR utc_hour >= 20`, but compared them with UTC hours. Applied to the course files (worked out from the CSV, not run in Splunk), the draft selects 69 logons by 30 different people, nearly every member of staff, because ordinary morning logons between 06:00 and 10:00 Gulf time fall between 02:00 and 06:00 UTC. The corrected logic selects none: on that day the earliest interactive logon or unlock on a workstation was at 07:47 Gulf time and the latest at 18:01. The draft also had a blind spot it did not show: a logon at 21:00 Gulf time is 17:00 UTC, inside its "working hours".

### Sigma rule

Sigma's time modifiers extract a number, such as the hour, from a date value. The specification warns that they are "not designed to handle timezone or format conversions", so the rule lists UTC hours and says so in its description.

```yaml
title: Workstation logon outside extended working hours
id: 1c7a5e93-2d48-4b6f-a0e1-9f3b8c6d2e47
status: experimental
description: DE 101 S04 worked detection. Interactive logon or unlock on a workstation outside 06:00-20:00 Gulf Standard Time. Hours are UTC (UTC+4 offset applied by hand).
logsource:
    product: windows
    service: security
detection:
    selection:
        EventID: 4624
        LogonType:
            - 2
            - 7
        host|startswith: 'GMB-WKS-'
    selection_time:
        timestamp_utc|hour:
            - 0
            - 1
            - 16
            - 17
            - 18
            - 19
            - 20
            - 21
            - 22
            - 23
    condition: selection and selection_time
tags:
    - attack.initial-access
    - attack.t1078.002
level: medium
```

### Why each constant

- **06:00 to 20:00 Gulf time.** The offices work 08:00 to 17:00; two hours either side allows for early starters and late finishers. On the course day every workstation logon fell inside it. Reviewed after each quarter's results, and at once if branch opening hours change.
- **The UTC+4 offset.** Written into the logic because the data is UTC and the requirement is local. If the logic is reused for an office in another time zone, the hours must be recalculated.
- **Logon types 2 and 7.** Keyboard logons and unlocks are the ones that mean a person at the device. Network logons (type 3) happen at any hour from background tasks, so they are out of scope here.
- **`GMB-WKS-` host prefix.** Assumes the naming standard for workstations; servers are monitored by other detections.

### Blind spots

- **Remote use of a workstation** that produces no interactive logon or unlock, such as a remote tool running under an existing session.
- **Cached logons** on a laptop away from the network (logon type 11 in Microsoft's list) are not selected.
- **Activity inside working hours.** An intruder who works during the day is invisible to this detection by design.
- **Workstations outside the naming standard**, and any day when the offices keep other hours, such as a public holiday, when the hours should be stricter.

### False positives

- Staff working late at month end or during an incident, especially in finance and IT.
- Branch staff arriving early for a cash delivery.
- An IT engineer patching or rebuilding workstations overnight with a personal account rather than an administrator account.

## Knowledge check

1. A detection meant to find the `whoami.exe` command is written as `Image="*who*"`. Name two problems with it and give a bounded version.

Answer: It matches any program or folder containing "who", so it can flood with unrelated programs, and its leading wildcard is the costly form Splunk advises against. Bounded: `Image="*\\whoami.exe"` in SPL, or `Image|endswith: '\whoami.exe'` in Sigma.

2. An analyst moves a filter from `search` terms (`User=admin*`) into `| where like(User, "admin%")`. What changes, and how do you fix it?

Answer: `search` values are case-insensitive, but `like()` in `where` is case-sensitive, so `Admin01` and `ADMIN01` now slip through. Normalise first: `| eval user=lower(User) | where like(user, "admin%")`.

3. Why is an exclusion such as `ParentImage!="C:\\Tools\\agent.exe"` riskier than it looks?

Answer: In `search`, `!=` returns only events where the field exists and has another value, so any event without `ParentImage` is silently dropped, not kept. If the intent is "keep everything except that parent", use `NOT ParentImage="C:\\Tools\\agent.exe"` or make sure the field is always present.

## Key terms

- **Case evasion** — Avoiding a detection, deliberately or by accident, by writing a value in different letter case so that a case-sensitive comparison misses it.
- **Encoding evasion** — Avoiding a detection by writing the same behaviour in a different form, such as an encoded command, a shortened parameter or a different separator, so that a literal match misses it.
- **Logic error** — A flaw in detection logic that makes it select something other than the behaviour it was written for, while still running without any error message.
- **Normalise** — To convert values to one standard form, such as lower case or a path without quotes, before comparing or grouping them.
- **Unbounded wildcard** — A wildcard with nothing to stop it at one or both ends, such as `*net*`, so that it matches the intended value and anything else containing the same characters.

## Summary

- Time errors come from a range that does not fit the schedule, a window shorter than the behaviour, fixed-bucket splits, and time zones; `_time` is a UNIX instant, but hours of the day are local.
- Bound every wildcard on at least one side and say where the value must sit; Sigma's `startswith`, `endswith` and `contains` make the intent explicit.
- `search` values are case-insensitive; `where`, `eval`, `like()` and CSV lookups by default are case-sensitive. Normalise with `lower()` before comparing.
- Count the thing the alert is about, as a distinct value if that is what you mean, and handle missing and placeholder values on purpose.
- **Practical takeaway:** run the pre-release checklist on every detection, and keep one test event per spelling, case and edge the requirement names.

## References

- *Use CASE() and TERM() to match phrases*, Splunk Enterprise 10.9 Search Manual, Splunk: https://help.splunk.com/en/splunk-enterprise/search/search-manual/10.9/search-primer/use-case-and-term-to-match-phrases
- *where* command, Splunk Enterprise 10.9 SPL Search Reference, Splunk: https://help.splunk.com/en/splunk-enterprise/search/spl-search-reference/10.9/search-commands/where
- *Comparison and Conditional functions*, Splunk Enterprise 10.9 SPL Search Reference, Splunk: https://help.splunk.com/en/splunk-enterprise/search/spl-search-reference/10.9/evaluation-functions/comparison-and-conditional-functions
- *search* command, Splunk Enterprise 10.9 SPL Search Reference, Splunk: https://help.splunk.com/en/splunk-enterprise/search/spl-search-reference/10.9/search-commands/search
- *Sigma modifiers appendix*, v2.1.0 (2025), SigmaHQ: https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-appendix-modifiers.md
- *about_PowerShell_exe* (Windows PowerShell 5.1), Microsoft Learn: https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_powershell_exe?view=powershell-5.1
- *4624(S): An account was successfully logged on*, Microsoft Learn: https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4624
- *Valid Accounts* (T1078), MITRE ATT&CK v20.1, The MITRE Corporation: https://attack.mitre.org/techniques/T1078/

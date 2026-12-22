# S03-L05 — Writing a logging change request

## Overview

Finding a data gap is half the job; the other half is getting it closed by someone who does not report to you. Server, endpoint, network and cloud teams own the settings, and the SIEM budget belongs to someone else again. A logging change request is how a detection engineer asks for a change in terms those people can approve: what will be recorded, exactly which setting changes, what it will cost, what it unlocks, and how to undo it. This lesson shows how to write one, with the volume estimate done properly.

## Learning objectives

- **DE101-S03-O5** Write a logging change request that names the event, the setting, the volume cost and the detection it unlocks

## 1. Why a change request, and who reads it

A **logging change request** is a written proposal to change what a log source records or how it is collected, made to the team that owns the source and to whoever approves SIEM capacity. In most organisations it goes through the normal change process, so it is read by people who are not detection engineers: a server engineer who wants to know what the setting does to performance, a privacy or data protection officer who wants to know what personal data will be collected, a SOC lead who has to fit it into a licence, and a change board that wants to know how to undo it.

Each of those readers asks one question, and a good request answers it before it is asked:

| Reader | Question | The part of the request that answers it |
|---|---|---|
| SOC lead or budget owner | What do we get for the cost? | The detection it unlocks; the volume cost |
| Data owner (server, endpoint, cloud team) | What exactly do you want me to change, where? | The event; the setting; the scope and deployment |
| Data protection officer | What new data will we hold, and who can see it? | The data risk |
| Change board | What can go wrong and how do we undo it? | The operational risk; the rollback |
| You, three months later | Did it work? | The verification |

The four parts that this session's objective names are the core: **the event**, **the setting**, **the volume cost** and **the detection it unlocks**. The course template adds risk, rollback and verification, because a request without them usually comes back with those questions attached.

## 2. The four core parts

### The detection it unlocks

Start here, because it is the reason for everything else. Name the backlog requirement, the gap your audit found (with its evidence), what becomes detectable, and, honestly, what will still not be covered. "Better visibility" is not a benefit anyone can weigh. "Requirement REQ-nn, an identity outside the payments team invoking the payment-approval Lambda function, becomes detectable; invocations from AWS accounts outside the trail's scope remain a blind spot" is.

A change that unlocks nothing on the backlog may still be worth making, but it competes for the same capacity as changes that do, and it should say so.

### The event

Name the log, the event or event type, and the fields the detection needs, using the names the source writes. Say where the event is written, because that decides where it must be collected from (Lesson S03-L01: Windows logon events are written on the computer that was accessed). If the source is already collected and only part of what it can record is missing, say that: "CloudTrail is already collected from this account; its trail logs management events only, so invocations of the function (Lambda `Invoke`, a data event) are absent."

### The setting

Name the exact setting, its current value and its new value, where it is changed and on which systems. Vague settings cannot be approved or tested:

- **Too vague:** "Turn on PowerShell logging on servers."
- **Specific:** "In GPO SRV-BASELINE, enable *Administrative Templates → Windows Components → Windows PowerShell → Turn on PowerShell Script Block Logging*; scope: the 'Clinical servers' organisational unit, 210 servers; deploy to the 10-server pilot group first."

Include the scope as a number of a number ("75 of 90 servers"), so the reader knows what is left out. If the change is to collection rather than to the source (an input interval, a parser, a forwarding rule), name the collection setting in the same way.

### The volume cost

The **volume cost** is the extra data per day the change sends to the SIEM, and what that costs in licence, storage and processing. It is the part most often guessed, and a guessed number is the quickest way to lose the change board's trust. Lesson section 3 shows how to estimate it from evidence.

## 3. Estimating the volume cost

There are no reliable "typical" figures for events per host per day: they depend on what each system does, how it is configured and what it runs. Product documentation gives only rough guidance (Microsoft describes Audit Process Creation's volume as "Medium to High, depending on the process activity on the computer"). Estimate from your own measurements.

**Step 1: measure on a pilot.** Enable the setting on a small group of systems that represents the full scope (not only the quietest ones) for at least a week, including a busy day. Measure the events per system per day and the average size per event as the SIEM stores it.

**Step 2: calculate.** For a new event type:

```text
added GB per day = systems in scope x events per system per day x average KB per event / 1,000,000
```

For a change that adds detail to events you already collect (such as a field), measure the size before and after on the pilot:

```text
added GB per day = current GB per day for those events x (new average size / old average size - 1)
```

State which convention you use for a gigabyte (this course uses 1 GB = 1,000,000 KB) and keep to it.

**Step 3: compare with capacity.** Add the result to the current average daily volume and compare it with the licence or capacity limit. Many organisations set a rule for this, such as a level above which the SOC lead must approve or another source must be reduced.

**Step 4: work out storage.** Added GB per day multiplied by the source's retention in days gives the extra storage held at any time.

**Step 5: offer ways to reduce it.** For each, say what it costs in visibility: a narrower scope (and which systems are left out), a filter at the source (and what it drops), shorter retention (and what that does to investigations).

**A worked estimate.** Al Noor Health, the fictional hospital group, wants PowerShell script block logging on its 210 clinical servers. Microsoft documents that when script block logging is enabled, "PowerShell records the content of all script blocks that it processes" as event **4104** in the `Microsoft-Windows-PowerShell/Operational` log, and that it is enabled by the Group Policy setting *Turn on PowerShell Script Block Logging* (under *Administrative Templates → Windows Components → Windows PowerShell*). (PowerShell 7 writes to a different log, `PowerShellCore/Operational`, so it needs its own collection.) Al Noor's pilot on 10 servers over 7 days measured, in its own SIEM:

- 1,900 events 4104 per server per day on average (busiest server 6,400);
- 2.5 KB average stored size per event.

The calculation:

```text
210 servers x 1,900 events x 2.5 KB = 997,500 KB = about 1.0 GB per day
Busiest-day check: if every server behaved like the busiest pilot server,
210 x 6,400 x 2.5 KB = 3,360,000 KB = about 3.4 GB per day
```

Al Noor's SIEM licence is 200 GB per day and its 30-day average is 171 GB, so the change raises the average to about 172 GB, well inside the limit even on the busiest-case figure. At 180 days' retention it holds about 180 GB of extra storage. (All of these figures are Al Noor Health's invented course data, not typical values.)

**When no pilot is possible.** Sometimes the change cannot be trialled first, for example on a small number of critical systems. Then say so in the request: give an upper bound from the nearest measurement you have (a test system, a similar group of servers, the current volume of a related event), label it as an estimate that has not been measured on the target systems, and make the first week after the change the measurement, with an agreed volume at which the change is rolled back. Never fill the gap with a number from an article or a vendor's sizing sheet presented as if it were yours; if you use one, name it as an outside figure and explain why your systems might differ.

Notice what the estimate does not do: it does not quote a figure from a vendor or a forum. It uses the organisation's own pilot, shows the arithmetic, and gives a busy-case check so the reader sees the range.

## 4. Risk, rollback and verification

### Risk

Three kinds, each stated plainly:

- **Operational.** CPU, memory, disk and network on the systems that will log more. Microsoft warns, for example, that collecting all Sysmon image load events "will generate a significant amount of logging", and the linux-audit project that system call rules "affect performance". Say what the pilot showed.
- **Data.** New logs can hold sensitive content. Microsoft's PowerShell logging page warns that "with script logging enabled, credentials or other sensitive data used by a script can be written to the event log". Command lines likewise record whatever was typed, which can include passwords passed as arguments, connection strings, and personal or customer data. Say who will be able to search the new data, whether its access should be restricted, and whether the data protection officer must agree. Treat this as part of the request, not a reason to withdraw it.
- **Not changing.** State what stays undetectable if the change is refused. That is the honest counterweight to the cost.

### Rollback

**Rollback**, as defined in Lesson S01-L02, returns a system to its previous state. For a logging change it is usually simple, and it should be written exactly: "Set the GPO setting back to Not configured; servers apply it at their next policy refresh." Say who can do it and how quickly, and what would trigger it during the pilot (for example a server's CPU rising above an agreed level, or the daily volume passing a figure).

### Verification

A logging change is not finished when the setting is applied; it is finished when the data is there. Plan three checks, using Lesson S03-L04:

1. **Coverage:** the new events arrive from every system in scope (compare the host list with the asset list).
2. **Fields:** the fields the detection needs are filled at the expected rate.
3. **Detection:** a test that should make the detection fire does make it fire (Session 08 covers testing properly).

## 5. A complete request, and the common weaknesses

Here is the Al Noor Health request in the shape of the course template, shortened.

| Part | Content |
|---|---|
| Detection it unlocks | ANH-REQ-014 "PowerShell downloading and running code on clinical servers": today only the program name is visible, from process creation events; with script blocks the detection can read what the script did. Still not covered: PowerShell 7 until its log is also collected; code run by other script hosts |
| Event | Event 4104, `Microsoft-Windows-PowerShell/Operational` log, on each clinical server; the content of each script block |
| Setting | GPO SRV-BASELINE, *Turn on PowerShell Script Block Logging*: Not configured to Enabled; 'Clinical servers' OU, 210 of 210; pilot group of 10 first, then all |
| Volume cost | Pilot of 10 servers, 7 days: 1,900 events per server per day, 2.5 KB each; 210 x 1,900 x 2.5 KB = about 1.0 GB per day (busiest case about 3.4); 30-day average from 171 to about 172 GB against a 200 GB licence; about 180 GB extra storage at 180 days |
| Risk | Pilot showed no measurable CPU change; script text can include credentials and patient identifiers, so the index is restricted to the SOC and the data protection officer has been consulted |
| Rollback | Set the GPO setting back to Not configured (server team, within one policy refresh); trigger: pilot volume above 5 GB per day or any application fault on a pilot server |
| Verification | All 210 servers send 4104 within 2 days of rollout; script text present in at least 99% of events; a test script on a pilot server makes the detection fire |

The common weaknesses reviewers send back:

- **No detection named.** "For visibility" or "best practice" gives the approver nothing to weigh against the cost.
- **A product name instead of a setting.** "Enable Sysmon" or "turn on auditd" does not say which events, which rules or which configuration.
- **A guessed or borrowed volume.** A figure from a blog or a vendor slide, with no pilot behind it.
- **The whole estate when the requirement needs part of it.** Asking for every event type on every host is usually refused; asking for the event the detection needs on the systems in its scope is usually approved.
- **No data risk.** The first time the privacy question is asked in the change board, the request is delayed.
- **No verification.** The setting is applied, nobody checks, and the detection is written against data that never arrived.

Write the request so that someone who has never met you can approve it, apply it and check it. That is the test of a good one.

## 6. Choosing what to ask for

An audit usually finds more gaps than can be closed at once. Each change costs licence, people's time and goodwill with the data owner, so choose deliberately.

**Separate the kinds of change.** Gaps fall into groups with different owners and different costs:

- **A setting on an existing source** (an audit subcategory, a policy for an optional field, a configuration entry, an audit rule). Usually cheap in effort, owned by the platform team, and quick to roll back. These are the classic logging change requests.
- **A collection change** (an input interval, a forwarding route, a parser fix). Owned by SIEM engineering; often no new volume at all, but it may need testing against the SIEM's own limits.
- **More hosts for an existing source** (deploying an agent to systems that lack it). Larger effort, a deployment project rather than a setting.
- **A new source** (a log the organisation does not collect at all). The largest: onboarding, parsing, mapping, storage and ownership.

**Compare value for cost.** For each candidate, write down the requirements it unlocks and their priority, the added GB per day, and the effort. A setting that unlocks one high-priority requirement for a fraction of a gigabyte is usually the first request. A change that consumes most of the licence headroom for one medium requirement needs a stronger case or a cheaper design, such as a narrower scope or a source filter.

**Prefer the smallest change that meets the requirement.** If the requirement covers servers, ask for servers. If it needs one event type, ask for that event type, not the whole subcategory family. Small requests are approved faster, verified more easily and rolled back with less fuss.

**Say what you are not asking for.** A short list of the gaps you have deliberately left for later, with the reason, shows the approver that the request is part of a plan and stops the same gap being found again in the next audit as if it were new.

## Knowledge check

1. A request says: "Enable full Sysmon logging on all workstations to improve visibility." Name three things a reviewer would send it back for.

Answer: It names no detection or requirement it unlocks; "full Sysmon logging" is not a setting (which event types, which configuration filters, which configuration version); it has no volume cost from a pilot. It also lacks risk, rollback and verification, and probably asks for far more than any requirement needs.

2. A pilot on 8 of 300 servers measured 4,000 new events per server per day at 1.5 KB each. What is the estimated added volume for all 300 servers, in GB per day on the course's convention?

Answer: 300 x 4,000 x 1.5 KB = 1,800,000 KB, which is 1.8 GB per day. A good request also checks the busiest pilot server and says whether the 8 servers represent the whole group.

3. Why does a logging change request include a data risk section even when the change is only to an audit setting?

Answer: Because new logs can contain sensitive content, such as passwords in command lines or personal data in scripts, and widen who can see it through the SIEM. The data protection officer and the data owner need to know what will be collected and who can search it before they approve.

## Key terms

- **Logging change request** — A written proposal to change what a log source records or how it is collected, naming the detection it unlocks, the event, the setting, the volume cost, the risks, the rollback and how the result will be verified.
- **Pilot group** — A small, representative set of systems on which a change is applied first, to measure its effect before it is applied to the full scope.
- **Rollback** — The step that returns a system to its previous state if a release causes harm; for a detection, usually disabling it or restoring the previous version.
- **Script block logging** — The Windows PowerShell feature that records the content of the script blocks PowerShell processes, as event 4104 in the PowerShell Operational log.
- **Volume cost** — The extra data per day that a logging change sends to the SIEM, estimated from measurement, and what it costs in licence, storage and processing.

## Summary

- A logging change request lets people who own the source and the budget approve a change: it names the detection it unlocks, the event, the exact setting and the volume cost, plus risk, rollback and verification.
- Estimate volume from your own pilot: systems x events per system per day x size per event, with a busy-case check, compared with licence capacity and multiplied out for storage.
- State the data risk plainly: command lines and scripts can hold secrets and personal data.
- A change is finished when verification shows the data arriving from every system in scope with the fields filled.
- **Practical takeaway:** before you send a request, read it as each of its readers would and check that their one question is answered.

## References

- *about_Logging* (Windows PowerShell 5.1), Microsoft Learn: https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_logging?view=powershell-5.1
- *about_Logging_Windows* (PowerShell 7), Microsoft Learn: https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_logging_windows
- *Audit Process Creation*, Microsoft Learn (Windows security auditing reference): https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/audit-process-creation
- *Sysmon*, Microsoft Sysinternals: https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon
- *audit.rules(7)*, linux-audit project: https://github.com/linux-audit/audit-userspace/blob/master/docs/audit.rules.7

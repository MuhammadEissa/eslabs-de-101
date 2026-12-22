# Lab 03 — Audit a log inventory and write two change requests

## Objectives

By the end of this lab you will be able to:

- **DE101-S03-O2** Map data sources to the techniques they can and cannot reveal.
- **DE101-S03-O4** Check data quality: coverage across hosts, latency, missing fields, time skew, parsing errors.
- **DE101-S03-O5** Write a logging change request that names the event, the setting, the volume cost and the detection it unlocks.

Time: about 60 minutes of work in class, followed by a 10-minute debrief, or about 2 hours on your own. No SIEM is needed: the lab is done from two CSV files and a text template, with a spreadsheet or a text editor.

## Scenario

Gulf Meridian Bank is a fictional UAE bank. Its SOC lead, Karim Nassar, has a backlog of ten detection requirements that the detection engineering team plans to build in the first quarter of 2027. Before anyone writes logic, he wants to know which of the ten the bank's data can actually support. Rana Saleh, the bank's detection engineer, has gathered the log source inventory from the data owners: one row for each log source that bears on the ten requirements, as each team recorded it on 15 December 2026.

You are joining Rana for the audit. For each requirement you decide whether the data exists, covers the requirement's scope, carries the fields it needs, and arrives in time. Then you write the two logging change requests you would send first.

The backlog you are given is a reference backlog written by the course's instructor for this lab. It is not the backlog you built in Session 02, and you do not need your Session 02 work for this lab.

## Before you start

**Files.** Download these from this lesson's resources:

- `gmb-backlog-reference.csv`: the ten requirements, one per row (`req_id` REQ-01 to REQ-10), with the behaviour, the ATT&CK reference, the scope, the data needed in plain words, the detection's timing, the expected response and the priority.
- `gmb-log-inventory.csv`: the 13 of the bank's log sources that bear on this backlog, one per row (`source_id` LS-01 to LS-13).
- `logging-change-request-template.txt`: the template for your two change requests.

**Date of the data.** The inventory describes the bank as it stood on 15 December 2026. Dates in its columns are earlier than that.

**Reading the inventory.** Each row has these columns. Read every column; the evidence for a gap can be in any of them.

| Column | What it holds |
|---|---|
| `source_id`, `source`, `platform` | The source's id, name and platform |
| `covers` | Which systems or accounts the source comes from, in words |
| `covered_count`, `in_scope_count`, `count_unit` | How many of them send it, out of how many of that kind exist (for example 300 of 420 hosts) |
| `events_or_settings_enabled` | The audit policy subcategories, configuration entries, rules or trail settings in force |
| `optional_detail` | Optional settings and extra detail, such as whether command lines are recorded |
| `collection_and_destination` | How the SIEM collects it and the index it lands in |
| `typical_latency` | The usual delay between an event happening and it being searchable |
| `timestamp_format` | How the source writes its times |
| `field_and_parsing_notes` | Field names, and the results of the bank's own field checks and clock checks |
| `retention_days`, `daily_volume_gb` | How long the SIEM keeps the source, and its average daily volume |
| `owner`, `change_history`, `documentation` | The owning team, dated changes, and the documentation that exists |

**The bank's environment.** These facts are not in the inventory:

| Item | Count or fact |
|---|---|
| Domain controllers | 6 |
| Windows member servers | 420 (the bank calls them servers; this count excludes the domain controllers) |
| Windows workstations | 1,850: 1,240 at the two main sites (the Abu Dhabi head office and the Dubai main office, which the bank calls the head office workstation group) and 610 in 14 branches |
| Linux web servers in the DMZ | 24 (web-01 to web-24), all internet-facing |
| User accounts in the cloud identity tenant | 2,300 |
| AWS accounts | 5 |
| Name resolution | Every Windows and Linux host resolves names through the bank's four internal DNS servers, which forward queries for internet names to the internet service provider's resolvers |
| Local time | Gulf Standard Time, which the course takes as UTC+4 |

**The bank's rules for the audit.**

- **Timing.** A detection that runs every S minutes over the last W minutes is sure to see an event only if the event's latency is at most W minus S minutes. Use the upper figure in `typical_latency`. A source that fails this rule for a requirement, or that cannot meet the requirement's stated response time, fails the requirement's timing.
- **Retention.** A source must keep data at least as long as the requirement looks back.
- **Scope.** A source supports a requirement only for the systems or accounts it covers. Compare `covered_count` with the requirement's scope.
- **Fields.** A source supports a requirement only if every fact in the requirement's `data_needed` is recorded and correctly parsed. A product's own alerts are not the events a requirement's `data_needed` describes, so they do not supply those facts.
- **Verdicts.** Use exactly these three:
  - **Supported**: at least one source meets every condition (event switched on, scope, fields, timing, retention) for the whole scope.
  - **Partly supported**: some needed data exists, but it fails at least one condition for part of the scope, for one needed fact, or for the timing or retention.
  - **Not supported**: no source in the inventory records the behaviour's trace with the facts that define it, anywhere in the scope.
  - Indirect visibility (a source that records a side effect rather than the behaviour's own event, Lesson S03-L02) does not by itself make a requirement partly supported. Record it as a note beside the verdict.

**The bank's licence and sizing facts.** The SIEM licence is 450 GB per day. The 30-day average use is 420 GB per day (the total of the inventory's `daily_volume_gb` column). Any change that adds more than 10 GB per day needs the SOC lead's approval and a proposed saving elsewhere. The bank counts 1 GB as 1,000,000 KB. The bank keeps a file of measurements from pilots and tests of changes that its teams have proposed over the past year. Not every proposal relates to this backlog. These are the bank's own measurements, not typical industry figures:

| Proposed change | What the bank measured |
|---|---|
| Include Sysmon event 7 (ImageLoad) in the server configuration | Pilot on 5 core servers: 410,000 new events per server per day, average stored size 0.7 KB |
| Enable Audit Other Object Access Events (Success) on member servers | Pilot on 10 member servers, 24 to 30 November 2026: on average 180 new events per server per day (busiest server 900), average stored size 2.4 KB |
| Log CloudTrail S3 data events for the gmb-data-lake account | Test for 3 days: 22 million new events per day, average stored size 1.1 KB |
| Enable query logging on the four internal DNS servers | Test on one DNS server for 3 days: 9.5 million queries per day, average stored size 0.4 KB |
| Enable *Include command line in process creation events* on member servers | Pilot on 10 member servers, 24 to 30 November 2026: before command lines were enabled, 4688 events made up 62% of those servers' Security log volume; the number of 4688 events did not change; their average stored size rose from 1.2 KB to 1.5 KB |
| Enable Audit Process Creation (Success) with *Include command line in process creation events* on workstations | Pilot on 15 workstations: 6,800 new events per workstation per day, average stored size 1.5 KB |
| Log connections on one internal firewall between server networks | Test for 7 days: 14 GB per day |
| Add audit rules for program starts (`execve`, 64-bit and 32-bit forms, key `exec`) on the DMZ web servers | Test on web-01 and web-02 for 7 days: 52,000 new records per server per day, average stored size 0.9 KB |
| Include Sysmon event 22 (DnsQuery) in the workstation configuration | Pilot on 20 head office workstations: 3,100 new events per workstation per day, average stored size 0.8 KB |
| Deploy Sysmon to the 610 branch workstations | No pilot; the current head office volume per workstation is the best available figure |
| Change a SIEM collection setting (an add-on's query interval, a parser or a retention period) | No change in licence volume; a longer retention adds storage only |

**Method without a SIEM.** Open both CSV files in a spreadsheet (or a text editor). Freeze the header rows and turn on filters. Long cells are easier to read with text wrapping on, or by copying one row at a time into a text editor. Make your own audit sheet with one row per requirement and these columns: `req_id`, candidate sources (`source_id`), each condition checked, verdict, gaps found with evidence.

## Tasks

### Task 1: map each requirement to its candidate sources

For each of the ten requirements:

1. Write the facts in its `data_needed` as a short list, with its scope, its timing (S and W) and any look-back.
2. List every source in the inventory that could record the behaviour's trace, directly or indirectly (Lesson S03-L02). Note any source that looks relevant but cannot record the trace, and say why (vantage point, plane or the wrong kind of record).

### Task 2: check each candidate source against the requirement

For each candidate source of each requirement, check and record:

1. **Switched on:** is the event, event type or rule the requirement needs enabled in `events_or_settings_enabled`?
2. **Scope:** does `covered_count` of `in_scope_count` cover the requirement's whole scope?
3. **Fields:** is every needed fact recorded (`optional_detail`) and correctly parsed (`field_and_parsing_notes`, compared with `change_history`)?
4. **Timing:** does the source meet the bank's timing rule and the response time?
5. **Retention:** does `retention_days` cover the requirement's look-back?

### Task 3: give each requirement a verdict

For each requirement, give the verdict (Supported, Partly supported or Not supported) and every gap you found. For each gap, cite the evidence: the `source_id`, the column, and the value that shows it.

### Task 4: note other data quality problems

List any other data quality problem you find in the inventory that would matter to a detection, even if no requirement in this backlog fails because of it. For each, say which of the five checks in Lesson S03-L04 it belongs to, and give one kind of detection it would break. This task is for the class debrief; it is not part of what you submit.

### Task 5: write two logging change requests

Choose two gaps from your audit that a logging change could close or narrow, for two different requirements. For each, fill in a copy of `logging-change-request-template.txt`. Each request must name the event, the setting, the volume cost (calculated from the bank's sizing facts, with your arithmetic shown) and the detection it unlocks, as well as the risk and the rollback. Say in each request whether it needs the SOC lead's approval under the bank's 10 GB rule, and why you chose this change before the others.

## What to submit

**The limit.** One answer holds at most 20,000 characters, counting spaces and line ends, and no attachment. Text beyond that is lost, and you may see no warning. Keep yours under 18,000.

Submit one answer through the practical "Lab 03 deliverable" on the platform, with:

1. **The audit table**: one row for each of the ten requirements, with whether the source is present (Yes for Supported, Partly for Partly supported, No for Not supported) and the `source_id` of each source that provides data, and the gaps found, each with its evidence.
2. **Two logging change requests**, for two different requirements, each filled in from the template, each naming the event, the setting, the volume cost with its calculation, and the detection it unlocks, with its risk and its rollback step.

You do not need Splunk or any other SIEM for any part of this lab.

## References

- *Audit Process Creation*, Microsoft Learn: https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/audit-process-creation
- *Audit Other Object Access Events*, Microsoft Learn: https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/audit-other-object-access-events
- *4688(S): A new process has been created*, Microsoft Learn: https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4688
- *4698(S): A scheduled task was created*, Microsoft Learn: https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4698
- *Sysmon*, Microsoft Sysinternals: https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon
- *audit.rules(7)*, linux-audit project: https://github.com/linux-audit/audit-userspace/blob/master/docs/audit.rules.7
- *SigninLogs* table reference, Microsoft Learn: https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/signinlogs
- *Logging management events*, AWS CloudTrail User Guide: https://docs.aws.amazon.com/awscloudtrail/latest/userguide/logging-management-events-with-cloudtrail.html
- *Data Components*, MITRE ATT&CK v20.1: https://attack.mitre.org/datacomponents/

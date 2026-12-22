# S03-L04 — Checking data quality

## Overview

A source can be the right one, correctly configured and properly mapped, and still fail a detection: it arrives from four hosts in five, an hour late, with a field that went empty after an upgrade, stamped with the wrong clock. None of these raises an error. This lesson gives you five data quality checks (coverage across hosts, latency, missing fields, time skew and parsing errors), shows how each one breaks a detection, and how to measure each one with a search or a spreadsheet before you trust the source.

## Learning objectives

- **DE101-S03-O4** Check data quality: coverage across hosts, latency, missing fields, time skew, parsing errors

## 1. Why quality is a detection problem

Lesson S01-L05 defined the **data health check**: a scheduled check that alerts when a source stops arriving, drops well below normal volume or stops filling a field a detection uses. This lesson is about what to measure, first by hand when you audit a source, then routinely.

**Data quality**, in this course, means the degree to which a log source delivers what a detection assumes: from every system in scope, soon enough, with the fields filled, at the right time, and parsed correctly. Each part of that sentence is one check:

| Check | The detection assumes | When the assumption fails |
|---|---|---|
| Coverage across hosts | Every system in scope sends the source | Activity on the missing systems is invisible |
| Latency | Events arrive before the detection's window has moved past them | Late events fall outside every run, and the detection never sees them |
| Missing fields | The fields the logic reads have values | Conditions on empty fields are never true |
| Time skew | Each event's time is the time it happened | Events land in the wrong window, sequences appear in the wrong order |
| Parsing errors | Fields hold the values they are named for | Conditions match the wrong thing, or nothing |

All five fail silently. A detection with any of these problems runs, returns nothing, and looks healthy. That is why the checks belong in the data stage of the lifecycle, before the logic is trusted, and in the tune stage afterwards.

The searches in this lesson are written in SPL for an environment where the sources are in Splunk. None of them has been run in Splunk; each is described in words first, and the same check can be done in a spreadsheet from an export.

## 2. Coverage across hosts

**Coverage** is the share of systems in scope that actually send a source. It needs two lists: what should send (from an asset inventory, the configuration database or the directory) and what does send (from the SIEM). The gap between them is your blind spot.

This search lists every host that sent Windows Security events in the last seven days, with the time of its most recent event; it uses the `host` default field, which Splunk documents as "the originating hostname or IP address of the network device that generated the event".

```spl
index=gmb_wineventlog earliest=-7d
| stats count max(_time) as last_seen by host
| sort 0 host
```

Export the result and compare it, host by host, with the list of systems that should be there. Three outcomes matter:

- **Never seen.** In scope but absent: not onboarded, agent missing, or sending somewhere else.
- **Stopped.** Seen earlier but `last_seen` is days old: an agent failed, a host was rebuilt, a certificate expired.
- **Unexpected.** Sending but not in the asset list: the asset list is stale, which matters for any detection that uses it for **context**: the information added to an alert, beyond the matching events, that an analyst needs to judge it, such as who owns the account and how critical the system is (Lesson S04-L04 will add it with lookups).

Without a SIEM, the same check works in a spreadsheet: put the asset list in one column and the hosts that sent events in another, and use a lookup or count-if function to mark each asset as found or not found. Sort the not-found rows by host group to see whether the gap is scattered or concentrated in one place; a concentrated gap usually has one cause, such as one site, one image or one deployment group.

Two refinements make coverage meaningful. Measure it **per host group** (domain controllers, servers, each site's workstations), because an overall 85% can hide one site at 0%. And measure it **per event type** where policies differ between groups: a server group may send logons but no process starts because its audit policy differs from the others. "Sending the source" and "sending the event the detection needs" are different coverage figures.

## 3. Latency

**Latency** is the delay between the moment an event happens and the moment it can be searched. Splunk records both: `_time` holds "an event's timestamp expressed in UNIX time", and `_indextime` holds "the time that an event was indexed, expressed in Unix time". The documentation adds that "Because _indextime is a hidden field, it will not be displayed in search results unless renamed or used with an eval." ECS makes the same distinction with `@timestamp` ("when the event originated") and `event.ingested` ("when an event arrived in the central data store").

This search calculates the delay in seconds for each event in the last day, then reports the smallest and largest delay and the number of events per source type:

```spl
index=gmb_vpn earliest=-24h
| eval lag_seconds=_indextime-_time
| stats count min(lag_seconds) as min_lag max(lag_seconds) as max_lag by sourcetype
```

For a fuller picture, export `lag_seconds` and work out the median and the 95th percentile in a spreadsheet. The maximum alone is distorted by a single stuck event; the 95th percentile tells you what most late events look like.

**How latency breaks a detection.** A scheduled detection usually searches a window of event time, such as "the last 15 minutes", every 10 minutes. Suppose a source's events arrive 40 minutes after they happen. When the detection runs at 10:00 and searches 09:45 to 10:00, the events from that period have not arrived yet. They arrive at about 10:25 to 10:40, when the runs at 10:30 and 10:40 search 10:15 to 10:30 and 10:25 to 10:40, windows their timestamps do not fall in. The events are in the index; no run ever looks at them. The detection is not slow, it is blind.

Three responses, in order of preference:

1. **Reduce the latency at collection.** Often a polling interval or batching setting is the cause.
2. **Search further back.** Widen the window to cover the 95th percentile delay, and make the detection ignore events it has already alerted on.
3. **Select by index time.** Base the window on when events arrived rather than when they happened, so each run sees every event that arrived since the last one. Confirm in your SIEM's documentation how to do this before relying on it.

Whatever you choose, compare the latency with the requirement's response time. A requirement that says "contain within 30 minutes" cannot be met from a source that arrives after an hour, however good the logic.

## 4. Missing fields and parsing errors

### Missing fields: the fill rate

The **fill rate** of a field is the share of events of one type that have a value in it. A field can be missing because the source does not write it (a policy setting is off), because the event type does not have it (some logons have no source address), or because the parser did not extract it.

This search measures how often the `CommandLine` field has a value in process creation events, per host; it replaces empty values with an empty string first, using `fillnull`, which Splunk documents as replacing "null values with a specified value", so that `len` has something to measure. As in Lesson S03-L03, the field holding the Sysmon event number is assumed to be `EventID`; check the name in your own data.

```spl
index=gmb_sysmon EventID=1 earliest=-24h
| fillnull value="" CommandLine
| eval has_cmd=if(len(CommandLine)>0, "yes", "no")
| stats count by host, has_cmd
```

Any host with a large "no" count needs a look. In a spreadsheet, filter the export on the field, count the blanks and divide by the rows.

Set an expected fill rate for each field a detection depends on, with a reason. Some fields are legitimately empty for some events: Microsoft notes for 4624 that some network logons lack workstation information, and NTLM logons may lack network address details. A fill rate below what you expect is a finding; a fill rate that drops on a date is a change you need to explain.

### Parsing errors

A **parsing error** is a field whose value is wrong because the SIEM extracted it wrongly, not because the source wrote it wrongly. Typical causes: the product changed its log format in an upgrade, a new message type uses a different layout, a value contains the separator the parser splits on, or a field was renamed. The symptoms:

- a field that was filled now has the same value in every event (often empty or zero);
- the raw event text contains a value that no extracted field holds;
- values appear in the wrong field (an address in a port field);
- the field count per event changes on a date.

The check is to compare raw and parsed, on a small sample, before and after any change to the source or the parser. Read twenty raw events by eye next to their extracted fields. Then compare the fill rate and the distinct values of each important field before and after the change date. A parser that quietly stopped filling a field produces no error at all; this comparison is the only way you will see it.

Keep the source's **change history** beside these checks. Most parsing errors start on the day a product was upgraded or a parser was edited, and the dates are the quickest route from a symptom to its cause.

## 5. Time skew

**Time skew** is a difference between the time an event records and the time it really happened, beyond normal latency. It has two common causes, and they look different.

**Clock drift.** A host's clock is wrong, usually because it does not synchronise with a time server. Its events carry its clock's time. A host five minutes fast writes every event five minutes into the future. Signs: events whose time is later than their index time (negative lag), or a host whose events consistently sit apart from related events on other hosts.

**Time zone errors.** The host's clock is right, but its timestamps are in local time and the SIEM reads them as UTC (or the reverse). Every event from that source is shifted by exactly the offset: four hours for a source in the UAE, where this course takes local time (Gulf Standard Time) as UTC+4. Signs: a whole source offset from the others by a round number of hours; activity that peaks at an hour that does not match the working day.

This search finds events from the last day whose recorded time is later than the time they were indexed, which only happens when the source's clock or time zone is ahead:

```spl
index=gmb_wineventlog earliest=-24h
| eval lag_seconds=_indextime-_time
| where lag_seconds < 0
| stats count min(lag_seconds) as most_ahead by host
```

A clock that is behind does not show up this way; it looks like extra latency. Compare each host's lag with its neighbours': one host with lag far above the rest of its group is worth checking.

**How skew breaks a detection.** A single-host threshold is barely affected: all the host's events are shifted together. Detections that **relate events across hosts or sources** are the ones that break. "A logon from the VPN followed within 10 minutes by a remote desktop logon to a server" fails if one source is four hours off; "the same command on three hosts within five minutes" fails if one host is six minutes fast. Normalise time zones at parsing, require time synchronisation on every host that feeds a correlation, and record known offsets until they are fixed.

## 6. A data quality record

Put the five checks into one record per log source, dated, and keep it with the inventory:

| Item | Value |
|---|---|
| Source and scope | Which events, which host groups, how many systems should send |
| Coverage | How many sent in the last 7 days, per group; list of missing systems |
| Latency | Median and 95th percentile, with the dates measured |
| Fill rates | For each field a detection uses: expected, measured, date |
| Time | Time zone of the timestamps; time synchronisation status; any skew measured |
| Parsing | Date of the last raw-versus-parsed comparison; parser version; open issues |
| Changes | Dated changes to the source, its configuration or its parser |

Not every finding is equally urgent. Rank them by what they break: a gap that makes a high-priority detection blind on part of its scope comes before a gap that only delays a daily report. A useful order is: missing coverage or a missing field for a detection already in production (it is failing silently now); then problems that make a planned detection impossible; then problems that only reduce its accuracy, such as skew of a few seconds.

When you audit an inventory against a detection backlog, as you will in this session's lab, these are the columns you read. A source is fit for a detection only when every row is good enough **for that detection**: a 60-minute latency is fine for a daily report and fatal for a 15-minute containment target.

## Case

Al Noor Health, the fictional Abu Dhabi hospital group, has a detection named ANH-DET-052, "Logon to clinical servers from outside the clinical network". It reads Windows logon events (4624) from the group's clinical application servers and alerts when the source address is outside the clinical network's address range, 10.40.0.0/16. It runs every 15 minutes over the last 20 minutes.

During a recent incident review, the responders found that on 3 December an attacker had logged on to two clinical servers at the Al Ain hospital from a compromised administration workstation at 10.12.8.31. ANH-DET-052 did not fire. The detection engineer, Huda Rahman, pulled the following facts together:

- The asset list shows 14 clinical application servers: 8 at the Abu Dhabi hospital and 6 at Al Ain. In the last 30 days, logon events arrived from 11 of them. Two of the three that sent nothing are the two servers the attacker used; the third is an Abu Dhabi server decommissioned in November that is still in the asset list.
- The Al Ain servers' forwarder configuration was replaced on 18 November during a certificate renewal. The Al Ain servers that still send events stopped sending between 18 and 20 November and started again on 26 November.
- On the Al Ain servers that do send, the 4624 events' `IpAddress` field has been empty in every event since 18 November. Before that date it was filled in 96% of events. The raw events from those servers still contain an address after the text "Source Network Address:".
- The Al Ain servers' events show a median delay of 12 minutes between event time and index time. The Abu Dhabi servers' events show a median of minus 3 hours 58 minutes.

1. List every data quality problem in these facts, and name which of the five checks in this lesson would have found each one.
2. Which of the problems, on its own, would have stopped ANH-DET-052 firing for the 3 December logons? Explain how, for each one you name.
3. Write the three checks you would schedule for this source so that the next failure is noticed within a day, with the threshold for each.

## Knowledge check

1. A source's median latency is 8 minutes and its 95th percentile is 50 minutes. A detection on it runs every 5 minutes over the last 10 minutes. What happens to the late events, and what are two ways to fix it?

Answer: An event that arrives only after every window covering its time has already been searched is never searched by any run, so the detection misses it even though it is in the index. Fixes: reduce the latency at collection; widen the search window to cover the 95th percentile and suppress repeat alerts; or select events by index time, after confirming how your SIEM supports it.

2. The events from a building's door access system peak between 08:00 and 17:00 UTC, while every other source peaks between 04:00 and 13:00 UTC, matching office hours of 08:00 to 17:00 local time (this course takes local time as UTC+4). What is the most likely cause, and which detections does it break?

Answer: The access system writes local time and the SIEM reads it as UTC, so an event at 08:00 local (04:00 UTC) is stored as 08:00 UTC: every event appears four hours later than it happened. Single-source thresholds still work; detections that relate door events to other sources within a time window, or that use hours of the day, break.

3. What two lists do you need to measure coverage across hosts, and why measure it per host group?

Answer: The systems that should send the source (from the asset inventory or directory) and the systems that actually sent it in a recent period (from the SIEM). Per group, because a good overall figure can hide one group, such as one site or one server type, that sends nothing.

## Key terms

- **Clock drift** — A host's clock running fast or slow because it is not synchronised with a time server, so its events carry the wrong time.
- **Context** — The information added to an alert, beyond the matching events, that an analyst needs to judge it, such as who owns the account and how critical the system is.
- **Coverage** — The share of systems in scope that actually send a log source, or a specific event, to the SIEM. See also Detection coverage.
- **Data quality** — The degree to which a log source delivers what a detection assumes: from every system in scope, soon enough, with fields filled, at the right time, and parsed correctly.
- **Fill rate** — The share of events of one type that have a value in a given field.
- **Index time** — The time an event was stored in the SIEM and became searchable, recorded in Splunk as `_indextime`.
- **Latency** — The delay between the moment an event happens and the moment it can be searched in the SIEM.
- **Parsing error** — A field whose value is wrong or missing because the SIEM extracted it wrongly, not because the source wrote it wrongly.
- **Time skew** — A difference between the time an event records and the time it happened, beyond normal latency, caused by clock drift or time zone errors.

## Summary

- Five data quality checks decide whether a correctly chosen source can support a detection: coverage across hosts, latency, missing fields, time skew and parsing errors. All five fail silently.
- Measure coverage per host group and per event type, latency as a median and 95th percentile against the detection's window, and fill rates against an expected value with a reason.
- Late events fall outside every run's window; skewed events break correlations across hosts and sources; parsing errors usually start on the date of a change.
- **Practical takeaway:** keep a dated data quality record for every source a detection depends on, and judge each row against that detection's window and response time.

## References

- *Use default fields*, Splunk Enterprise 10.9 Knowledge Management Manual, Splunk: https://help.splunk.com/en/splunk-enterprise/manage-knowledge-objects/knowledge-management-manual/10.9/fields-and-field-extractions/use-default-fields
- *fillnull* command, Splunk Enterprise 10.9 SPL Search Reference, Splunk: https://help.splunk.com/en/splunk-enterprise/search/spl-search-reference/10.9/search-commands/fillnull
- *stats* command, Splunk Enterprise 10.9 SPL Search Reference, Splunk: https://help.splunk.com/en/splunk-enterprise/search/spl-search-reference/10.9/search-commands/stats
- *Event Fields* and *Base Fields*, Elastic Common Schema: https://www.elastic.co/docs/reference/ecs/ecs-event and https://www.elastic.co/docs/reference/ecs/ecs-base
- *4624(S): An account was successfully logged on*, Microsoft Learn: https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4624

# S04-L01 — Core SPL patterns for detections

## Overview

Most detections, however clever they look, are built from a handful of patterns: keep the events that matter, group them, compare a number with a limit, and decide what counts as new, rare or too fast. If you can recognise those patterns and write each one cleanly, you can read almost any detection and write most of the ones your SOC needs. This lesson takes you from "I can filter and count" to the six patterns this session uses, on Gulf Meridian Bank's own log files.

## Learning objectives

- **DE101-S04-O1** Build detections from the core SPL patterns: filter, aggregate, threshold, first-seen, rare-value, time-window

## 1. From a search to a detection

You already write searches that filter and count. A search becomes **detection logic** (the query or rule that selects the events a detection should alert on) when it is written so that it can run on a schedule, unattended, and produce a result that an analyst can act on without asking the author what it meant.

That change of purpose changes how you write. A hunting search can be loose, because the person running it reads every result. Detection logic has to be exact about four things:

1. **Which events it reads**: the index, the source type and the event codes.
2. **What it groups by**: the entity the alert is about, such as an account, a host or a source address.
3. **What it decides**: the condition that turns a group of events into an alert.
4. **What it shows**: the fields the analyst needs to start triage.

This session calls the reusable shapes of that logic **detection patterns**. Six of them cover most of what a SOC writes:

| Pattern | Question it answers | Typical SPL |
|---|---|---|
| Filter | Did this specific thing happen? | `search` terms, `where` |
| Aggregate | How much of it happened, per entity? | `stats count`, `dc()` by a field |
| Threshold | Is that amount more than normal? | `where count >= N` after `stats` |
| Time window | Did it happen within a short period? | `bin _time`, `streamstats time_window` |
| First-seen | Is this the first time we have seen it? | `stats min(_time)` compared with now |
| Rare value | Is this value unusual here? | `rare`, or `stats count` and a low cut-off |

Most real detections combine two or three of them. "Ten failed logons for one account from one address in ten minutes" is a filter, an aggregate, a threshold and a time window together.

### The course data

This session's examples and its lab use one working day of logs from Gulf Meridian Bank, the course's fictional UAE bank: 17 November 2026, from 00:00 to 24:00 UTC. There are two sets of events, each shipped as JSON lines and as a CSV with the same rows:

- `gmb-windows-security`: Windows Security events 4624 (successful logon), 4625 (failed logon) and 4697 (service installed).
- `gmb-sysmon`: Sysmon event 1 (process creation).

Field names follow Microsoft's documentation for each event (for example `TargetUserName`, `IpAddress`, `LogonType`, `Image`, `CommandLine`, `ParentImage`). Three fields are the course's own:

- `event_id` is a unique id for one event, such as `GMB-SEC-000123`. You cite it when you report results. It is **not** the Windows event number.
- `windows_event_code` is the Windows event number (4624, 4625, 4697 or 1).
- `timestamp_utc` is the event time in UTC.

When the course shows SPL against these files it assumes they were loaded into an index named `de101`, with the source type `de101:security` for the Security events and `de101:sysmon` for the Sysmon events. Those names are course choices, not names that a Splunk add-on creates. You do not need Splunk for this session: every query in it is also explained in words and written as a Sigma rule, and the lab is done from the files. None of the SPL in this session has been run in a real Splunk instance; where a lesson says what logic selects, that was worked out from the files.

## 2. Filter: say exactly what you mean

A filter keeps the events that matter. In SPL the cheapest filter is the first one, at the start of the search, using field and value pairs:

```spl
index=de101 sourcetype=de101:security windows_event_code=4625
```

Four rules from Splunk's documentation shape how you write filters:

- **Values are not case-sensitive in `search`; field names are.** Splunk's search tutorial states: "Field names are case sensitive, but field values are not." So `TargetUserName=ADM-IT01` and `TargetUserName=adm-it01` select the same events, but `targetusername=adm-it01` refers to a field that does not exist. If you need a case-sensitive match, the `CASE()` directive asks for one.
- **Put wildcards at the end.** The Search Manual says "The best way to use a wildcard is at the end of a term" and "Avoid using wildcards at the beginning of search terms", because prefix wildcards can cause performance problems. It also warns that wildcards in the middle of a string, especially next to punctuation such as `_` or `-`, can give inconsistent results.
- **Quote values that contain spaces, and double your backslashes inside quotes.** A Windows path such as `C:\Program Files\` contains both. Inside quotation marks, `\\` sends a literal backslash.
- **`!=` and `NOT` are different.** Splunk's `search` reference states that `fieldA!="value2"` returns events where `fieldA` exists and has another value, while `NOT fieldA=*` returns events where the field is missing. If some events lack a field, `!=` silently drops them.

The `where` command filters with an **eval expression** (a calculation or comparison written in SPL's expression language) instead of search terms. Use it when you compare two fields, compare numbers, or test a calculated value. Its rules differ from `search`: the `where` reference says "The <eval-expression> is case-sensitive", unquoted words are field names, and literal strings take double quotes. The only wildcard it accepts is through the `like()` function, which uses `%` for any run of characters; `like()` is also case-sensitive. Lesson S04-L03 returns to what this means for evasion.

## 3. Aggregate and threshold: count the right thing per entity

An aggregate turns many events into one row per entity. The `stats` command does this: in Splunk's words, "The `BY` clause returns one row for each distinct value in the `BY` clause fields." A threshold then keeps only the rows whose number is high enough.

The search below counts, for each account, the network logons it made and the number of different servers it logged on to, then keeps the accounts that reached five or more servers:

```spl
index=de101 sourcetype=de101:security windows_event_code=4624 LogonType=3
| eval account=lower(TargetUserName)
| stats dc(host) as servers count as logons by account
| where servers >= 5
```

Three choices in it matter more than they look:

- **The entity.** `by account` makes each result about one account. Grouping by `host` instead would answer a different question (which servers are busy?), and grouping by `account host` would give one row per account and server, so no row could ever show "many servers".
- **Normalising first.** `lower()` returns the string in lower case. Account names can appear in different cases in different events, and `stats` groups exact values, so normalising before grouping keeps one person in one row.
- **What is counted.** `count` counts events. `dc()` counts distinct values: `dc(host)` asks "how many different servers?", which is the question here. An account that logs on to one file server 400 times has a high `count` and a `dc(host)` of 1. Splunk notes that `distinct_count` "requires far more memory than the `count` function", which matters on large data.

`stats` replaces the events with a table. Afterwards only the fields you aggregated or grouped by are left. When you need the count **and** the original events, use `eventstats`, which, in Splunk's words, adds the aggregation as "a new field that is added to each of the events in your output". A common detection shape is `eventstats` to add a per-entity count to every event, then `where` to keep the events whose entity is over the threshold.

A threshold is a **constant**: a fixed value written into the logic, such as a count, a window length or a list. Every constant needs a stated assumption, and the assumption should come from evidence about normal activity. Lesson S04-L05 covers how to record it; for now, notice that "5" in the search above has no reason attached, which is exactly the flaw Session 01 found in the bank's old brute-force detection.

## 4. Time window: fixed buckets and following windows

Most behaviours that matter happen fast: many attempts in minutes, a chain of processes in seconds. A **time window** is the period within which the events must fall for the detection to count them together. There are three places a window can come from.

**The search's own time range.** A scheduled search runs over a range such as the last 10 minutes. Time modifiers set it in the search itself: `earliest=-10m latest=now`. Splunk's documentation states that a time range in the search bar "overrides the time range that is selected in the Time Range Picker". Whatever the search counts, it counts within that range.

**Fixed buckets.** The `bin` command, also called `bucket`, "puts continuous numerical values into discrete sets, or bins". With `span=10m` on `_time` it rounds each event's time down into a 10-minute bucket, so `stats ... by _time host` counts per host per bucket. The buckets are aligned to a fixed base time, so they start at fixed clock times. That is simple and cheap, but it has an edge problem: a burst that starts at 09:58 and ends at 10:04 is split across two buckets, and neither half may reach the threshold.

**A window that follows each event.** The `streamstats` command "adds cumulative summary statistics to all search results in a streaming manner". With its `time_window` argument the window is a length of time. Splunk's own example, `streamstats count time_window=5m`, "adds a count field to each event"; with the events in ascending time order (oldest first), that count is the number of events "in the previous 5 minutes". So each event can carry a count such as "how many processes this user started on this host in the minute before me". Splunk requires that "the events must be sorted in either ascending or descending time order" for `time_window` to work, and a limit in `limits.conf` (`max_stream_window`, 10,000 events by default) caps how many events a window holds. The page does not say whether an event exactly one window earlier is counted, so do not rely on the edge; the course's lab states its own window rule precisely so that the answer does not depend on it.

The search below is meant to give every process start a count of the starts by the same user on the same host in the preceding minute, then keep the events where that count reached 30, a burst that suggests a script rather than a person. Splunk's page shows `time_window` only without a `BY` clause and does not say how the window works per group, so treat the grouped form as something to test in Splunk before you rely on it:

```spl
index=de101 sourcetype=de101:sysmon windows_event_code=1
| eval user=lower(User)
| sort 0 _time
| streamstats time_window=1m count as starts_1m by host user
| where starts_1m >= 30
```

`sort 0` sorts every result: Splunk's `sort` reference says that without a count it stops at 10,000 results, and that `sort 0` "might have a negative impact" on performance. That is a cost you accept for correctness when the window logic needs every event in order.

The same choice appears in Sigma. Sigma's correlation specification lets a backend handle a time span with fixed boundaries, and asks it to warn when "Temporal relationships are only recognized within static time boundaries", because that "could cause false negatives". When you write the window, say which kind you mean.

## 5. First-seen and rare value

Some behaviours are suspicious not because of how often they happen but because they are new or unusual.

**First-seen.** A first-seen pattern alerts the first time a combination appears: an account logging on to a server it has never used, a process name never seen on a host. The SPL shape is to find the earliest time each combination appears across a long baseline period, then keep the combinations whose first appearance is recent:

```spl
index=de101 sourcetype=de101:security windows_event_code=4624 LogonType=10
| eval account=lower(TargetUserName)
| stats min(_time) as first_seen by account host
| where first_seen >= relative_time(now(), "-1d")
```

`min(_time)` gives the earliest time per group. `_time` is stored in UNIX time (seconds since 1970), so it can be compared with numbers. `now()` returns the time the search started, or for a scheduled search the time it was scheduled to run, and `relative_time(now(), "-1d")` gives the time one day before that. The search therefore needs a time range much longer than one day (the **baseline period**, the stretch of history that defines "seen before"); with only one day of data, as in the course files, every combination is "new". In production, teams usually keep the history in a lookup that the detection reads and updates, so that each run does not search months of data. Lesson S04-L04 covers lookups.

**Rare value.** A rare-value pattern alerts on values that occur very few times, such as a parent process seen once among thousands. The `rare` command "displays the least common values in a field", ten of them by default, with a `count` and a `percent` for each. More often detections use `stats count by` the value and a low cut-off, because that makes the cut-off an explicit, documented constant rather than "the bottom ten".

Both patterns depend heavily on the baseline: what counts as "new" or "rare" is only as good as the history behind it. If the history is short or the environment changes often (new servers, new software), first-seen and rare-value detections are noisy. They are strongest on stable things, such as the set of administrators who use remote desktop to domain controllers.

## Worked detection

### Requirement

Notice a single source address failing to log on to many different accounts within a short period. This is **password spraying**: an attack that tries one or a few common passwords against many accounts, so that each account sees only one or two failures. A per-account brute-force detection misses it by design, because no single account crosses its threshold. ATT&CK v20.1 lists it as T1110.003 Password Spraying, under T1110 Brute Force.

### Data source and fields

Windows Security event 4625 (an account failed to log on) from the bank's servers, in `gmb-windows-security`. Fields: `windows_event_code`, `TargetUserName` (the account tried), `IpAddress` (where the attempt came from), `host` (the server that logged it), `timestamp_utc`.

### Logic

The search keeps failed logons, puts them into 30-minute buckets, counts the distinct accounts each source address failed against in each bucket, and keeps the sources with ten or more.

```spl
index=de101 sourcetype=de101:security windows_event_code=4625
| eval account=lower(TargetUserName)
| bin _time span=30m
| stats dc(account) as accounts count as failures values(host) as targets by _time IpAddress
| where accounts >= 10
| table _time IpAddress accounts failures targets
```

Applied to the course files (worked out from the CSV, not run in Splunk), this logic selects one source address in one bucket: 25 failures against 25 different account names between 13:30 and 14:00 UTC. No other source address failed against more than two different accounts in any 30-minute bucket that day.

### Sigma rule

Sigma expresses this as a simple rule that selects failed logons, plus a **correlation rule**: a Sigma rule, defined in its own specification, that counts or relates the events matched by other rules, grouped by chosen fields over a time span. The two documents are separated by `---`. Sigma's usual field name `EventID` would need to be mapped to the course's `windows_event_code` when the rule is converted; that mapping is not set up in this course, and none of the session's Sigma rules has been converted.

```yaml
title: Failed logon
id: 8d1f0a52-3c47-4e8b-9f61-2a7b5c9d0e14
name: de101_s04_failed_logon
status: experimental
description: DE 101 S04 worked detection, base rule. Windows failed logons.
logsource:
    product: windows
    service: security
detection:
    selection:
        EventID: 4625
    condition: selection
level: informational
---
title: One source failing against many accounts
id: 3b6e9c21-7a45-4f0d-8e12-5c9a1d7f4b63
status: experimental
description: DE 101 S04 worked detection. Ten or more distinct accounts with failed logons from one source address within 30 minutes.
correlation:
    type: value_count
    rules:
        - de101_s04_failed_logon
    group-by:
        - IpAddress
    timespan: 30m
    condition:
        field: TargetUserName
        gte: 10
tags:
    - attack.credential-access
    - attack.t1110.003
level: medium
```

### Why each constant

- **10 distinct accounts.** At Gulf Meridian Bank one workstation serves one person, and the remote desktop users connect from one VPN address each, so a source that fails against more than two or three accounts is already unusual. On the course day no other source exceeded two. Ten leaves a wide margin above that evidence; it is reviewed if the bank adds more shared kiosks or a gateway that hides many users behind one address.
- **30 minutes.** Sprays that want to stay under lockout policies pause between rounds. Thirty minutes catches a round that tries a list of accounts at a pace of seconds or minutes per attempt. It is a balance between cost and recall, not a measured spray speed.
- **Fixed 30-minute buckets.** Chosen for cost and simplicity. The price is the edge problem described in section 4.

### Blind spots

- **Slow sprays.** A spray that tries a few accounts every hour never reaches ten in one bucket.
- **Bucket edges.** A round of 16 accounts split 8 and 8 across two buckets is missed. A following window (`streamstats time_window`) closes this gap at more cost.
- **Many sources.** A spray spread across many addresses puts few accounts behind each one.
- **Other logon paths.** VPN, web mail and cloud sign-ins are not in this source. Sprays often target them first.
- **Missing or shared addresses.** Some logons record `-` instead of an address; every such failure is grouped under one value, which can hide or inflate a source.

### False positives

- A shared device or gateway where many people sign in, such as a training room PC or a remote access gateway that presents one address for many users.
- A misconfigured application or script that tries a list of service accounts.
- The bank's own vulnerability scanner or a penetration test, which would be benign true positives if the activity was authorised.

## Knowledge check

1. A colleague adapts the worked detection above but writes `stats count as accounts by IpAddress` instead of `dc(account)`. What does the new version count, and why does that break it as a spraying detection?

Answer: It counts failed logon events per source, not different accounts. One account retried 30 times from one device now looks the same as 30 accounts tried once, so stale passwords on phones and drives flood it, while the spray it was built for is no longer distinguished from them. Spraying is about breadth, so the count must be `dc()` of the normalised account name.

2. Why does a first-seen detection run over only one day of data treat everything as new?

Answer: First-seen compares each combination's earliest appearance with a cut-off. If the history covers only the same day, every combination's earliest appearance is inside the cut-off. It needs a baseline period much longer than the window it alerts on, or a stored history in a lookup.

3. A script starts 40 processes on one host between 10:59:30 and 11:00:30. A detection counts process starts per host in fixed 1-minute buckets with a threshold of 30. Will it fire, and why?

Answer: Possibly not. Fixed buckets start at fixed clock times, so the burst is split into a 10:59–11:00 bucket and an 11:00–11:01 bucket, and if neither part reaches 30 the detection stays silent. A window that follows each event (`streamstats` with `time_window`) avoids this, at more cost.

## Key terms

- **Aggregate** — A detection pattern that turns many events into one row per entity, such as a count of failed logons per account, using `stats` or a similar command.
- **Baseline period** — The stretch of history a detection uses to decide what is normal or already seen, whether for a first-seen or rare-value search or for a statistical baseline.
- **Constant** — A fixed value written into detection logic, such as a threshold, a window length or a list of approved values; each needs a stated assumption.
- **Correlation rule** — A Sigma rule, defined in its own specification, that counts or relates the events matched by other rules, grouped by chosen fields over a time span.
- **Detection logic** — The query or rule that selects the events a detection should alert on.
- **Detection pattern** — A reusable shape of detection logic, such as filter, aggregate, threshold, time window, first-seen or rare value, that most detections combine.
- **Eval expression** — A calculation or comparison written in SPL's expression language and used by commands such as `eval` and `where`.
- **First-seen** — A detection pattern that alerts the first time a value or combination appears, judged against a baseline period.
- **Fixed bucket** — A time window that starts and ends at fixed clock times, such as every 10 minutes on the hour, so that a burst can be split across two buckets.
- **Password spraying** — An attack that tries one or a few common passwords against many accounts, so that each account sees only one or two failures.
- **Rare value** — A detection pattern that alerts on values that occur very few times in the data.
- **Threshold** — A detection pattern, and the constant behind it, that keeps only groups whose count or other number reaches a set limit.
- **Time window** — The period within which events must fall for a detection to count them together.

## Summary

- Detection logic must say exactly which events it reads, what it groups by, what it decides and what it shows.
- Six patterns cover most detections: filter, aggregate, threshold, time window, first-seen and rare value. Real detections combine them.
- In `search`, values are case-insensitive and field names are case-sensitive; `where` and `like()` are case-sensitive. Put wildcards at the end, never at the start.
- Fixed buckets are cheap but split bursts at their edges; a window that follows each event avoids that at more cost. Say which one you mean.
- **Practical takeaway:** before you write a threshold, decide the entity it is about, normalise the field you group by, and write down why the number and the window are what they are.

## References

- *stats* command, Splunk Enterprise 10.9 SPL Search Reference, Splunk: https://help.splunk.com/en/splunk-enterprise/search/spl-search-reference/10.9/search-commands/stats
- *streamstats* command, Splunk Enterprise 10.9 SPL Search Reference, Splunk: https://help.splunk.com/en/splunk-enterprise/search/spl-search-reference/10.9/search-commands/streamstats
- *bin* command, Splunk Enterprise 10.9 SPL Search Reference, Splunk: https://help.splunk.com/en/splunk-enterprise/search/spl-search-reference/10.9/search-commands/bin
- *Wildcards*, Splunk Enterprise 10.9 Search Manual, Splunk: https://help.splunk.com/en/splunk-enterprise/search/search-manual/10.9/search-primer/wildcards
- *Use fields to search*, Splunk Enterprise 10.9 Search Tutorial, Splunk: https://help.splunk.com/en/splunk-enterprise/get-started/search-tutorial/10.9/part-4-searching-the-tutorial-data/use-fields-to-search
- *Sigma correlation rules specification*, v2.1.0 (2025), SigmaHQ: https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-correlation-rules-specification.md
- *Password Spraying* (T1110.003), MITRE ATT&CK v20.1, The MITRE Corporation: https://attack.mitre.org/techniques/T1110/003/

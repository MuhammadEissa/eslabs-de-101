# S04-L02 — Raw search, data models and search cost

## Overview

A detection runs every few minutes for as long as it is in production, so its cost is paid thousands of times. A search that takes a minute by hand can quietly consume a search head's capacity once it is scheduled, delay other searches and, in the worst case, still be running when its next run is due. This lesson shows you where the cost of a search comes from, how to estimate it before you schedule it, and when to read accelerated data models instead of raw events.

## Learning objectives

- **DE101-S04-O2** Choose between raw search and accelerated data models, and estimate a search's cost

## 1. Where the cost of a search comes from

**Search cost** is the work a search makes the platform do: the events it reads from disk, the processing each command applies, and the memory it holds, multiplied by how often it runs. For a scheduled detection, the cost that matters is the cost per day, not the cost of one run.

Five things drive most of it:

1. **The time range.** A search can only read events inside its range, so the range is the first limit on how much it reads. A detection that runs every 10 minutes over the last 24 hours reads each event 144 times.
2. **How narrowly it selects.** An index and a source type at the start of the search mean only that data is read. Splunk's Search Manual puts it simply: "The more specific your search terms are, the more efficient your search is."
3. **Wildcards.** The same page says "Avoid using wildcards at the beginning of search terms" because "Prefix wildcards might cause performance issues".
4. **Expensive commands.** Some commands hold everything in memory or must see every result before passing anything on. Splunk notes that `distinct_count` "requires far more memory than the `count` function", that `values` "can consume a lot of memory", and that `sort 0` "might have a negative impact" on performance.
5. **How often it runs.** Running every minute instead of every 10 minutes multiplies the number of runs by ten, even if each run reads only the new data.

### Measuring cost: the Search Job Inspector

When you run a search, Splunk's **Search Job Inspector** shows how the job spent its time. Its "Execution costs" section "lists information about the components of the search", and its job properties include four numbers worth learning by name. In Splunk's own definitions:

| Property | Meaning |
|---|---|
| `scanCount` | "The number of events that are scanned or read off disk." |
| `eventCount` | "The number of events returned by the search." |
| `resultCount` | "The total number of results returned by the search." |
| `runDuration` | "Time in seconds that the search took to complete." |

The gap between `scanCount` and `eventCount` tells you how much the search read in order to find what it kept. A detection that scans ten million events to keep twelve is a candidate for a narrower filter or a data model. Splunk's page also gives a rule of thumb for good performance: the "`scanCount`/second event rate should hover between 10k and 20k events per second". That is a guide to what is typical, not a guarantee for your hardware.

## 2. Estimating cost before you schedule

You cannot measure a detection you have not run, but you can estimate it with arithmetic, and you should, before you ask for it to be scheduled. The method has four steps.

1. **Estimate the volume read per run.** Events per hour in the indexes and source types the search selects, multiplied by the hours in its time range.
2. **Multiply by runs per day.** A 10-minute schedule is 144 runs a day; hourly is 24.
3. **Compare the run time with the schedule.** At Splunk's rule-of-thumb rate, how long would one run take? It must finish well before the next run starts.
4. **Look for overlap.** If the time range is longer than the schedule interval, each event is read more than once, and each alert can fire more than once unless the logic or the alert settings prevent it.

### A worked estimate

Suppose, for illustration, that Gulf Meridian Bank's full Sysmon process-creation data is 40 million events a day (the course files hold a small sample, about 2,300). A colleague proposes a detection that runs every 10 minutes over the last 24 hours.

- Events read per run: about 40 million.
- Runs per day: 144, so about 5.8 billion events read per day.
- Time per run at 15,000 events a second: about 2,700 seconds, or 45 minutes.

The search would take far longer than its own 10-minute schedule, so runs would pile up. The fix is not a faster server. Either the range matches the schedule (every 10 minutes over the last 10 minutes reads each event about once, around 280,000 events and well under a minute per run), or the detection reads a summary instead of raw events, which is what data models are for. If the logic genuinely needs 24 hours of history, as a first-seen detection does, keep that history in a lookup or a summary rather than re-reading it every run.

The estimate is rough, and it should be. Its job is to catch a design that is wrong by a factor of ten or a hundred before it reaches production. Once the search exists, the Job Inspector gives the real numbers, and those numbers go into the detection's documentation.

## 3. Data models and acceleration

Session 01 introduced the **Common Information Model (CIM)**: Splunk's shared set of data models and field names that lets searches work across different log sources. A **data model** is a named, structured set of datasets and fields defined over events, so that a search can ask for "authentication events" and their `user`, `src` and `dest` fields without knowing which product logged them. CIM 8.9.0, at the time of writing (Dec 2026), includes the datasets this session uses:

- **Authentication**, with fields such as `action` (prescribed values `success`, `failure`, `pending`, `error`), `app`, `src`, `dest`, `user` and `signature_id`.
- **Endpoint**, whose **Processes** dataset has `process`, `process_name`, `parent_process`, `parent_process_name`, `user`, `dest` and `process_id`, and whose **Services** dataset has `service`, `service_name`, `service_path`, `start_mode`, `status` and `dest`.

A data model on its own does not make searches faster; it is a consistent view over raw events. **Data model acceleration** does. Splunk describes it as "a tool that you can use to speed up data models that represent extremely large datasets". The platform builds summaries of the data model's fields as time-series index (`.tsidx`) files, and "It's these `.tsidx` files that make up the high-performance analytics store". Five facts from Splunk's 10.9 documentation decide whether acceleration suits a detection:

- **Summaries cover a summary range**, the period of time the summaries hold. "An accelerated data model's high-performance analytics store spans a summary range", and its coverage "cannot exceed the retention of its source indexes". A search that reaches back before the summary range is accelerated only for the part inside it.
- **Summaries are updated on a schedule.** Splunk "runs scheduled searches on a 5 minute interval to keep it updated". The newest events may not be summarised yet when a detection runs.
- **Unsummarised time falls back to raw data, if it is still there.** A search that covers both summarised and unsummarised time uses the summary for the covered part and, in Splunk's words, "searches source `_raw` data for the remainder, provided that source data is still searchable".
- **Summaries cost storage.** Splunk warns that "summaries can take up a significant amount of space", so teams accelerate only the models their searches use.
- **Sharing is required.** "You can only accelerate data models that you have shared to all users of an app".

### Reading summaries with tstats

The `tstats` command reads those summaries. Its reference page says it "performs statistical queries on indexed fields in tsidx files", and that "The indexed fields can be from indexed data or accelerated data models". Because "it searches on index-time fields instead of raw events, the `tstats` command is faster than the `stats` command".

Its shape is a `stats`-like command that starts the search:

```spl
| tstats count from datamodel=Authentication.Authentication by Authentication.action Authentication.user Authentication.src
| where 'Authentication.action'="failure"
```

Three details matter:

- **The data model and dataset are named together**, as `FROM datamodel=<data_model_name>.<root_dataset_name>`.
- **Fields carry the dataset name**, such as `Authentication.user`, in Splunk's own examples. In `where`, a field name containing a dot is wrapped in single quotes.
- **`summariesonly` controls the fallback.** "When `summariesonly` is set to `true`, the `tstats` search returns results only from summarized data." The default is `false`. Setting it to `true` makes the search predictable in cost, but it can miss events that are not summarised yet, so a detection that uses it has a blind spot of up to the summary delay.

`tstats` also has a `WHERE` clause, which would filter earlier and more cheaply. Its reference says that clause "can contain only indexed fields" and that "Fields that are extracted at search time are not supported". Check how your data model's fields are treated before relying on a `WHERE` clause; the examples in this lesson filter afterwards with `where`, which is always allowed.

Whether data model acceleration is available depends on your Splunk edition and licence. Check the licence page for the edition you use; the course labs do not need it.

## 4. Choosing raw search or a data model

A **raw search** reads the indexed events themselves, with any field they contain, rather than a summary. Neither it nor a data model search is always right. The choice depends on what the detection needs.

| Consideration | Raw search | Accelerated data model |
|---|---|---|
| Fields available | Any field in the event, including ones you extract at search time | Only the fields the data model defines |
| Freshness | Sees events as soon as they are indexed | Summaries lag by up to the update interval unless the search falls back to raw data |
| Cost per run | Grows with the raw volume and time range | Much lower for large volumes and long ranges |
| Portability across sources | Tied to one source's field names | Works for any source mapped to the model |
| Set-up | None beyond the data | Source must be mapped to the model, and acceleration enabled and maintained |
| Typical use | Specific detections on one source, rare fields, quick changes | High-volume sources, long look-backs, detections shared across many sources |

Three rules of thumb follow:

- **Use the data model when the volume or look-back is large and the fields you need are in the model.** Authentication and process-creation detections across a whole estate are the classic cases.
- **Use raw search when you need a field the model does not have**, or when the detection must see events within seconds of indexing. The course files, for example, are not mapped to the CIM at all; the lab reads them raw.
- **Write the logic so that it can move.** Sigma helps here: the same rule can be converted to a raw search or to a data model search. SigmaHQ's Splunk backend lists a `data_model` output format that produces `tstats` queries, alongside plain SPL.

A detection's documentation should say which it uses, and why: "raw search because `ParentCommandLine` is not in the Processes dataset" is a sentence a reviewer can check.

## Worked detection

### Requirement

Notice an administrative tool being started by a user who is not in IT. At Gulf Meridian Bank, the remote desktop client (`mstsc.exe`), the Microsoft Management Console (`mmc.exe`) and Server Manager (`ServerManager.exe`) are used by IT support and administrator accounts. A teller or analyst starting one may be curious, may have been talked into it by a caller pretending to be the service desk, or may be an intruder using their account to explore. ATT&CK v20.1 lists remote desktop use by an attacker under T1021.001 Remote Services: Remote Desktop Protocol.

### Data source and fields

Sysmon event 1 (process creation) in `gmb-sysmon`. Fields: `windows_event_code`, `Image` (full path of the started program), `User` (the account that started it, as `DOMAIN\name`), `host`, `timestamp_utc`. At the bank, IT staff accounts follow two naming conventions: `it.support` followed by a number for their everyday accounts, and `adm-` followed by a name for administrator accounts.

### Logic

The raw search keeps process starts of the three tools, then removes the IT support and administrator accounts, and summarises what is left by host and user.

```spl
index=de101 sourcetype=de101:sysmon windows_event_code=1 (Image="*\\mstsc.exe" OR Image="*\\mmc.exe" OR Image="*\\ServerManager.exe")
| eval user=lower(User)
| where NOT (like(user, "gmb_it.support%") OR like(user, "gmb_adm-%"))
| stats count min(_time) as first_seen max(_time) as last_seen values(Image) as tools by host user
```

Two details deserve a sentence each. The `Image` filter needs leading wildcards because the path varies, which is exactly the costly kind; that is acceptable here only because the index, source type and event code have already narrowed the data. In `like()`, the underscore matches any single character, so `gmb_it.support%` matches `gmb\it.support01` without having to write a backslash inside the pattern.

In an environment where Sysmon is mapped to the CIM Endpoint data model and the model is accelerated, the same detection reads the summary instead. The Processes dataset holds the file name on its own in `process_name`, so no leading wildcard is needed:

```spl
| tstats count from datamodel=Endpoint.Processes by Processes.dest Processes.user Processes.process_name
| eval tool=lower('Processes.process_name'), user=lower('Processes.user')
| where in(tool, "mstsc.exe", "mmc.exe", "servermanager.exe") AND NOT (like(user, "gmb_it.support%") OR like(user, "gmb_adm-%"))
```

This version assumes the mapping keeps the user as `DOMAIN\name`; check what your mapping produces before reusing the pattern.

Applied to the course files (worked out from the CSV, not run in Splunk), the three tools were started 77 times on 11 hosts, every time by an IT support or administrator account, so the logic selects nothing. A detection that is silent on a normal day is what you want; it still has to be tested with a known event before release, which Session 08 covers.

### Sigma rule

```yaml
title: Administrative tool started by a user outside IT
id: 6f2c8e41-9b3d-4a57-8c10-7d4e2f6a9b85
status: experimental
description: DE 101 S04 worked detection. Remote desktop client, MMC or Server Manager started by an account outside the bank's IT naming conventions.
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        Image|endswith:
            - '\mstsc.exe'
            - '\mmc.exe'
            - '\ServerManager.exe'
    filter_it:
        User|startswith:
            - 'GMB\it.support'
            - 'GMB\adm-'
    condition: selection and not filter_it
falsepositives:
    - New IT staff whose accounts do not yet follow the naming conventions
tags:
    - attack.lateral-movement
    - attack.t1021.001
level: medium
```

### Why each constant

- **The three tools.** They are the administrative tools the bank's standard desktop build gives IT only. The list assumes the build; it is reviewed when the build changes.
- **The two naming conventions.** They assume the joiner process enforces names, so every IT account starts with `it.support` or `adm-`. A list of IT accounts in a lookup is sturdier, and Lesson S04-L04 shows how.
- **Raw search rather than the data model.** The course data is not mapped to the CIM, and the volume in the files is small. At production volume over the whole estate, the data model version is the cheaper choice.

### Blind spots

- **Renamed or copied tools.** A copy of `mstsc.exe` under another name does not match on the file name. Sysmon records the original file name in a field this dataset does not include.
- **Other remote tools.** Third-party remote clients, PowerShell remoting and web consoles are not in the list.
- **IT accounts themselves.** The exclusion trusts every IT account. An intruder using an administrator account is invisible to this detection and needs others.
- **Coverage.** Sysmon must be installed and running; at the time of writing Microsoft lists it for Windows 11 and Windows Server 2019 and later.
- **Summary delay.** The data model version with `summariesonly=true` would miss starts not yet summarised.

### False positives

- IT staff whose accounts were created outside the naming conventions, such as contractors.
- A trainer or a business user given temporary rights to manage a local certificate or printer.
- A service desk session in which an IT engineer types on a user's own logged-in desktop.

## Knowledge check

1. A detection runs every 5 minutes over the last 60 minutes. Roughly how many times is each event read per day, and what else goes wrong besides cost?

Answer: Each event falls inside 12 consecutive runs, so it is read about 12 times. Unless the logic or alert settings suppress repeats, each true positive can also raise up to 12 alerts.

2. Why can a `tstats` search with `summariesonly=true` miss an event that happened two minutes before the search ran?

Answer: Summaries are built by scheduled searches on a 5-minute interval, so recent events may not be summarised yet. With `summariesonly=true` the search returns only summarised data and does not fall back to raw events for the unsummarised part.

3. A colleague wants to detect a specific `ParentCommandLine` pattern across all servers and proposes the CIM Processes data model for speed. What do you check first?

Answer: Whether the data model has a field holding that value. The CIM 8.9 Processes dataset uses its own field names, such as `process` and `parent_process`, so check which of them your mapping fills with the parent's command line; if the detail is not in the model, the detection needs a raw search, narrowed by index, source type and time.

## Key terms

- **Common Information Model (CIM)** — Splunk's shared set of data models and field names that lets searches work across different log sources.
- **Data model** — A named, structured set of datasets and fields defined over events, such as the CIM Authentication model, so that searches can use consistent field names whatever product logged the event.
- **Data model acceleration** — Splunk's building of summary files for a data model's fields over a summary range, so that searches over large volumes run against the summaries instead of raw events.
- **Raw search** — A search that reads the indexed events themselves, with any field they contain, rather than a summary.
- **Search cost** — The work a search makes the platform do (events read, processing and memory), multiplied by how often it runs.
- **Search Job Inspector** — Splunk's view of a finished or running search job that shows its execution costs and properties such as `scanCount` and `runDuration`.
- **Summary range** — The period of time that an accelerated data model's summaries cover.

## Summary

- A detection's cost is paid on every run: time range, narrow selection, wildcards, expensive commands and schedule frequency drive it.
- Estimate before scheduling: volume per run, runs per day, run time against the schedule interval, and overlap. Then measure with the Job Inspector's `scanCount`, `eventCount`, `resultCount` and `runDuration`.
- Accelerated data models trade fields and freshness for speed: summaries cover a summary range, update on a schedule, cost storage and need the source mapped to the model.
- `tstats` reads summaries; `summariesonly=true` makes cost predictable at the price of missing unsummarised events.
- **Practical takeaway:** record in each detection's documentation whether it reads raw data or a data model, why, and its measured cost per run.

## References

- *Accelerate data models*, Splunk Enterprise 10.9 Knowledge Management Manual, Splunk: https://help.splunk.com/en/splunk-enterprise/manage-knowledge-objects/knowledge-management-manual/10.9/use-data-summaries-to-accelerate-searches/accelerate-data-models
- *tstats* command, Splunk Enterprise 10.9 SPL Search Reference, Splunk: https://help.splunk.com/en/splunk-enterprise/search/spl-search-reference/10.9/search-commands/tstats
- *View search job properties*, Splunk Enterprise 10.9 Search Manual, Splunk: https://help.splunk.com/en/splunk-enterprise/search/search-manual/10.9/manage-jobs/view-search-job-properties
- *Endpoint data model* (CIM 8.9), Splunk: https://help.splunk.com/en/splunk-enterprise/common-information-model/8.9/data-models/endpoint
- *Authentication data model* (CIM 8.9), Splunk: https://help.splunk.com/en/splunk-enterprise/common-information-model/8.9/data-models/authentication
- *pySigma Splunk backend*, SigmaHQ: https://github.com/SigmaHQ/pySigma-backend-splunk
- *Remote Desktop Protocol* (T1021.001), MITRE ATT&CK v20.1, The MITRE Corporation: https://attack.mitre.org/techniques/T1021/001/

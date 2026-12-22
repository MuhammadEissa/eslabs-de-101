# S07-L04 — The scale problem: volume, sampling and summaries

## Overview

The sources with the most to say about command and control and exfiltration are also the biggest. A web proxy or a firewall can produce more data in a day than every Windows server put together, and the detections that need it most (rarity, beaconing, first-seen) are the ones that read the most of it. This lesson is about making those detections affordable without making them blind: what volume costs, why sampling is the wrong answer for most detections, and how summaries let a detection read a small, purpose-built dataset instead of the raw stream.

## Learning objectives

- **DE101-S07-O4** Handle the scale problem: high-volume sources, sampling, summary indexing

## 1. Why volume is a detection problem

A **high-volume source** is a log source whose daily volume dominates the SIEM's licence, storage or search load. At Gulf Meridian Bank, Session 03's inventory gives the figures. They are the bank's own, invented for this course, not typical values for any industry:

| Source | Daily volume | Kept for |
|---|---|---|
| Windows Security, member servers | 96.0 GB | 180 days |
| Web proxy | 74.0 GB | 30 days |
| Sysmon, workstations | 61.0 GB | 90 days |
| Internet edge firewalls | 60.0 GB | 90 days |
| AWS CloudTrail | 3.5 GB | 365 days |
| Whole SIEM (30-day average) | 420 GB, against a 450 GB licence | |

DNS query logs are not collected at all. Session 03's lab estimated query logging on the four internal DNS servers at about 15.2 GB a day (assuming the other three servers are as busy as the one that was measured), and the bank's rule requires the SOC lead's approval and a saving elsewhere for any change above 10 GB a day.

Volume costs in four ways, and a detection engineer feels each of them:

1. **Licence.** The bank's SIEM licence is measured in data indexed per day; at the bank, the remaining headroom is 30 GB a day.
2. **Storage.** Volume multiplied by retention. The proxy's 30 days is short because the proxy is large.
3. **Search.** Every scheduled run reads data. Lesson S04-L02 defined **search cost** as the work a search makes the platform do (events read, processing and memory), multiplied by how often it runs.
4. **People.** A noisy detection over a big source produces many alerts; the analysts' time is a cost too.

Retention is the cost that limits detection design most directly. A first-seen detection that asks "has any host contacted this destination in the last 90 days?" cannot run on the bank's raw proxy log, which only reaches back 30.

The course's own files hide all of this. The session's proxy file is a sample of 2,450 rows for one day: 30 workstations and the two servers that use the proxy, with each person's browsing cut to a few dozen requests. A detection that runs in a blink on it may be unaffordable on the 74 GB a day it stands for.

## 2. Search cost at volume

The arithmetic from Lesson S04-L02 applies with full force. Take a beaconing detection that needs a day of history to see a regular pattern, and suppose it is scheduled every hour over the previous 24 hours. Each proxy event is then read 24 times: once by every run whose range includes it. On a 74 GB-a-day source that is the equivalent of reading about 1,776 GB of proxy data a day for one detection, before any other search touches the proxy.

There are three honest ways to reduce that:

- **Match the range to the schedule.** Run once a day over the previous day: each event is read once, but the detection now alerts up to a day late.
- **Shrink what each run reads.** Filter early, on indexed fields, so that the search reads only the events the logic needs (Lesson S04-L02).
- **Read a summary instead.** Do the expensive part once, as the data arrives, and let the detection read the small result. Sections 4 and 5 cover this.

One dishonest way is to make the detection look cheaper by quietly narrowing it: dropping the rarity check, shortening the history, or excluding the busiest destinations. Each of those is a blind spot, and if it is chosen for cost it must be written down as a cost decision.

## 3. Collect less, and know what you lose

The cheapest event is the one that is never sent. Most platforms let you filter before data reaches the SIEM. Session 03 quoted Sysmon's own documentation on this: "You can filter the output on the host reducing the data to collect." Proxies, firewalls and DNS servers have their own logging settings, all product-specific.

Collecting less is legitimate when you can say what nobody needs. It is dangerous when it is decided by volume alone, because the noisiest events are often the ordinary ones that a detection compares against. Three rules keep it honest:

1. **Name the detections and investigations that use each event type** before removing it.
2. **Record every filter as a blind spot** of every detection that reads the source, with its date and owner.
3. **Prefer reducing fields to reducing events** where the platform allows it: a beacon detection needs every connection's time, host and destination, not every header.

Some data is better kept outside the SIEM entirely, where it is cheap to store and can be searched when needed. The bank's test DNS server is an example: its local query log exists, but no SIEM detection runs on it. Lesson S07-L05 is about that decision.

## 4. Sampling

**Sampling** means processing only a fraction of the events. Splunk's event sampling is the clearest example to learn from, because its documentation is explicit about what it does. "By default, a Splunk search retrieves all events." With sampling turned on, "The sampling ratio is the likelihood of any event being included in the sample result set", and "The selection of each event is independent of the selection of all another events" [sic]. With a ratio of 100, each event has a 1 in 100 chance of being included.

Splunk also says what sampling is for: a quick search to check the right events come back, getting to know a large dataset, testing a search's parts. And it says where sampling goes wrong: "Typically, searches that use the transaction , stats , or streamstats commands are not good candidates for sampling." Counts and sums must be scaled up by the ratio to approximate the true value, and "distinct_count earliest latest max min" are among the statistics that are "difficult to interpret". The page also notes that sampling "remains in effect when you save a search as a report or dashboard panel", so a sampled exploratory search can be saved into production by accident.

For detection, that is close to a verdict. Look at what this session's detections count:

- **Rarity** is a distinct count of hosts per destination. A sample makes rare destinations rarer and makes a destination that two hosts used look as if only one did, or none.
- **Beaconing** needs every connection of a pair to measure the gaps. A sample of 1 in 100 leaves a pair that connected 96 times in a day with about one connection on average: no gaps to measure.
- **Thresholds** on counts move by the sampling ratio, and the sample's own randomness makes a pair near the threshold flip between runs.

Use sampling to explore a high-volume source, to test whether a search's parts work, or to estimate how many events a full search would read. Do not use it in a detection whose job is to find something rare. If a platform samples at collection time (keeping only one event in N before the SIEM sees anything), the same consequences apply to every detection on that source, and the sampling ratio belongs in each one's blind spots.

## 5. Summarise: summary indexing and data model acceleration

A **summary** is a smaller dataset, built in the background from a large one, that keeps exactly the numbers a later search needs. Splunk describes three summary-based methods: report acceleration, data model acceleration (Lesson S04-L02), and **summary indexing**, which "Populates a summary index using a scheduled search that you define."

### Summary indexing

Splunk's description is the design in one sentence: "you design a scheduled search that runs in the background, extracting a precise set of statistical information from a large and varied dataset." The results of each run go into a **summary index**, and later searches read that instead. Its benefit is the one this lesson needs: "Summary indexing allows the cost of a computationally expensive report to be distributed over time." A search that reads one hour of proxy events every hour reads each event once; a detection over a day of summaries then reads 24 small results instead of a day of raw events.

The facts to know before building one, all from Splunk's 10.9 documentation:

- **Two ways to write it.** Searches that populate a summary events index use "special transforming commands such as sistats , sichart , and sitimechart", or a search can "forego the si* commands in favor of collect and addinfo". The `collect` command "Adds the results of a search to a summary index that you specify. You must create the summary index before you invoke the collect command." Splunk marks `collect` as a risky command that triggers its SPL safeguards, so expect a review step.
- **Licence.** "If your Splunk Enterprise deployment uses ingest pricing, summary indexing is not counted against your license". The summary's events have the source type `stash`; changing it with `collect` to anything else "counts against your license, as if you indexed the data again."
- **Its own retention.** Splunk notes a summary index can keep data "in an index with different data retention policies than your other indexes". That is how a 90-day first-seen baseline becomes possible on a source kept for 30 days: keep the daily list of destinations for longer than the raw events.
- **Gaps.** A summary has no data from before it was started, gaps appear during outages, and "Splunk software won't run a scheduled search again when a preceding search is still running", so a summary search that takes longer than its interval leaves holes. Splunk Enterprise has a backfill script, `fill_summary_index.py`, to fill them.

### What a summary keeps, and what it loses

A summary keeps only what you chose to compute. That is its strength and its blind spot. For this session's detections:

| Detection | What the summary could keep, per hour or day | What it loses |
|---|---|---|
| Rare destinations | Per destination: number of distinct hosts, and the list of hosts | Individual requests, paths, users |
| Large uploads | Per host and destination: total and largest `bytes_out` | Which request, and when exactly |
| Beaconing | Per host and destination: connection count per hour | The gaps between connections |

The last row is the hard one. A beacon detection that measures the gap range needs every connection's time, and an hourly count throws the times away. One answer is to compute the gap statistics inside the summary search itself and store them per pair per hour (count, smallest and largest gap, first and last time). Another is to change the measure to one the summary supports: **hourly presence**, the share of hours (or days) in which a pair appears at all. An implant that checks in every 10 to 50 minutes appears in almost every hour of the day however wide its jitter, which a range-of-gaps rule would miss; a person's browsing does not. Hourly presence has blind spots of its own (an implant that sleeps for hours, or only works at night), and that is the point: changing the measure changes the blind spots, and both must be written down.

### Data model acceleration

The other summary method a detection engineer meets is data model acceleration, from Lesson S04-L02: Splunk builds `.tsidx` summary files for a data model's fields over a summary range, updated by scheduled searches every five minutes, and `tstats` reads them much faster than raw search. It suits detections whose fields a data model already defines, such as a CIM data model the source is mapped to, and that can live with the model's fields only. A summary index suits detections that need a statistic the model does not hold, such as distinct hosts per destination over 90 days.

### A summary is a data source

Once a detection reads a summary, the summary search is part of the detection. If it fails, is disabled, runs long or is edited, the detection silently sees less. Treat it as a log source in its own right: give it an owner, a documented definition, and a **data health check** (a scheduled check that alerts when a data source a detection depends on stops arriving, falls well below its normal volume, or stops populating a field the logic uses).

## Worked detection

### Requirement

Notice a large upload from a workstation to an external destination that is not on the bank's allow-list and that almost no other host contacted that day: a sign of data being sent to a file-sharing service or an attacker's server. This is T1567.002 Exfiltration Over Web Service: Exfiltration to Cloud Storage, or its parent T1567 when the destination is not a storage service.

### Data source and fields

The proxy export `gmb-proxy` for one day: `src_host`, `user`, `dest_host`, `method`, `url_path`, `bytes_out` (bytes sent by the client), `timestamp_utc`. In the bank's SIEM this detection would read `gmb_proxy`, where the parsed `bytes_out` has been zero for every event since 2026-10-14: deployed today, it would find nothing, silently, until the parser is fixed. That is the first finding of the worked detection, and it has nothing to do with the logic.

### Logic

This is the one-day version that runs on the course file. It removes the five allow-listed destinations, counts the distinct hosts per destination over the day, and keeps uploads of at least 5,000,000 bytes to destinations with fewer than three hosts.

```spl
index=de101 sourcetype=de101:proxy
    NOT dest_host IN ("updates.endpoint-av.example.net", "feed.patchvendor.example.net", "mail.gmb.example.com", "files.gmb-partner.example.com", "reporting.regulator-gw.example.org")
| eventstats dc(src_host) as hosts_for_dest by dest_host
| where bytes_out>=5000000 AND hosts_for_dest<3
| eval severity="high", mitre_technique="T1567.002"
| table _time event_id src_host user dest_host method url_path bytes_out hosts_for_dest severity mitre_technique
```

At the bank's volume the distinct-host count would come from a summary instead: a search scheduled once a day writes each destination's host count to a summary index, and the detection compares each large upload with the last 30 days of those counts. The summary search might look like this (not executed; the index name `de101_summary` is the course's):

```spl
index=gmb_proxy earliest=-1d@d latest=@d
| stats dc(src_host) as hosts by dest_host
| collect index=de101_summary
```

Applied to the course file (worked out from the CSV with a script, not run in Splunk), the one-day logic selects four rows: four uploads from one workstation to one file-sharing destination within about ten minutes, about 59 MB in all. The simpler version, every row with `bytes_out` of at least 5,000,000, gives 16. The allow-list removes seven of the extra twelve (six uploads to the partner file exchange and one to the regulatory reporting gateway), and the rarity condition removes the other five (meeting recordings uploaded to a video-conference service that five workstations used that day).

### Sigma rule

A single-event rule can express the size and the allow-list; the rarity count stays in the SIEM query or the summary. The `logsource` values are the course's own, and the rule has not been converted.

```yaml
title: Large upload to a destination outside the allow-list
id: 4d8b1f62-7c3e-4a95-b0d1-5e2a9c7f3b18
status: experimental
description: DE 101 S07 worked detection, candidate rows. Uploads of 5,000,000 bytes or more to destinations outside the allow-list. Destination rarity (fewer than 3 hosts in the day) is not expressible here and is applied in the SIEM or a summary.
logsource:
    category: proxy
    product: gmb-course
detection:
    big:
        bytes_out|gte: 5000000
    allow_listed:
        dest_host:
            - updates.endpoint-av.example.net
            - feed.patchvendor.example.net
            - mail.gmb.example.com
            - files.gmb-partner.example.com
            - reporting.regulator-gw.example.org
    condition: big and not allow_listed
fields:
    - src_host
    - user
    - dest_host
    - bytes_out
tags:
    - attack.exfiltration
    - attack.t1567.002
level: medium
```

### Why each constant

- **5,000,000 bytes.** A course constant: large for a single request from a workstation, small enough to catch a compressed folder of documents. ATT&CK's DET0570 gives "e.g., >10MB in single session" as an example of its `ExfilVolumeThreshold`; an example is not a measurement, and neither number has been measured at the bank.
- **The five allow-listed destinations.** The bank's approved destinations for automated and bulk traffic. They are excluded by exact host name, so a look-alike name is not excluded.
- **Fewer than 3 hosts in the day.** A service used for work by many people is not rare. Over one day it is a weak measure; over 30 days of summaries it becomes a strong one.

### Blind spots

- **Slow exfiltration**: many uploads under 5,000,000 bytes each. A daily sum of `bytes_out` per host and destination closes part of the gap.
- **Popular destinations**: uploads to a storage or collaboration service many staff use.
- **Allow-listed destinations**: an attacker who can reach the partner file exchange.
- **Traffic that avoids the proxy**, such as servers going direct through the firewalls.
- **The broken field**: in the SIEM, `bytes_out` reads zero, so the production detection is blind until the parser is fixed.

### False positives

- A user sending a large file to a new supplier's or customer's file-sharing site.
- Meeting recordings or training videos uploaded to a service few people use yet.
- An approved bulk transfer to a destination that was never added to the allow-list.

## Case

Al Noor Health, the fictional Abu Dhabi hospital group, logs about 120 million web proxy events a day. Its detection engineer, Huda Rahman, has written a first beaconing detection for it, modelled on this session's: per pair of workstation and destination, at least 20 connections, a gap range of no more than 120 seconds, and fewer than 3 hosts per destination. Her draft reads the previous 24 hours of proxy events and is scheduled every hour, so that a beacon is caught within an hour of the day's pattern becoming visible.

The SIEM team says the draft reads far too much, and offers two alternatives. Option A runs the same search once a day, at 01:00, over the previous day. Option B adds a summary search that runs every hour over the previous hour and writes, for each pair, the number of connections in that hour; the detection would then read the last 24 hours of the summary instead of the raw events.

1. Estimate how many proxy events Huda's draft reads in a day, and how many option A and the summary search in option B each read. What does each option gain, and what does each give up?
2. Option B's summary stores only a count per pair per hour. Which of Huda's three conditions can no longer be checked from it, what could the summary store instead, or what different measure of regularity could the detection use? State the blind spot your choice adds.
3. The summary search is now part of the detection. Name two ways it could become silently incomplete, and the check you would add for each.

## Knowledge check

1. Under ingest pricing, does writing the results of a search to a summary index with `collect` count against the Splunk licence? When would it?

Answer: Not while the summary events keep the default source type `stash`: Splunk says summary indexing is not counted against an ingest-priced licence. If `collect` is given another source type, Splunk says that "counts against your license, as if you indexed the data again."

2. A detection runs every 15 minutes over the previous 24 hours of firewall events. How many times is each event read in a day, and what are two ways to cut that without losing the 24-hour view?

Answer: 96 times (four runs an hour for 24 hours, each covering the event). Either run less often over the same range and accept slower alerts, or summarise each 15 minutes once into a summary index and let the detection read 24 hours of summaries.

3. Why does the bank's 30-day proxy retention limit a first-seen destination detection, and how can a summary index help?

Answer: A first-seen check needs a baseline longer than the window it alerts on; with raw proxy events kept for 30 days, "never seen before" can only mean "not in the last 30 days". A daily summary of the destinations contacted can be kept in an index with its own, longer retention, so the baseline can reach further back than the raw data.

## Key terms

- **Data health check** — A scheduled check that alerts when a data source a detection depends on stops arriving, falls well below its normal volume, or stops populating a field the logic uses.
- **High-volume source** — A log source whose daily volume dominates the SIEM's licence, storage or search load, such as a web proxy or firewall.
- **Hourly presence** — The share of hours or days in which a host-destination pair appears at all; a measure of regularity that a summary of counts can support.
- **Sampling** — Processing only a fraction of the events, each chosen independently with a set likelihood, so that counts are approximate and rare events may be missed.
- **Search cost** — The work a search makes the platform do (events read, processing and memory), multiplied by how often it runs.
- **Summary** — A smaller dataset built in the background from a large one, keeping only the numbers a later search needs.
- **Summary index** — In Splunk, an index that holds the results of a scheduled search, so that later searches read the results instead of the raw events.

## Summary

- High-volume sources cost licence, storage, search and analysts' time; their retention limits how far back a detection can look.
- A detection scheduled often over a long range reads each event many times; match range to schedule, filter early, or read a summary.
- Sampling is for exploring and testing. It breaks rarity, beaconing and count thresholds, so it does not belong in a detection that looks for rare events.
- A summary index spreads the expensive work over time, can keep data longer than the raw source, and loses everything it did not compute; a detection that reads one inherits its gaps and needs a health check on it.
- **Practical takeaway:** when a detection is too expensive, decide what it must keep (every connection time, distinct hosts, byte totals), build the summary around that, and write down what the summary throws away as a blind spot.

## References

- *Event sampling*, Splunk Enterprise 10.9 Search Manual, Splunk: https://help.splunk.com/en/splunk-enterprise/search/search-manual/10.9/retrieve-events/event-sampling
- *Overview of summary-based search acceleration*, Splunk Enterprise 10.9 Knowledge Management Manual, Splunk: https://help.splunk.com/en/splunk-enterprise/manage-knowledge-objects/knowledge-management-manual/10.9/use-data-summaries-to-accelerate-searches/overview-of-summary-based-search-acceleration
- *Use summary indexing for increased search efficiency*, Splunk Enterprise 10.9 Knowledge Management Manual, Splunk: https://help.splunk.com/en/splunk-enterprise/manage-knowledge-objects/knowledge-management-manual/10.9/use-data-summaries-to-accelerate-searches/use-summary-indexing-for-increased-search-efficiency
- *Manage summary index gaps*, Splunk Enterprise 10.9 Knowledge Management Manual, Splunk: https://help.splunk.com/en/splunk-enterprise/manage-knowledge-objects/knowledge-management-manual/10.9/use-data-summaries-to-accelerate-searches/manage-summary-index-gaps
- *collect* command, Splunk Enterprise 10.9 SPL Search Reference, Splunk: https://help.splunk.com/en/splunk-enterprise/search/spl-search-reference/10.9/search-commands/collect
- *Accelerate data models*, Splunk Enterprise 10.9 Knowledge Management Manual, Splunk: https://help.splunk.com/en/splunk-enterprise/manage-knowledge-objects/knowledge-management-manual/10.9/use-data-summaries-to-accelerate-searches/accelerate-data-models
- *Exfiltration Over Web Service: Exfiltration to Cloud Storage* (T1567.002), MITRE ATT&CK v20.1: https://attack.mitre.org/techniques/T1567/002/
- *Detection Strategy for Exfiltration to Cloud Storage* (DET0570), MITRE ATT&CK v20.1: https://attack.mitre.org/detectionstrategies/DET0570/

# Lab 07 — A beaconing and two cloud audit detections

## Objectives

By the end of this lab you will be able to:

- **DE101-S07-O1** Detect command and control and exfiltration in DNS and proxy logs: beaconing, tunnelling, rare destinations.
- **DE101-S07-O2** Read cloud audit logs (AWS CloudTrail, Azure activity and sign-in logs) and detect privilege changes, key creation and logging tampering.
- **DE101-S07-O4** Handle the scale problem: high-volume sources, sampling, summary indexing.

Time: about 60 minutes of work in class, followed by a 10-minute debrief, or about 2.5 hours on your own. No SIEM is needed.

## Scenario

Gulf Meridian Bank is a fictional UAE bank. Its SOC lead, Karim Nassar, has approved three detection requirements and wants them written, tested on real-looking data and costed before they go to the change board:

1. A beaconing detection on the web proxy: one internal host contacting one external destination at a regular interval, all day.
2. A CloudTrail detection for an access key created for one IAM user by a different principal, outside the bank's key-rotation automation.
3. A CloudTrail detection for a trail being stopped, deleted or changed outside the bank's platform pipeline.

The bank has given you one day of web proxy logs (Tuesday 15 December 2026) and three days of CloudTrail management events (Monday 14 to Wednesday 16 December 2026). Most of what is in them is ordinary work, and some of the ordinary work looks a lot like the behaviours above. Nobody has told you whether any of the three behaviours happened. Your detections have to say so, and say exactly which events.

Karim also wants to know, for each detection, what it would cost to run at the bank's real volume and what it would miss. The files are a sample; the bank is not.

## Before you start

**Files.** Download these from this lesson's resources. Each set of events comes as a CSV and as JSON lines with the same `event_id` values; use whichever suits your tool.

- `gmb-proxy.csv` and `gmb-proxy.json`: web proxy requests, one row per connection. The proxy file is exported from the two web proxy appliances, with `bytes_out` filled. In the SIEM, the parser `gmb_proxy_kv` writes `bytes_out = 0` for every event since the 2026-10-14 firmware upgrade (the raw text still has `sent_bytes=`). A SIEM search on `bytes_out` would find nothing; this lab works from the export.
- `gmb-cloudtrail.csv` and `gmb-cloudtrail.json`: AWS CloudTrail management events from the organisation trail `gmb-org-trail` (multi-Region, home Region me-central-1, management events read and write), for account 111122223333, as it reaches the SIEM index `gmb_aws`. Account 111122223333 is the bank's log-archive account, registered as the organisation's CloudTrail delegated administrator; the organisation's management account is a separate account that does not appear in the file.
- `sigma-template.txt`: a Sigma rule template to copy for each task.
- `gmb-dns.csv` and `gmb-dns.json` are used by Lesson S07-L01's worked detection. You do not need them for this lab. DNS query logs are not collected in the bank's SIEM; the DNS file is an export of one test server's local log, not a SIEM source.

**Time windows.** All times are UTC, in the `timestamp_utc` column, written `YYYY-MM-DD HH:MM:SS`. The proxy file covers 15 December 2026 from 00:00:00 up to, but not including, 16 December 00:00:00. The CloudTrail file covers 14 December 00:00:00 up to, but not including, 17 December 00:00:00. The bank's offices work 08:00 to 17:00 Gulf Standard Time (UTC+4), which is 04:00 to 13:00 UTC.

**Columns.**

- `event_id` is the course's id for one row, such as `GMB7-PRX-000123` or `GMB7-CT-000123`. These are the ids you report. In the CloudTrail file it is not CloudTrail's own `eventID` column.
- The proxy file uses the course's own generic schema: `src_host` and `src_ip` (the internal client), `user` (the authenticated user, `-` for server traffic), `method`, `dest_host` (the requested host name, in lower case), `url_path`, `status`, `bytes_out` (bytes sent by the client), `bytes_in`, `user_agent`. It is not any product's format.
- The CloudTrail file flattens each record into columns joined with dots, keeping AWS's own names for each part: `userIdentity.userName` is the `userName` inside `userIdentity`. A field that does not apply to a record is empty. On role sessions `userIdentity.userName` is empty, and the role that issued the session is in `userIdentity.sessionContext.sessionIssuer.arn`. A call that returned an error has `errorCode` filled in; a successful call has it empty.
- No two values in the columns the tasks compare differ only by letter case, so a comparison that ignores case gives the same result as one that does not.

**The bank's figures for cost.** Use these when you state each detection's cost. They are the bank's own, not typical values.

| Item | Figure |
|---|---|
| SIEM licence | 450 GB a day; 30-day average use 420 GB a day; any change adding more than 10 GB a day needs the SOC lead's approval and a saving elsewhere |
| Web proxy in the SIEM (`gmb_proxy`) | 74.0 GB a day, all workstation web traffic and server traffic to approved vendor services; kept 30 days; arrives 2 to 5 minutes after the event |
| CloudTrail in the SIEM (`gmb_aws`) | 3.5 GB a day for all five AWS accounts; kept 365 days; arrives 6 to 14 minutes after the event |
| The files you have | A sample: 30 workstations and the two servers that use the proxy, with each person's browsing cut to a few dozen requests; one AWS account for CloudTrail |

**Method without a SIEM.** Open each CSV in a spreadsheet (or the JSON lines in a text editor or script). Before you start:

- Freeze the header row and turn on filters for every column.
- Check that `timestamp_utc` has been read as a date and time, not as text: sort it, check the order, and check that a formula such as adding one minute to a cell gives a sensible result. If it is text, convert the column with your spreadsheet's date conversion first.
- Keep the original order recoverable: the `event_id` values are in time order, so sorting by `event_id` restores it.
- Work on a copy of each file, so that you can delete rows without losing them.

Each task gives the bank's rule exactly. Your result must follow the rule as written: where a rule says "exactly", "at least" or "fewer than", it means it.

## Tasks

### Task 1: beaconing to a rare destination

**The bank's rule.** A beacon is one internal host (`src_host`) contacting one external destination (`dest_host`) at a regular interval. Use only `gmb-proxy` and treat every row as one connection, whatever its method or status.

- **Ignore the bank's five allow-listed destinations**, the approved destinations for automated and bulk traffic (exact host names): `updates.endpoint-av.example.net`, `feed.patchvendor.example.net`, `mail.gmb.example.com`, `files.gmb-partner.example.com`, `reporting.regulator-gw.example.org`.
- A (`src_host`, `dest_host`) pair is a beacon when all of the next three conditions hold.
- **Frequency:** it has **at least 20 connections** in the day.
- **Regularity:** the time between its consecutive connections (the **gap**) **never varies by more than 120 seconds**: its largest gap minus its smallest gap is 120 seconds or less.
- **Rarity:** **fewer than 3 different hosts** contacted that `dest_host` during the day.
- A pair's gaps are worked out from its own rows only, sorted by `timestamp_utc`: each row's gap is its time minus the time of the pair's previous row, in seconds. The first row of a pair has no gap.
- Count hosts for rarity over the whole proxy file, all rows included.
- The result is each beacon pair. Its rows are evidence for it.

**Spreadsheet method.**

1. In a copy of `gmb-proxy.csv`, delete every row whose `dest_host` is one of the five allow-listed destinations. Delete them; do not just hide them with a filter, because a pivot table summarises every row of its source range, including rows a filter hides.
2. Sort the rest by `src_host`, then `dest_host`, then `timestamp_utc`.
3. Add a helper column `gap` with one formula: if this row's `src_host` and `dest_host` equal the row above, the difference between this row's `timestamp_utc` and the row above's, times 86,400 (to turn days into seconds); otherwise empty. With the shipped column order (`timestamp_utc` in B, `src_host` in C, `dest_host` in G; check your own header row), the formula in row 2 is:

```text
=IF(AND(C2=C1,G2=G1),ROUND((B2-B1)*86400,0),"")
```

4. Fill it down. Then build a pivot table with rows `src_host` and `dest_host`, and values Count of `event_id`, Max of `gap` and Min of `gap`. Add a column Max minus Min beside it. Keep the pairs with a count of at least 20 and Max minus Min of 120 or less.
5. Check your pivot: no pair in this file has two connections in the same second, so a Min of `gap` of 0 means your program is reading the empty cells as zero. If you see that, compute each pair's smallest and largest gap with `MINIFS` and `MAXIFS` on the `gap` column instead.
6. For rarity, build a second pivot from **all** rows of the original file, with rows `src_host` and `dest_host` (one line per pair). Copy its two columns out as values. Beside each pair still in your list from step 4, use `COUNTIF` on the copied `dest_host` column to count how many different hosts contacted that `dest_host`, and keep the pairs where it is less than 3. In Excel, set the pivot's Report Layout to Show in Tabular Form and Repeat All Item Labels before copying the pair columns, so that every line carries its `src_host`.

Then:

1. Write the detection logic in SPL, ending with the fields a triage analyst needs, a severity and an ATT&CK technique tag.
2. Write the same detection as a Sigma rule from `sigma-template.txt`. A single-event Sigma rule cannot measure gaps or count hosts; express what you can and state in the description what it does not express.
3. Apply the rule to `gmb-proxy` and record, for each beacon pair, the `src_host` and `dest_host`, the number of connections, and the `event_id` of its first and last connection (or of all its connections).
4. Justify your logic: the assumption behind each constant (20 connections, 120 seconds, fewer than 3 hosts, the allow-list), and at least two kinds of row in the file that a simpler version of the logic would have selected, with the condition that excludes each.

### Task 2: access key created for another user

**The bank's rule.** An access key created for one IAM user by a different principal is a persistence risk. At the bank, only the key-rotation automation creates access keys for other users: the role `arn:aws:iam::111122223333:role/gmb-key-rotation`, seen in `userIdentity.sessionContext.sessionIssuer.arn`.

Detect rows where all of these hold:

- `eventName` is exactly `CreateAccessKey`;
- `errorCode` is empty (the call succeeded);
- `requestParameters.userName` is filled in **and** differs from `userIdentity.userName`. When `requestParameters.userName` is empty, IAM created the key for the caller (AWS's CreateAccessKey page): that is self-service, not a match. On role sessions `userIdentity.userName` is empty, which counts as different;
- the principal is not the key-rotation role: `userIdentity.sessionContext.sessionIssuer.arn` is not exactly `arn:aws:iam::111122223333:role/gmb-key-rotation` (it is empty for IAM users, which counts as not equal).

**Spreadsheet method.** In a copy of `gmb-cloudtrail.csv`, filter `eventName` for `CreateAccessKey` and `errorCode` for blanks. Add a helper column with a formula that is TRUE when `requestParameters.userName` is not blank and differs from `userIdentity.userName`. With the shipped column order (`userIdentity.userName` in I, `requestParameters.userName` in S), the formula in row 2 is:

```text
=AND(S2<>"",S2<>I2)
```

Filter it for TRUE, then remove the rows whose `userIdentity.sessionContext.sessionIssuer.arn` is the key-rotation role ARN.

1. Write the detection logic in SPL, ending with the triage fields, a severity and an ATT&CK technique tag.
2. Write the same detection as a Sigma rule. If your rule cannot compare two fields, say so in the description and say what it selects instead.
3. Apply the rule to `gmb-cloudtrail` and record the number of matching rows and the `event_id` of each one.
4. Justify your logic: the assumption behind each condition, and at least two kinds of `CreateAccessKey` row in the file that a simpler version would have selected, with the condition that excludes each.

### Task 3: a trail stopped, deleted or changed

**The bank's rule.** Stopping, deleting or changing a CloudTrail trail reduces what the bank can see. Approved trail changes are made only by the platform pipeline: the role `arn:aws:iam::111122223333:role/gmb-platform-pipeline`, seen in `userIdentity.sessionContext.sessionIssuer.arn`.

Detect rows where all of these hold:

- `eventName` is exactly `StopLogging`, `DeleteTrail` or `UpdateTrail`, on any trail;
- `errorCode` is empty;
- `userIdentity.sessionContext.sessionIssuer.arn` is not exactly `arn:aws:iam::111122223333:role/gmb-platform-pipeline` (empty counts as not equal).

`StartLogging`, `CreateTrail` and the read-only trail calls (`DescribeTrails`, `GetTrailStatus`, `ListTrails`, `GetEventSelectors`, `LookupEvents`) are not part of the rule.

**Spreadsheet method.** In a copy of `gmb-cloudtrail.csv`, filter `eventName` for exactly `StopLogging`, `DeleteTrail` and `UpdateTrail`, `errorCode` for blanks, and `userIdentity.sessionContext.sessionIssuer.arn` for every value except the pipeline role ARN (blanks included).

1. Write the detection logic in SPL, ending with the triage fields, a severity and an ATT&CK technique tag.
2. Write the same detection as a Sigma rule.
3. Apply the rule to `gmb-cloudtrail` and record the number of matching rows and the `event_id` of each one.
4. Justify your logic: the assumption behind each condition, and at least two kinds of row in the file that a simpler version (for example a search for any event name containing "Trail" or "Logging") would have selected, with the condition that excludes each.

### Task 4: cost and blind spots

Do this step after you have recorded your Task 3 result.

**Find the longest silence.** In a fresh copy of `gmb-cloudtrail.csv`, keep the rows in time order (sort by `timestamp_utc`, or by `event_id`, which is in time order). Add a helper column `gap` in the first empty column: in row 3, the difference between this row's `timestamp_utc` and the row above's, times 86,400, and leave row 2 empty. With the shipped column order (`timestamp_utc` in B), the formula in row 3 is:

```text
=ROUND((B3-B2)*86400,0)
```

Fill it down, then find the largest value in the `gap` column (sort the column from largest to smallest, or use `MAX`). That row's `timestamp_utc` is the end of the longest stretch of the file with no rows, and the row above it gives the start. Record the start, the end and the length, and compare the length with the next-largest gap.

For each of the three detections, write:

1. **Its cost at the bank's scale.** Which index it reads and roughly how much data that is a day; how often you would schedule it and over what time range, and therefore how many times each event is read; and one way to make it cheaper without losing what it needs (Lesson S07-L04). Say whether your choice changes the licence figure, the search load, or neither.
2. **Its blind spot.** At least one realistic way the behaviour could happen without your detection firing (Lessons S07-L01 and S07-L02).

For the Task 3 detection, your blind spot must also explain the longest silence you found: its start and end, what the trail did not record during it, what AWS's documentation says still records when a trail is stopped, what the bank's SIEM detections that read `gmb_aws` would have seen during those hours, and what check would have raised the alarm.

## What to submit

**The limit.** One answer holds at most 20,000 characters, counting spaces and line ends, and no attachment. Text beyond that is lost, and you may see no warning. Keep yours under 18,000.

Submit one answer through the practical "Lab 07 deliverable" on the platform. For each of the three detections, give:

1. **The logic in SPL**, one command per line, ending with the triage fields, a severity and an ATT&CK technique tag.
2. **The Sigma rule**, copied from your filled-in template.
3. **The result on the course dataset.** Task 1: for each beacon pair, `src_host`, `dest_host`, the number of connections and the `event_id` of its first and last connection (or all of them). Tasks 2 and 3: the count and the `event_id` of every matching row.
4. **A short justification** (about 150 to 250 words): the assumption behind each constant, the look-alike rows your logic had to exclude and the condition that excludes each.
5. **Its cost and its blind spot**, from Task 4 (about 100 to 200 words). For Task 3, include the start, end and length of the longest silence you found in the CloudTrail file, and your explanation of it.

The SPL is marked as written logic. You do not need to have run it, and you do not need Splunk for any part of the lab.

## If you have Splunk

This section is optional. Everything above can be completed from the files alone, and the correct answers are the same whichever path you use.

- Load `gmb-proxy.json` and `gmb-cloudtrail.json` into an index named `de101`, with the source types `de101:proxy` and `de101:cloudtrail`. These are course names, not source types created by a Splunk add-on, and the AWS add-on's field names are not used. See Splunk's own documentation on getting data in for how to upload a file and set its index and source type.
- Take each event's time from `timestamp_utc`, which is UTC in the format `%Y-%m-%d %H:%M:%S`. After loading, check that the first row of each file shows the right time and that the event count matches the number of rows in the file.
- Search with the time range set to cover 14 to 17 December 2026 UTC, or All time, since the index holds only these files. If the times Splunk displays differ from `timestamp_utc`, compare with `timestamp_utc`.
- The CloudTrail field names contain dots. Inside `eval` and `where`, Splunk's `where` page says field names with non-alphanumeric characters take single quotes, for example `'userIdentity.sessionContext.sessionIssuer.arn'`.
- If your search gives a different result from your spreadsheet, treat the difference as a finding: work out which row is in one result and not the other, and which method applied the bank's rule correctly.

## References

- *CloudTrail record contents for management, data, and network activity events*, AWS CloudTrail User Guide: https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-record-contents.html
- *CloudTrail userIdentity element*, AWS CloudTrail User Guide: https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-user-identity.html
- *CreateAccessKey*, AWS IAM API Reference: https://docs.aws.amazon.com/IAM/latest/APIReference/API_CreateAccessKey.html
- *StopLogging*, AWS CloudTrail API Reference: https://docs.aws.amazon.com/awscloudtrail/latest/APIReference/API_StopLogging.html
- *Working with CloudTrail event history*, AWS CloudTrail User Guide: https://docs.aws.amazon.com/awscloudtrail/latest/userguide/view-cloudtrail-events.html
- *Turning off logging for a trail*, AWS CloudTrail User Guide: https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-turning-off-logging.html
- *Sigma rules specification*, v2.1.0 (2025), SigmaHQ: https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-rules-specification.md
- *Sigma correlation rules specification*, v2.1.0 (2025), SigmaHQ: https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-correlation-rules-specification.md
- *streamstats* command, Splunk Enterprise 10.9 SPL Search Reference, Splunk: https://help.splunk.com/en/splunk-enterprise/search/spl-search-reference/10.9/search-commands/streamstats
- *where* command, Splunk Enterprise 10.9 SPL Search Reference, Splunk: https://help.splunk.com/en/splunk-enterprise/search/spl-search-reference/10.9/search-commands/where

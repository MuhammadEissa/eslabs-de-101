# S09-L01 — Correlating weak signals across sources

## Overview

Many steps of an intrusion look like ordinary work when you see them one at a time. A user encrypts a folder; a workstation uploads a few megabytes; somebody logs on early. This lesson shows how to join such events into one detection: which field ties them together, what order they must come in, how far apart they may be, and what each choice lets through.

## Learning objectives

- **DE101-S09-O1** Combine weak signals into a sequence or correlation detection across sources

## 1. Weak signals, and why one event is sometimes not enough

Every detection in Sessions 04 to 07 had the same basic shape. It read one source and asked one question about it: does this event, or this count of events, look like the behaviour we want to find? That shape works when the behaviour leaves at least one event that is unusual by itself, such as an access key created for somebody else.

Some behaviours leave no such event. Think about an attacker who has taken over a workstation and wants to steal a folder of documents. They compress and encrypt the folder with the bank's own archiving program. Then they upload the archive to a file-sharing site. The archiver is approved software and many people use it. Uploads to outside sites happen all day. An alert on either event would be closed as normal, and usually correctly.

A **weak signal** is an event or alert that is consistent with an attack but far more often has an ordinary cause. Weak signals are not useless. Each one carries a little information, and the information adds up when the signals belong to the same story. The skill in this session is to add them up in a way that an analyst can check.

There are two main ways to do it, and this session teaches both:

| Approach | Question it asks | Works on | Lesson |
|---|---|---|---|
| **Correlation detection** | Did these particular events happen together, on the same host or account, close in time? | Events, from one or several sources | This one |
| **Risk-based alerting** | Has this host or account collected enough different alerts? | The alerts of other detections | S09-L02 |

Splunk's Search Manual describes the first idea in one line: "Event correlation is finding relationships between seemingly unrelated events in data from multiple sources". When the order of the events matters as well, this course calls the result a **sequence detection**: first A, then B, on the same entity, within a set time.

ATT&CK's own analytics often describe behaviour this way. Its strategy for archiving with a utility, DET0298, has a Windows analytic, AN0831, that "Correlates suspicious process creation events with command-line arguments for compression/encoding, followed by creation of archive files". Its strategy for exfiltration over a web service, DET0548, has a Linux analytic, AN1512, that looks for an "abnormal sequence of file archival followed by encrypted uploads to external web services". Neither strategy lists a web proxy log, and DET0298's Windows analytic lists Security event 4688 rather than Sysmon for process creation, so the two sources used in this lesson are the course's choice. Nor does either tell you which field to join on in your SIEM, how long to wait, or which uploads to ignore. Those are the detection engineer's decisions, and they are the subject of this lesson.

## 2. The join key: what ties the events together

Two events belong to one story only if something connects them. The field that connects them is the **join key**. Choosing it is the most important decision in a correlation, because it decides both what you will catch and what you will wrongly put together.

Common join keys, and what each one assumes:

| Join key | Good when | Breaks when |
|---|---|---|
| Host name | Both sources name the machine, and the machine has one user at a time | The machine is shared, such as a terminal server or a jump host, or the attacker moves to another machine |
| User name | The attacker uses one account in several places | One of the steps runs under the computer's own account, or the attacker changes account |
| IP address | One source has only an address, such as a firewall log | Addresses are handed out again to another machine, or many machines share one address behind a proxy or a VPN gateway |
| Session identifier, such as a logon ID | You need certainty that one session did both | The identifier exists in only one source, which is usual |

Three practical checks come before you write any logic.

**Does the same thing have the same name in both sources?** One source may write `GMB-WKS-DXB-021`, another `gmb-wks-dxb-021.gmb.example.com`. One may write a user as `hr.officer01`, another as `GMB\hr.officer01` or as an email address. A join on two spellings finds nothing, and it finds nothing silently. Bring both to one form first, as Session 03 taught for normalisation, and prove it with one host you know is in both.

**Is the key present in every event you need?** A program that runs as a service often reaches the proxy under the computer account, or with no user name at all. If you join on the user, that step disappears from the story. If you join on the host, you keep it.

**Can one key value belong to several people at once?** On a remote desktop server, thirty people share one host name. Joining on the host there will pair one person's archive with another person's upload. For such servers, join on host and user together, and accept that you lose the steps that name no user.

There is no key that is right everywhere. State the one you chose, and state what it loses, in the detection's documentation.

## 3. Order and time

After the key, two more decisions remain: must the events come in a set order, and how far apart may they be?

### Order

Order is a cheap and powerful condition. An upload that comes before the archive was created cannot have contained that archive. Asking for the right order removes about half of the pairs that fall together by chance, if chance alone put them there, because a random pair is as likely to be one way round as the other.

Order needs clocks you can trust. If the endpoint and the proxy disagree by two minutes, a real pair that happened thirty seconds apart can appear reversed. Session 03 treated clock error as a data quality problem. Here it becomes a detection problem. If you know your sources can disagree by a small amount, either allow for it in the condition, or write it down as a blind spot.

Do not add an order that the behaviour does not require. If an attacker can do two steps either way round, a rule that insists on one order misses half of the ways to do it.

### Time

The **time window** of a correlation says how long after the first event the second one still counts. A longer window catches a slower attacker and also collects more chance pairs. If uploads arrive on a workstation at a steady rate, doubling the window roughly doubles the number of innocent pairs. So the window is a cost decision as well as a detection decision, and it needs the same evidence as any other constant.

Two ways of measuring the window are common, and they do not give the same result.

- **Measured from the first event.** For each archive, look at the next 60 minutes. A pair 27 minutes apart always counts, whatever the clock says.
- **Fixed buckets.** Cut the day into hours and ask for both events inside one hour. This is a **fixed bucket**, and Lesson S04-L01 showed its weakness: a pair 27 minutes apart is split if the hour changes between the two events.

For a sequence, measure from the first event whenever your tool allows it.

### Late events

Sources do not arrive in your SIEM at the same speed. Suppose the endpoint's events arrive within a minute and the proxy's events take up to five. A scheduled search that runs at 10:00 and reads up to 10:00 may see an archive at 09:50 and not yet see the upload at 09:58. If the next run starts reading at 10:00, that pair is never seen together.

The usual cure has two parts. Read a range that is longer than the time between runs, by at least the correlation window plus the slowest source's normal delay. Then suppress repeats, because the same pair will now appear in more than one run. With a 60-minute window, a source up to 5 minutes late and a search every 15 minutes, each run needs to look back at least 60 + 5 + 15 = 80 minutes. A shorter look-back quietly loses the slowest pairs.

## 4. Writing it down: SPL and Sigma

### In SPL

Splunk has several commands that can relate events. Its Search Manual gives clear general advice: in most cases "you can accomplish more with the stats command or the transaction command; and these are recommended over using the join and append commands." The choices look like this:

| Command | What Splunk's documentation says it does | Use in a correlation |
|---|---|---|
| `stats` | Calculates statistics on events grouped by one or more fields and discards the events | Did host X have at least one A and at least one B in the window? Fast, but it does not check pairs |
| `streamstats` | "Adds cumulative summary statistics to all search results in a streaming manner." | For each event, remember the last A seen so far on the same host. Suits "A, then B within N minutes" |
| `transaction` | Finds groups of events "that meet various constraints", such as `maxspan`, `startswith` and `endswith` | Groups the raw events of one activity. Keeps their text, and costs more |

Splunk's page *About transactions* says when `transaction` is the right tool: when an identifier is reused, so that time or a marker must separate one group from the next, or when you want to read the raw events together. "In other cases, it's usually better to use the stats command, which performs more efficiently, especially in a distributed environment." The command's reference page adds a detail that catches people: events "must be sorted in descending chronological order" before `maxspan` is used.

This lesson's worked detection uses `streamstats`, because the question is "what was the last archive on this host before this upload?" `streamstats` and `transaction` both depend on the order in which they receive events (a plain count or sum in `stats` does not), so the search sorts them explicitly. Splunk's page for the event order functions warns that the order in which events are seen "is not necessarily chronological order."

### In Sigma

A single Sigma rule describes one event. To relate events you write one rule for each step and then a **correlation rule** that refers to them, as you did for counting in Session 04. The Sigma correlation specification (v2.1.0) has two types for this job:

- `temporal`: all the referenced rules must match within the `timespan`, with the same value in the `group-by` fields, in any order.
- `temporal_ordered`: the same, and the events must also "appear in the order provided", that is, the order in which the rules are listed.

The specification also explains why this is useful for weak signals. Correlation lets you give single hits "a low or informational severity" and raise it "to higher levels in case of correlating appearances of events". The parts stay quiet; the combination speaks.

One practical problem is that the two sources may use different field names for the same thing, for example `host` in one and `src_host` in the other. The specification provides `aliases` for this: a name you define in the correlation, mapped to a different field in each referenced rule. In this session's sample file both sources already use `host`, so no alias is needed.

## 5. When a sequence is the right tool, and when it is not

A sequence detection is precise. It says "these two things, in this order, here". That is its strength, and its weakness too: an attacker who does the steps differently is not seen. Before you write one, ask:

1. **Do the steps depend on each other?** Archiving before uploading is close to necessary when stealing many files. A remote desktop connection before a scheduled task is only one way of doing things. Sequences built on necessary steps last longer.
2. **Do all the sources exist, on all the hosts?** A sequence over two sources covers only the hosts that send both. If Sysmon runs on 60 per cent of the workstations, the detection's coverage is at most 60 per cent, however good the proxy log is.
3. **Is there a single event that would do?** If one step is already unusual enough, detect that step. Two conditions joined together can only match less often than either one alone.
4. **Can you name the steps in advance?** If you cannot say which signals will come, or in what order, but you expect several, use the accumulation approach in the next lesson.

Put the other way round: use a sequence when you know the story, and use risk when you only know that a story is likely to have several chapters.

## Worked detection

### Requirement

Notice files being collected into an encrypted archive on a workstation and then sent out: an encrypted archive is created with the bank's archiving program, and within an hour the same host sends an upload to a destination that is not on the bank's allow-list. The two behaviours are T1560.001 Archive Collected Data: Archive via Utility (Collection) and T1567 Exfiltration Over Web Service (Exfiltration).

### Data source and fields

`gmb9-sequence-sample`, a sample of Gulf Meridian Bank's own endpoint and proxy events for Tuesday 19 January 2027: 73 rows, of which 29 are program starts from Sysmon (`source` is `sysmon`) and 44 are web requests from the proxy (`source` is `proxy`). Fields used: `timestamp_utc`, `source`, `host`, `user`, `image` and `command_line` for program starts, and `method`, `dest_host` and `bytes_out` for web requests.

`bytes_out` deserves a word. Session 03 found that the bank's SIEM recorded zero in this field for every proxy event. The parser was corrected on 11 January 2027 under change CHG-2027-0007, so a detection that depends on upload size can now work in the SIEM as well as on exported files.

The archiver is `gmb-archiver.exe`, approved software in the bank's Program Files folder. Its `-encrypt` switch creates an encrypted archive.

### Logic

A pair is one program start of `gmb-archiver.exe` and one web request with method `POST`. It matches when all six of these hold:

1. the program start has `-encrypt` in its command line;
2. the request's `bytes_out` is 1,000,000 or more;
3. the request's destination is not one of the bank's five allow-listed destinations;
4. both events are on the **same host**;
5. the request comes **at or after** the program start;
6. it comes **no more than 60 minutes** after it.

```spl
index=de101 sourcetype=de101:sequence
| eval step=case(
    source_kind="sysmon" AND like(lower(image), "%gmb-archiver.exe") AND like(command_line, "%-encrypt%"), "archive",
    source_kind="proxy" AND method="POST" AND bytes_out>=1000000 AND NOT in(dest_host, "updates.endpoint-av.example.net", "feed.patchvendor.example.net", "mail.gmb.example.com", "files.gmb-partner.example.com", "reporting.regulator-gw.example.org"), "upload")
| where isnotnull(step)
| eval archive_time=if(step="archive", _time, null()), archive_id=if(step="archive", event_id, null())
| sort 0 _time
| streamstats last(archive_time) as archive_time last(archive_id) as archive_id by host
| where step="upload" AND _time-archive_time<=3600
| eval minutes_apart=round((_time-archive_time)/60, 1), severity="high", mitre_technique="T1560.001, T1567"
| table _time event_id archive_id minutes_apart host user dest_host bytes_out severity mitre_technique
```

Read it from the top. The first `eval` labels each event as step one, step two or neither. The next lines keep the labelled events, copy the time and id of each archive into fields of their own, and put everything in time order. `streamstats` then carries the most recent archive on each host forward, so that every upload knows which archive came before it. The last `where` keeps uploads within an hour of that archive.

Two cautions. The course file's column `source` is renamed `source_kind` when it is loaded, because `source` already has a meaning in Splunk. And the search relies on `streamstats last()` passing over the events where `archive_time` is empty. Splunk's page does not spell that out, so test it on a small sample before you trust it.

Applied to the course file (worked out from the CSV with a script, not run in Splunk), six program starts meet condition 1 and five uploads meet conditions 2 and 3. They form **one** matching pair: `GMB9-SEQ-000035`, an encrypted archive created at 08:14:22 on `GMB-WKS-AUH-039`, and `GMB9-SEQ-000039`, an upload of 3,218,840 bytes to `share.filedrop.example.com` from the same host at 08:41:09, just under 27 minutes later.

Now look at what would have happened without each condition. In this file, removing any one of them gives two pairs instead of one. The extra pair is different every time:

| Condition removed | The extra pair | Why it is a look-alike |
|---|---|---|
| `-encrypt` | An ordinary, unencrypted archive, then an upload 14 minutes later | Everyday compression of a folder of photos |
| 1,000,000 bytes | An encrypted archive, then a 240,318-byte upload to a survey tool 11 minutes later | Smaller than the size the requirement asks for; probably a form |
| Allow-list | An encrypted archive, then a 6.9 MB upload to the partner file exchange 13 minutes later | The approved way to send files to a partner |
| Order | An upload, then an encrypted archive 22 minutes later | The archive did not exist when the upload was made |
| 60 minutes | An encrypted archive, then an upload 107 minutes later | Possibly related, but the window has to stop somewhere |
| Same host | One person's archive, then a colleague's upload from another host 16 minutes later | Two people, two unrelated actions |

What does the result mean? It is a reason to ask a question, not proof of theft. The log shows that the archiver ran with an instruction to encrypt; it does not show that the archive was completed, or that the upload contained it. The analyst's first questions are what was in the folder, who asked for it to be sent, and why it did not go through the approved exchange.

Finally, notice what the bank's other detections made of this. GMB-DET-064, the bank's large upload detection (still in its trial that week), needs 5,000,000 bytes, and this upload is smaller. This user has no alert at all in the week's alert file that you will use in the lab. An approach that adds up alerts has nothing to add. **Risk adds up alerts; a sequence joins events.** You need both.

### Sigma rule

Two base rules and one correlation. The `logsource` for the proxy is the course's own choice, and the rules have not been converted.

```yaml
title: Encrypted archive created with the bank's archiver
id: 4e8c2d57-1a96-4c3b-8f70-6b5d9e1a2c83
name: gmb_encrypted_archive
status: experimental
description: DE 101 S09 worked detection, step 1. Approved software; not an alert on its own.
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        Image|endswith: '\gmb-archiver.exe'
        CommandLine|contains: '-encrypt'
    condition: selection
level: informational
---
title: Upload of 1,000,000 bytes or more outside the allow-list
id: 7f3a9b60-2e4d-4d18-b6c5-0a8e7d6c5b42
name: gmb_upload_outside_allow_list
status: experimental
description: DE 101 S09 worked detection, step 2. Common; not an alert on its own.
logsource:
    category: proxy
    product: gmb-course
detection:
    selection:
        method: POST
        bytes_out|gte: 1000000
    allow_listed:
        dest_host:
            - updates.endpoint-av.example.net
            - feed.patchvendor.example.net
            - mail.gmb.example.com
            - files.gmb-partner.example.com
            - reporting.regulator-gw.example.org
    condition: selection and not allow_listed
level: informational
---
title: Encrypted archive followed by an upload from the same host
id: c5d07e14-9b32-4a8f-a1e6-5f4c3b2d1e09
status: experimental
description: DE 101 S09 worked detection. Step 1 then step 2 on one host within 60 minutes. Assumes both sources name the host in a field called host.
correlation:
    type: temporal_ordered
    rules:
        - gmb_encrypted_archive
        - gmb_upload_outside_allow_list
    group-by:
        - host
    timespan: 60m
falsepositives:
    - Staff who encrypt documents before sending them to a supplier by an unapproved service
tags:
    - attack.collection
    - attack.t1560.001
    - attack.exfiltration
    - attack.t1567
level: high
```

### Why each constant

- **60 minutes.** A course constant. It assumes that someone who prepares an archive for theft sends it soon. It has not been measured. To set it with evidence, take 30 days of your own data, list the time from each encrypted archive to the next upload on the same host, and look at how many innocent pairs each extra half hour adds.
- **1,000,000 bytes.** Lower than GMB-DET-064's 5,000,000, on purpose. The archive in front of the upload is extra evidence, so the size can ask for less.
- **The five allow-listed destinations.** The bank's list for automated and bulk traffic, matched by exact name.
- **Same host, not same user.** An upload made by a background program may carry the computer account.

### Blind spots

- An attacker who waits longer than an hour, or uploads from a second machine.
- Any archiving tool other than the bank's own, including one the attacker brings.
- Several uploads of less than 1,000,000 bytes each.
- An archive sent through an allow-listed destination or by email.
- A workstation that sends only one of the two sources.

### False positives

- Staff who encrypt documents, correctly, before sending them to a law firm or an auditor through a site nobody has approved. This is a true picture of a policy gap, and worth telling the business about.
- An automated job that archives and sends reports to a destination that was never added to the allow-list.

## Knowledge check

1. A correlation joins a scheduled task creation to a later web upload using the **user** field. The attacker's task runs under the computer's own account. What happens to the detection, and what would you change?

Answer: The upload names the computer account or no user, so it never joins to the task's creator and the detection stays silent. Join on the host instead, which both events carry. On a server many people share, that would pair different people's actions, so note the exception.

2. A sequence allows 30 minutes between its two steps. One source can arrive 10 minutes late, and the search runs every 20 minutes. What is the shortest look-back that does not lose a slow pair, and what must you add when you use it?

Answer: 30 + 10 + 20 = 60 minutes. The same pair then appears in more than one run, so add suppression on the pair (for example on the two event ids, or on the host for a set time).

3. In the worked detection, what does the order condition assume about the two sources, and how would you check it?

Answer: That the endpoint's clock and the proxy's clock agree closely enough. If they differ by more than the time between the two events, a real pair appears reversed and is lost. Check it by comparing one known action in both logs, such as a test upload made at a noted time.

## Key terms

- **Correlation detection** — A detection that alerts on two or more different events related by a shared field and a time window, often from different sources.
- **Correlation rule** — A Sigma rule, defined in its own specification, that counts or relates the events matched by other rules, grouped by chosen fields over a time span.
- **Fixed bucket** — A time window that starts and ends at fixed clock times, such as every 10 minutes on the hour, so that a burst can be split across two buckets.
- **Join key** — The field whose shared value ties events from different sources together, such as a host name or an account.
- **Look-alike** — An event that resembles the targeted behaviour closely enough for a simpler or careless version of the logic to select it, but is not that behaviour.
- **Sequence detection** — A correlation detection that also requires its events to come in a set order.
- **Time window** — The period within which events must fall for a detection to count them together.
- **Weak signal** — An event or alert that is consistent with an attack but far more often has an ordinary cause.

## Summary

- Some behaviours leave no single unusual event. Joining weak signals on a shared key, in order and within a window, can still find them.
- The join key decides what you catch and what you confuse. Host, user and address each fail in a different way; state which failure you accepted.
- Order and time windows remove chance pairs, but they depend on good clocks, and a scheduled search must look back far enough for late events.
- In SPL prefer `stats` or `streamstats` and use `transaction` when you need its grouping rules; in Sigma use `temporal` or `temporal_ordered`.
- **Practical takeaway:** test a sequence by removing one condition at a time. If removing a condition changes nothing in your data, you have not yet shown that you need it.

## References

- *About event grouping and correlation*, Splunk Enterprise 10.9 Search Manual, Splunk: https://help.splunk.com/en/splunk-enterprise/search/search-manual/10.9/group-and-correlate-events/about-event-grouping-and-correlation
- *About transactions*, Splunk Enterprise 10.9 Search Manual, Splunk: https://help.splunk.com/en/splunk-enterprise/search/search-manual/10.9/group-and-correlate-events/about-transactions
- *transaction* command, Splunk Enterprise 10.9 SPL Search Reference, Splunk: https://help.splunk.com/en/splunk-enterprise/search/spl-search-reference/10.9/search-commands/transaction
- *streamstats* command, Splunk Enterprise 10.9 SPL Search Reference, Splunk: https://help.splunk.com/en/splunk-enterprise/search/spl-search-reference/10.9/search-commands/streamstats
- *Event order functions*, Splunk Enterprise 10.9 SPL Search Reference, Splunk: https://help.splunk.com/en/splunk-enterprise/search/spl-search-reference/10.9/statistical-and-charting-functions/event-order-functions
- *Sigma correlation rules specification*, v2.1.0 (2025), SigmaHQ: https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-correlation-rules-specification.md
- *Archive Collected Data: Archive via Utility* (T1560.001), MITRE ATT&CK v20.1: https://attack.mitre.org/techniques/T1560/001/
- *DET0298*, detection strategy for T1560.001, MITRE ATT&CK v20.1: https://attack.mitre.org/detectionstrategies/DET0298/
- *Exfiltration Over Web Service* (T1567), MITRE ATT&CK v20.1: https://attack.mitre.org/techniques/T1567/
- *DET0548*, detection strategy for T1567, MITRE ATT&CK v20.1: https://attack.mitre.org/detectionstrategies/DET0548/

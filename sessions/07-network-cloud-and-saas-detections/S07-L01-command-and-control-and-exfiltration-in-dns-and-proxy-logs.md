# S07-L01 — Command and control and exfiltration in DNS and proxy logs

## Overview

Once an attacker controls a workstation, it has to talk to them: to fetch instructions, and to send back what it has found. Most of that talk goes out through the same web proxy and the same name servers as everyone else's traffic, precisely so that it blends in. This lesson shows how to find it anyway: by the rhythm of a beacon, by data hidden in name lookups, and by uploads to places nobody else at the organisation visits. It also shows why each of those signals, used alone, mostly finds ordinary software.

## Learning objectives

- **DE101-S07-O1** Detect command and control and exfiltration in DNS and proxy logs: beaconing, tunnelling, rare destinations

## 1. What proxy and DNS logs can show

Session 03 described what each network source records and what it misses. Two of them matter most in this lesson.

A **web proxy log** has one row per web request that passes the proxy: which internal host and (if the proxy authenticates users) which account asked, the destination host name, the path, the method, the response status, and how many bytes went each way. A **DNS query log** from a resolver has one row per name lookup: which client asked, the name, the record type asked for and the answer. Neither knows which program on the workstation made the request. That comes from an endpoint source such as EDR or Sysmon network events, as Lesson S03-L01 showed.

Attackers favour these channels for a reason ATT&CK states on its page for T1071.001 Application Layer Protocol: Web Protocols, in the Command and Control tactic: adversaries use protocols "associated with web traffic to avoid detection/network filtering by blending in with existing traffic." **Command and control (C2)** is the channel an attacker uses to send instructions to, and receive data from, systems they have compromised. Its DNS twin is T1071.004 Application Layer Protocol: DNS. Data leaving the organisation is the Exfiltration tactic, for example T1567 Exfiltration Over Web Service.

Network detections in this session ask three questions:

| Question | Behaviour | Signal in the logs |
|---|---|---|
| Who keeps calling whom, on a timer? | Beaconing | Many connections from one host to one destination, at regular intervals |
| What is hidden inside the lookups? | DNS tunnelling | Many long, different names under one domain that few hosts use |
| Where is data going, and how much? | Exfiltration to a rare destination | Large uploads to a destination almost nobody else contacts |

**A note on ATT&CK's log sources.** Read the detection strategy for T1071.001, DET0027 "Detection of Web Protocol-Based C2 Over HTTP, HTTPS, or WebSockets". Its analytics list network sensor logs (`NSM:Flow`, channels such as "http.log, ssl.log") and Sysmon network events (`WinEventLog:Sysmon`, "EventCode=3, 22"). None of its analytics lists a web proxy log. One Linux analytic, AN0076, does describe what this lesson looks for: "repetitive or beacon-like patterns or POST-heavy behavior to rare domains". Using the proxy for that idea is therefore the course's own addition to the strategy's log sources. As Lesson S03-L02 advised, record an addition like that as yours, not as ATT&CK's.

### The course data

The session's files come from Gulf Meridian Bank, the course's fictional UAE bank. Two of them are network logs for one working day, Tuesday 15 December 2026, in UTC:

- `gmb-proxy`: one row per web request. The proxy file is exported from the two web proxy appliances, with `bytes_out` filled. In the SIEM, the bank's parser has written `bytes_out = 0` for every event since the firmware upgrade of 2026-10-14, the fault Session 03's lab found. A SIEM search on `bytes_out` would find nothing; the course works from the export.
- `gmb-dns`: one row per name lookup. DNS query logs are not collected in the bank's SIEM. One internal DNS server was tested with local query logging (9.5 million queries a day); the logging was left on locally, and the DNS file is an export of that server's local log, not a SIEM source.

Both files use the course's own generic field names (`src_host`, `src_ip`, `user`, `dest_host`, `url_path`, `bytes_out`, `bytes_in` and `user_agent` in the proxy file; `src_host`, `query_name`, `query_type`, `response_code` and `response_address` in the DNS file). They are not any product's format: your own proxy and resolver will name these fields differently. The files are also a sample of the bank's estate: 30 workstations and a few servers, with each person's browsing cut down to a few dozen requests, so that a day fits in a spreadsheet.

## 2. Beaconing: frequency, regularity and rarity

A **beacon** is a compromised host's repeated, scheduled contact with its controller. The implant wakes up, asks "anything for me?", and goes back to sleep for a set interval. A fixed interval is easy to spot, so most implants add **jitter**: a random variation added to each interval, so that the gaps between check-ins are not identical. ATT&CK's AN0076 gives a mutable element for this, `BeaconIntervalWindow`, with the example "Fixed-timed HTTP callbacks with 60±5s jitter".

Here is an invented example. An implant set to ten minutes with up to 30 seconds of jitter produces gaps like these, in seconds, between one connection and the next:

```text
583  621  604  596  617  590  612  579  608  625
```

Three things about that series can be measured from a proxy log, per pair of internal host and external destination:

1. **Frequency**: how many connections the pair made in the period. A beacon checking in every ten minutes makes well over a hundred a day.
2. **Regularity**: how evenly spaced the connections are. The simplest measure is the **gap range**: the largest gap minus the smallest gap of a pair. Above, that is 625 − 579 = 46 seconds.
3. **Rarity**: how many different internal hosts contact the destination. An implant's controller is usually contacted by one host, or a handful.

Each measure alone finds the wrong things.

- **Frequency alone** finds busy people: a dealer's rates page refreshing all day, a user's webmail, a sync client.
- **Rarity alone** finds personal habits: one person's webmail or a niche supplier's site, visited often and irregularly.
- **Regularity alone** finds software. Updaters, monitoring agents, licence checks and backup heartbeats run on timers set by a programmer, usually with no jitter at all. They are often *more* regular than a beacon. In the course's proxy file the most regular series of all belong to automated software the bank runs on purpose. Regularity is a property of automation, not of attacks.

So a beaconing detection combines them: frequent **and** regular **and** rare. It also needs an **allow-list**: a list of approved destinations that a detection deliberately ignores, owned by a named team and reviewed. At the bank that is the list of approved destinations for automated and bulk traffic, such as the antivirus update service and the patch vendor's feed. An allow-list is a constant like any other: it carries an assumption (these destinations are trusted, and an attacker cannot easily use them), and when that assumption fails it becomes a blind spot.

### Measuring regularity

The gap range is simple to compute and to explain, which is why the course's lab uses it. Its weakness is that one unusual gap decides the result. If a laptop sleeps for an hour at lunch, its beacon's largest gap becomes an hour and the range explodes, even though every other gap was steady. Measures that are less sensitive to one outlier include:

- the standard deviation of the gaps (how far gaps typically sit from their mean);
- the **median absolute deviation** (the middle value of each gap's distance from the median gap);
- the share of gaps that fall within a tolerance of the median gap, for example 90% within 60 seconds.

Notice what the mean gap does not tell you. A pair whose gaps alternate between 10 seconds and 1,790 seconds has the same mean, 900, as a pair whose every gap is 900. The mean measures frequency again; regularity needs a measure of spread.

### Computing gaps in SPL

The search below computes the three measurements for every pair, without deciding anything yet. It sorts the rows so that each pair's connections are in time order, uses `streamstats` to carry the previous row's time onto each row, and subtracts. Splunk's reference says that with `current=false` "the search uses the field value from the previous event". Its page on `last()` warns that the order in which events are seen "is not necessarily chronological order", which is why the search sorts first; test the result on known data before you trust it. `range()` "Returns the difference between the max and min values of the field specified."

```spl
index=de101 sourcetype=de101:proxy
| sort 0 src_host dest_host _time
| streamstats current=false last(_time) as prev_time by src_host dest_host
| eval gap=_time-prev_time
| stats count as connections range(gap) as gap_range min(_time) as first_seen max(_time) as last_seen by src_host dest_host
```

Rarity needs one more number per destination: how many different hosts contacted it. `eventstats dc(src_host) as hosts_for_dest by dest_host`, placed before the `stats`, adds it to every row. The lab asks you to assemble these pieces, with the bank's allow-list and its thresholds, into a full detection.

### Constants and their blind spots

The lab's rule uses three constants: a minimum number of connections in the day, a maximum gap range, and a maximum number of hosts for a destination to count as rare. They are this course's choices for a one-day sample, not industry values or product defaults. Each one hides an assumption, and each assumption is a way to miss a beacon:

- **Wide jitter.** An implant whose interval varies by half or more of itself fails any tight gap range. Loosening the tolerance lets in the rates pages and the sync clients.
- **Long sleep.** An implant that checks in every few hours never reaches the minimum count in one day. Looking across several days, and asking whether the pair appears every day, catches it at more cost.
- **A shared destination.** Implants that call through a large content-delivery network or a popular cloud service share their destination host with many legitimate users, so the rarity test fails.
- **Traffic that avoids the proxy.** Servers at the bank go direct through the edge firewalls for anything except approved vendor services, so a beacon from a server would not appear in the proxy log at all.
- **Late starters.** A beacon that begins late in the day has had no time to reach the minimum count before the day's search runs.

Finally, a rare, regular, frequent pair is a lead, not a verdict. Triage still has to find out which program on the host makes the requests, whether the user named in the rows was at the desk, and whether any other host touched the same destination, even once.

## 3. DNS tunnelling

**DNS tunnelling** is carrying data inside DNS queries and answers. The attacker registers a domain and runs its name server. The implant encodes data into the leftmost part of names under that domain, for example `<encoded-data>.t.attacker.example.net`, and asks the bank's resolver to look them up. The resolver forwards each lookup across the internet to the attacker's name server, which reads the data from the name and can reply with data of its own, for instance in a TXT record. The implant never connects to the attacker directly; the bank's own resolvers carry the traffic.

A name is made of **labels**, the parts between the dots. In this course a query's **first label** is the text before its first dot, and its **parent domain** is everything after that dot. The DNS standard limits what a single query can carry: RFC 1035 sets "labels 63 octets or less" and "names 255 octets or less". Moving even a small file therefore needs many queries, each with a long label that is different from the last. That gives the detection its signals:

- **long first labels**, near the length limit;
- **many different labels** under one parent domain, from one host;
- **a parent that few hosts use**;
- often **TXT** queries, whose answers carry text.

ATT&CK's detection strategy for T1071.004, DET0400 "Behavioral Detection of DNS Tunneling and Application Layer Abuse", has an analytic (AN1124) that "Detects clients issuing DNS queries with high volume, long subdomain lengths, encoded payload patterns", and a Windows analytic (AN1121) with a mutable element `QueryLengthThreshold`, "Subdomain length for detecting base32/base64-encoded payloads". Its log sources are network sensor DNS logs and Sysmon events 3 and 22; a resolver's own query log is, again, the course's addition.

Length alone is noisy, for a simple reason: legitimate software also puts data in names. Security products look up file hashes as names under a vendor domain, and cloud services put tenant identifiers or random tokens in host names. Those look like encoded data because they are encoded data. What separates them from a tunnel is usually how many hosts use the parent: a reputation service is queried by every machine that runs the product, a tunnel by one.

At the bank, the DNS view has a practical limit as well. The internal DNS servers forward internet names to the internet provider's resolvers, and the SIEM receives no DNS query log. Session 03's lab estimated query logging on all four internal DNS servers at about 15.2 GB a day, above the bank's 10 GB rule for unapproved changes. Sysmon's DNS event (22) is not in the bank's Sysmon configurations. Until one of those changes, the worked detection below can run only on the test server's local export.

## 4. Rare destinations and data leaving through the proxy

Exfiltration over the web usually means an upload: an HTTP request whose body is the stolen data, sent to a file-sharing service, a cloud storage bucket or a server the attacker runs. In a proxy log that shows as a request, often a POST, with a large `bytes_out` (bytes sent by the client), to a destination the organisation rarely uses. ATT&CK's strategy for T1567.002 Exfiltration to Cloud Storage, DET0570, has a mutable element `ExfilVolumeThreshold` with the example "Data volume threshold (e.g., >10MB in single session)".

Two conditions do most of the work:

- **A size threshold.** Uploads above a set number of bytes. A constant, and a blunt one.
- **Destination rarity.** The number of internal hosts that contacted the destination in the period, as for beaconing. A file drop site used by one workstation is more interesting than the partner file exchange used by most of a department.

The look-alikes are the organisation's legitimate bulk uploads: partner file exchanges, regulatory reporting, video-conference recordings, backups to a vendor. An allow-list handles the approved ones. Rarity handles services that many people use for work.

The blind spots are the mirror image:

- **Slow exfiltration.** Many small uploads, each under the threshold, add up to the same data. Summing `bytes_out` per host and destination over a day catches it at the price of more computation.
- **Popular services.** An attacker who uploads to a widely used storage or collaboration service is not rare.
- **Broken fields.** At the bank, any SIEM detection that reads the parsed `bytes_out` has been blind since 2026-10-14, because the parser writes zero. That is a **silent failure**: a detection that stops working, because its data stopped arriving, a field changed or the logic broke, without raising any error, so it appears healthy while detecting nothing. A data health check that alerts when a field stops being populated would have caught it.

A different approach to rare destinations is the first-seen pattern from Lesson S04-L01: alert when a host contacts a destination that no host has contacted in the previous 30 days. It needs a stored history of destinations, which is a scale problem; Lesson S07-L04 builds the upload detection with one.

## 5. What a network alert must hand the analyst

Network detections are about hosts and destinations, but the analyst's questions are about people and programs. The alert should carry enough to start answering them:

| Triage question | Fields or context |
|---|---|
| Which machine, and whose? | `src_host`, `src_ip`, the `user` values seen, the asset lookup |
| Where to? | `dest_host`, paths requested, response status, first time any host contacted it |
| How much, how often? | Connection count, gap range, first and last seen, total bytes out |
| What made the requests? | Not in the proxy log: the host's EDR or Sysmon network events, matched by time |
| Is anyone else involved? | Every other host that contacted the destination, however few times |

Two cautions apply to the `user` field. It is the account the proxy authenticated, which is not always the person at the keyboard: a workstation left logged on keeps making requests under its user's name after they have gone home. And a destination contacted once or twice by a second host is not proof that the second host is clean. It is a **scoping lead**: a fact outside the detection's result that a responder should check, because it may mean a second exposure.

## Worked detection

### Requirement

Notice a workstation that sends many long, varied DNS queries under one parent domain that almost no other host uses, as a tunnelling channel would. This is T1071.004 Application Layer Protocol: DNS (Command and Control), and the same channel can carry exfiltrated data out.

### Data source and fields

The resolver export `gmb-dns`, one day. Fields: `src_host` (the client that asked), `query_name` (lower case), `query_type` (A or TXT), `timestamp_utc`. The first label and parent are worked out from `query_name`. This file is not in the bank's SIEM, so the SPL below assumes the export has been loaded as the course's `de101:dns` source type.

### Logic

The search splits each name into its first label and its parent, counts how many hosts query each parent, keeps the long labels under rare parents, and keeps hosts with many of them. It uses `rex`, which supports "perl-compatible regular expressions (PCRE)", and `len()`.

```spl
index=de101 sourcetype=de101:dns
| rex field=query_name "^(?<first_label>[^.]+)\.(?<parent>.+)$"
| eventstats dc(src_host) as hosts_for_parent by parent
| where len(first_label)>=30 AND hosts_for_parent<3
| stats count as long_queries dc(first_label) as distinct_labels values(query_type) as types min(_time) as first_seen max(_time) as last_seen by src_host parent
| where long_queries>=50
| eval severity="high", mitre_technique="T1071.004"
```

Applied to the course file (worked out from the CSV with a script, not run in Splunk), the logic selects one workstation and one parent domain: 160 long queries, every one with a different first label, all of type TXT, within about 35 minutes in the afternoon. Each condition matters. With the length test alone, 491 rows match. The rarity condition removes 319 of them: 193 reputation lookups from 30 workstations under a security vendor's domain, and 126 tenant-identifier lookups under a parent queried by 31 hosts, 96 of them from one server. The volume condition removes the last 12: one workstation's long, random-looking image names under a photo-sharing domain.

### Sigma rule

Sigma's standard modifiers cannot split a name into label and parent, and a single-event rule cannot count. The rule below selects the candidate rows (a first label of 30 characters or more); the rarity and the per-pair count stay in the SIEM query. The `logsource` values are the course's own, and the rule has not been converted.

```yaml
title: DNS query with a long first label
id: 5f0c2a8e-91d4-4b7a-8e36-2c4d7f1a9b05
status: experimental
description: DE 101 S07 worked detection, candidate rows. A first label of 30 or more characters. The per-host count under one parent and the rarity of the parent are not expressible here and are applied in the SIEM.
logsource:
    category: dns
    product: gmb-course
detection:
    long_label:
        query_name|re: '^[^.]{30,}\.'
    condition: long_label
fields:
    - src_host
    - query_name
    - query_type
tags:
    - attack.command-and-control
    - attack.t1071.004
level: informational
```

### Why each constant

- **30 characters.** Long enough to pass ordinary host names, short enough to catch labels packed towards the 63-octet limit. A course constant for this sample; real tunnels can use shorter labels to hide.
- **50 long queries per host and parent.** Moving data needs many queries. Fifty is well above the handful a person's browsing produces, and below what a tunnel moving even a small file needs. Also a course constant.
- **Fewer than 3 hosts.** A legitimate service that encodes data in names is used by every host that runs it. Three is the course's line for this sample; a service installed on only one or two machines (a niche application) would still be a false positive.

### Blind spots

- **Slow or short tunnels** that stay under 50 long queries in the window, or use labels under 30 characters.
- **Tunnels through a shared parent**, such as a dynamic DNS provider many hosts use for other reasons.
- **Hosts that do not use the logged resolver.** The export comes from one test server; lookups answered by the bank's other three internal DNS servers are not in it.
- **Lookups that bypass the bank's resolvers**, for example sent over an encrypted channel to an outside resolver, which the internal resolver never sees.

### False positives

- A new security or cloud product, before it is installed on enough hosts to stop being rare.
- One machine running software that hashes local files into lookups.
- A developer testing a DNS-based tool.

## Knowledge check

1. A colleague measures the regularity of each host-destination pair by its mean gap and keeps pairs whose mean is between 5 and 60 minutes. What does this actually measure, and why will it miss the point of regularity?

Answer: The mean gap is the period divided by the number of connections, so it measures frequency again. Two pairs with the same mean can be perfectly steady or wildly uneven (gaps alternating between seconds and half an hour). Regularity needs a measure of spread, such as the gap range or the standard deviation of the gaps.

2. Why does the worked detection need the "fewer than 3 hosts" condition as well as the label length?

Answer: Legitimate services put encoded data in names too, such as file-hash lookups by a security product and tenant identifiers for a cloud service, so many long labels are benign. Those services are queried by many hosts, while a tunnel's parent domain is used by one or a few, so rarity separates them. Without it, every machine running such a product would look like a tunnel.

3. A proxy-based detection names a workstation and a destination. Why can the proxy log not tell you which program sent the requests, and where would you look?

Answer: The proxy records the client host, the address and perhaps the authenticated user, not the process behind the request. The program comes from an endpoint source on that host, such as EDR network telemetry or Sysmon network connection events, matched by time and destination.

## Key terms

- **Allow-list** — A list of approved values, such as destinations or programs, that a detection deliberately ignores; it is a constant with an owner, a stated assumption and a review date.
- **Beacon** — A compromised host's repeated, scheduled contact with its controller, made to collect instructions or return data.
- **Command and control (C2)** — The channel an attacker uses to send instructions to, and receive data from, systems they have compromised.
- **DNS query log** — A resolver's record of name lookups, one row per query, with the client that asked, the name, the record type and the answer.
- **DNS tunnelling** — Carrying data inside DNS queries and answers, usually by encoding it into the labels of names under a domain the attacker controls.
- **First label** — In this course, the part of a DNS name before its first dot.
- **Gap range** — The largest gap minus the smallest gap between consecutive connections of one host-destination pair; a simple measure of how regular the connections are.
- **Jitter** — A random variation added to each interval of a beacon, so that the gaps between check-ins are not identical.
- **Label** — One part of a DNS name between dots; RFC 1035 limits each label to 63 octets.
- **Median absolute deviation** — The middle value of the distances between each value and the median; a measure of spread that one outlier barely moves.
- **Parent domain** — In this course, the part of a DNS name after its first dot.
- **Scoping lead** — A fact outside a detection's result that a responder should check because it may widen the incident, such as a second host that contacted the same destination.
- **Silent failure** — A detection that stops working, because its data stopped arriving, a field changed or the logic broke, without raising any error, so it appears healthy while detecting nothing.
- **Web proxy log** — A proxy's record of web requests, one row per request, with the client, the user if authenticated, the destination, the path, the status and the bytes each way.

## Summary

- Proxy and DNS logs show which host talked to which destination, how often and how much; they do not show the program, and they are product-specific in their field names.
- Beaconing is frequent, regular and rare at the same time. Each property alone mostly finds ordinary software or ordinary habits, and automated benign traffic is often more regular than a beacon.
- DNS tunnelling shows as many long, different labels under one parent that few hosts use; length alone selects legitimate services that encode data in names.
- Uploads to rare destinations need a size threshold, an allow-list and rarity; slow exfiltration and popular services are their blind spots, and a broken field makes them silently blind.
- **Practical takeaway:** combine conditions so that each one removes a known kind of look-alike, write down the assumption behind every threshold, and treat a regular, rare pair as a lead to triage, not a verdict.

## References

- *Application Layer Protocol: Web Protocols* (T1071.001), MITRE ATT&CK v20.1: https://attack.mitre.org/techniques/T1071/001/
- *Detection of Web Protocol-Based C2 Over HTTP, HTTPS, or WebSockets* (DET0027), MITRE ATT&CK v20.1: https://attack.mitre.org/detectionstrategies/DET0027/
- *Application Layer Protocol: DNS* (T1071.004), MITRE ATT&CK v20.1: https://attack.mitre.org/techniques/T1071/004/
- *Behavioral Detection of DNS Tunneling and Application Layer Abuse* (DET0400), MITRE ATT&CK v20.1: https://attack.mitre.org/detectionstrategies/DET0400/
- *Detection Strategy for Exfiltration to Cloud Storage* (DET0570), MITRE ATT&CK v20.1: https://attack.mitre.org/detectionstrategies/DET0570/
- *Domain names - implementation and specification* (RFC 1035), 1987, IETF: https://www.rfc-editor.org/rfc/rfc1035.txt
- *streamstats* command, Splunk Enterprise 10.9 SPL Search Reference, Splunk: https://help.splunk.com/en/splunk-enterprise/search/spl-search-reference/10.9/search-commands/streamstats
- *Event order functions*, Splunk Enterprise 10.9 SPL Search Reference, Splunk: https://help.splunk.com/en/splunk-enterprise/search/spl-search-reference/10.9/statistical-and-charting-functions/event-order-functions
- *Aggregate functions*, Splunk Enterprise 10.9 SPL Search Reference, Splunk: https://help.splunk.com/en/splunk-enterprise/search/spl-search-reference/10.9/statistical-and-charting-functions/aggregate-functions

# S08-L03 — Measuring the quality of a detection

## Overview

"It's a noisy rule" is a feeling. "Two of its 40 alerts were worth having, and the other 38 took five hours" is a measurement, and only the second can win an argument about what to do next. This lesson shows how to count alerts fairly, turn the counts into precision, recall and cost, and say honestly how much each number can carry.

## Learning objectives

- **DE101-S08-O3** Measure quality: true and false positives, precision, recall, and what each costs the SOC

## 1. Decide how you will count

Session 01 defined **precision** as true positives divided by true positives plus false positives, and **recall** as true positives divided by true positives plus false negatives. The arithmetic is easy. The hard part is deciding which alert is which, and two people who count differently get different numbers from the same queue.

A **counting rule** is the written decision about what counts as a true positive and what does not when a detection is measured. Lesson S01-L05 said that a team must make this choice in advance and write it down, and promised that this session would make it standard practice. Here is the course's rule:

> Every alert is on one side of one line: **of concern** or **not of concern**. An alert is of concern when the activity was carried out by an intruder, or by anyone acting as one, including an authorised red team. Only alerts of concern count as true positives. Every other alert counts against the detection.

The side an alert is put on is its **measurement class**. It exists only for measuring. It is not a disposition, and it does not mean that an analyst did something wrong by closing the alert another way.

### Why the red team counts, and the administrator does not

Session 01 also defined the **benign true positive**: an alert where the logic correctly found the behaviour it describes, but the behaviour was authorised, such as a penetration test or a planned administrative action. That term is still right, and you should still use it. It answers a different question.

| | Triage asks | Measurement asks |
|---|---|---|
| Question | What happened here, and does anyone need to respond? | Is this detection finding what we built it to find, and at what price? |
| Red team action the detection targets | Benign true positive, or "authorised activity": nobody needs to respond | Counts as a true positive: it stands in for an intruder and proves the detection would see one |
| Administrator's planned work that matches | Benign true positive: nobody needs to respond | Counts against the detection: an analyst spent time, and there was nothing to find |

So one alert can carry the triage label "benign true positive" and still be counted as a true positive when the detection is measured. The disposition is not changed to pretend that an attack took place. It records authorised activity; the measurement class records that the detection did its job. Keep both facts, in two fields.

Many alert queues have only one field, the disposition. Then the class has to be worked out: from the label where the label settles it, and from a second source, such as the red team's log, where it does not. Write the class in your own working copy. Leave the authorised alert's disposition in the queue as it is.

The two examples inside Session 01's single term fall on different sides here, and that is the point of the line. A penetration tester does what an intruder would do. An administrator doing planned work does not, however similar the event looks.

### The other convention

Many teams count more strictly: only alerts that needed a response are true positives, so authorised tests do not count. Neither is wrong. They answer different questions, and the difference is easy to state. Under the strict convention, precision reads as "how often does this alert mean trouble?", and it is lower whenever the period included a test. For a detection that has met no real attack it is zero, however good the logic. Under the course's rule, precision reads as "how often does this alert show what it was built to show?"

Session 01's GMB-DET-031 shows both. It raised 212 alerts in 30 days: 4 from a penetration test and none from an attack. By this session's rule its precision is 4 ÷ 212, or 1.9 per cent. By the strict rule it is zero. Whichever you use, name it beside the number, and never compare a figure from one convention with a figure from the other.

One refinement. Tests that the detection team plans for its own detection are of concern under the rule, but a team could raise its precision simply by testing more often. So when the period includes your own planned tests, give the figures twice: with them, and with those alerts left out altogether.

## 2. Precision, volume and cost

### Precision

With the counting rule settled, precision is one division:

```text
precision = alerts of concern / all alerts
```

A worked line: a detection raises 40 alerts in 30 days and 2 are of concern. Precision is 2 ÷ 40 = 0.05, or 5.0 per cent. The remaining 38 are false positives for this purpose, whichever label the analysts used.

Count **alerts**, not events. One alert may gather ten events, and an analyst opens it once. Counting events measures how the detection groups its results, not how good it is.

### Volume

**Alert volume** is alerts divided by days: 40 ÷ 30 = 1.33 a day. Give it beside precision, because precision alone hides scale. Five per cent of 40 alerts is a mild nuisance. Five per cent of 4,000 is a room full of tired people.

### What each kind of alert costs

The cost of an alert is the time an analyst spends on it. If the queue records the minutes for each alert, add them up. If it does not, time a sample of 20 and multiply. Then set the total against what was found:

| | Detection A | Detection B |
|---|---|---|
| Alerts in 30 days | 40 | 400 |
| Of concern | 2 | 20 |
| Precision | 5.0% | 5.0% |
| Minutes for each alert | 8 | 3 |
| Analyst time | 40 × 8 = 320 minutes, 5.3 hours | 400 × 3 = 1,200 minutes, 20.0 hours |
| Time for each find | 5.3 ÷ 2 = 2.7 hours | 20.0 ÷ 20 = 1.0 hour |

The two have the same precision and are not alike. B takes nearly four times as many hours in total and finds each case for less than half the time. Which one to tune first depends on what is scarce: hours in the week, or finds. A table like this lets the SOC lead make that choice with numbers.

A false positive costs more than its minutes. Session 01 named the rest **alert fatigue**: after thirty harmless alerts, the thirty-first gets less attention. That cost cannot be read from a column. You can sometimes see its trace, though, in alerts closed very quickly, closed without a note, or closed with the same comment as the last twenty.

A false negative costs something of another kind. No analyst time is spent at all, and the price arrives later as a longer intrusion. Session 01 said that "Precision is cheap to improve, recall is expensive", because narrowing a detection is easy and often loses true positives silently. Measuring them is uneven too: precision can be worked out from the queue in an afternoon, and recall needs evidence from outside it.

## 3. Check the labels before you trust the count

Precision is only as good as the dispositions behind it. Dispositions are typed by busy people at the end of an investigation, for a different purpose, and nobody expected them to become statistics. Before you publish a number, compare them with a second source: the incident team's timeline, the change calendar, the red team's log, the owner of the system.

Two different things turn up, and only one matters.

**Labels that differ on the same side of the line.** One analyst closes a backup job as "false positive", another closes the same job as "benign true positive". Both are not of concern. Precision does not move. Agreeing on one label is good housekeeping, but it is not a correction to the measurement, and re-sorting a thousand alerts for tidiness is an afternoon nobody will get back.

**Alerts counted on the wrong side of the line.** The label put an alert of concern among the routine ones, or routine work among the attacks. Moving it changes the figure. If the alert was an authorised test, only its measurement class moves: "benign true positive" was the right disposition. If it was a real intruder's action, the disposition was wrong as well, and that matters more than the figure: the tool saw it and the process missed it. Each one deserves a sentence on why it happened. Was the context missing from the alert? Did it look like the twenty before it?

So report two sets of figures: **as recorded**, taking each class from the disposition and its note as they stand, and **as reviewed**, after moving the alerts found on the wrong side. The gap between the two is a finding about triage and record-keeping, not about the logic.

Duplicates need a rule as well. If a second alert is about the same activity as a first, put it on the same side as the first, and count it. It cost an analyst time too.

This search does the counting, once the reviewed side of the line is stored in a field. It adds up the alerts of concern and the minutes, then works out precision and hours. The index and field names are examples; use those of your own case system. Like the other searches in this session, it has not been run in Splunk for this course, so test it on a few alerts you have counted by hand:

```spl
index=soc_alerts detection_name="Administrative tool started by a user outside IT" earliest=-30d
| eval of_concern=if(reviewed_side="of concern", 1, 0)
| stats count as alerts sum(of_concern) as true_positives sum(minutes_to_triage) as minutes
| eval precision_pct=round(100*true_positives/alerts, 1)
| eval hours=round(minutes/60, 1)
```

## 4. Recall: what a few known cases can tell you

Precision asks about the alerts you have. Recall asks about the behaviour that happened, including the cases that raised no alert, and the alert queue cannot tell you about those. You need a list from somewhere else.

A **known instance** is an occurrence of the targeted behaviour that you know about from a source other than the detection itself: an incident timeline, a red team's log, a planned test, a complaint. A case that you know about only because the detection found it does not count: a list made of its own successes would always give 100 per cent. A **recall estimate** is the share of known instances that the detection caught:

```text
recall estimate = known instances that raised an alert / all known instances
```

Suppose a detection's known instances over a year are nine: seven actions from two exercises and two from incidents. It caught five. The estimate is 5 ÷ 9, or 55.6 per cent. Before that number goes into a report, ask what it can carry.

**It can say** that four real occurrences got past the detection. That is certain, and it is the most useful part. Each miss has a cause you can find.

**It can say** whether a change made things worse. Run the old and new versions against the same nine instances. If the new one catches four, something was lost.

**It cannot say** that the detection catches just over half of attacks. Nine instances are few. If one more had been caught, the figure would be 66.7 per cent; one fewer, 44.4. A single case moves it by eleven points.

**It cannot say** much about intruders you have not met. The list is not a fair sample. Red team actions come from one team with its own habits and favourite tools. Seven actions by the same people may be one method repeated. And incidents get on to the list because somebody noticed them, which leaves out exactly the ones nobody noticed. The true figure could be far lower.

So write a recall estimate in this form: both counts, where the instances came from, and the reason for each miss. "Five of nine known instances (55.6 per cent); seven from two red team exercises, two from incidents; the four misses are explained below" is honest. "Recall: 56%" is not, although it is the same number.

### The misses are worth more than the percentage

For each missed instance, find out why. There are two broad kinds:

- **A logic blind spot.** The event reached the SIEM and the logic did not select it, for example because the behaviour was carried out with another tool. The remedy is to change the logic, add a second detection, or write the blind spot down.
- **A data blind spot.** The event never arrived, for example because the system does not send that log. No change to the logic will help. The remedy is a logging change request, as in Session 03.

Mixing the two wastes effort. A team that widens its logic to catch an event it does not collect gains nothing but noise.

One practical consequence: tuning that removes noise does not improve recall. At best it leaves recall where it was. If somebody reports that recall rose after exclusions were added, they have changed the list, not the detection.

## Worked detection

This example measures a detection you already know from Sessions 04 and 05, over its two-week trial.

### Requirement

Notice an administrative tool started by a user outside IT, because it suggests a misused account. Gulf Meridian Bank released the detection to a monitored trial from 23 December 2026 to 5 January 2027 (14 days) under the plan in Lesson S05-L05. The plan expected zero to two alerts a week, allowed at most five in the two weeks, and asked for one production run of the positive test.

### Data source and fields

Sysmon event 1 (process creation) from the head office workstation group and the servers in scope: `Image`, `User`, `host` and the time. For the measurement: the trial's alert list, with each alert's disposition, checked against the SOC's test record and the account owners.

### Logic

The search is unchanged from Lesson S04-L02. It finds starts of the three tools, removes accounts that follow the bank's IT naming conventions, and groups what is left by host and user:

```spl
index=de101 sourcetype=de101:sysmon windows_event_code=1 (Image="*\\mstsc.exe" OR Image="*\\mmc.exe" OR Image="*\\ServerManager.exe")
| eval user=lower(User)
| where NOT (like(user, "gmb_it.support%") OR like(user, "gmb_adm-%"))
| stats count min(_time) as first_seen max(_time) as last_seen values(Image) as tools by host user
```

The trial raised five alerts:

| Day | What was started | Disposition recorded | Reviewed: measurement class |
|---|---|---|---|
| 2 | A treasury dealer opened Remote Desktop to GMB-RDS01, a server treasury staff use | Benign true positive | Not of concern |
| 6 | An operations analyst who looks after a print queue opened the print management console | False positive | Not of concern |
| 8 | A second treasury dealer's account opened Remote Desktop to GMB-SQL01, a database server | Benign true positive | **Of concern**: the account was being misused |
| 9 | A third treasury dealer opened Remote Desktop to GMB-RDS01 | Benign true positive | Not of concern |
| 13 | The SOC's test account opened Remote Desktop to GMB-FS01 | Benign true positive, with the note "planned SOC test" | Of concern: the planned positive test |

"As recorded" needs a little care here. Four of the alerts have the same disposition, and only day 13 has a note that says it was a planned test. So the record as it stands puts one alert, day 13, on the side of concern. The measures follow by hand:

| Measure | As recorded | As reviewed |
|---|---|---|
| Alerts | 5 | 5 |
| True positives | 1 | 2 |
| Precision | 1 ÷ 5 = 20.0% | 2 ÷ 5 = 40.0% |
| Alerts a day | 5 ÷ 14 = 0.36 | 0.36 |

Day 8 is the reason for reviewing. It was closed with the same label as the two dealers beside it, because it looked like them. The difference was the server. Its disposition was wrong and has to be corrected in the queue. Day 13 keeps its disposition: the activity was authorised, and the alert still counts as a true positive of the detection.

Leave the SOC's own planned test out of the count altogether and one alert in four is of concern, 25.0 per cent. Under the strict convention, where the test stays in the count but is not a true positive, it is one in five, 20.0 per cent. The whole spread from 20 to 40 comes from a single alert. With five alerts, each one moves precision by about 20 points, so neither figure is worth quoting to one decimal in a report. What the trial supports is a sentence: "Five alerts in two weeks; one was a real misuse of an account, one was our own test, and three were staff using tools their jobs need."

Against the plan, the volume criterion was met: five alerts, never more than one in a day, so nothing triggered a rollback. The planned test fired. The plan also asked that every false positive be fixed or documented, which Lesson S08-L04 takes up, and that data health and search cost be checked, for which this example gives no figures.

### Sigma rule

The rule is the one released in the repository as `admin_tool_outside_it.yml`. Measurement does not change it:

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

- **14 days.** The bank's default trial length. It assumes no monthly activity affects this detection. It is too short to measure precision closely when alerts are this rare, and the review should say so.
- **The measurement class.** It assumes the reviewer asked someone who knows: the account owner, or the test record. A class taken from the alert alone repeats the mistake of day 8.
- **The three tools and two naming conventions.** As in Lesson S04-L02: they assume the standard desktop build and the joiner process.

### Blind spots

- **Everything the logic misses is missing from the count.** A renamed copy of a tool, or an intruder using an IT account, raised no alert and appears in no figure above.
- **Recall is unknown.** The trial has one known instance, the team's own test. The misuse on day 8 is known only because the detection found it, so it is not a known instance and cannot count in a recall estimate. One instance is not an estimate.
- **Fourteen days in one season.** Year-end leave may have lowered normal use of the tools. A second measurement after 30 ordinary days would show it.

### False positives

- Treasury staff opening the remote desktop server their work uses, two alerts of the five.
- A business user who legitimately looks after one printer queue or certificate, one alert.
- As in Session 04, new IT staff whose accounts do not follow the naming conventions; none appeared in the trial.

## 5. Report the measurement

A measurement is finished when somebody can act on it. For each detection, one short block is enough: the period; the counting rule; alerts and alerts a day; of concern, as recorded and as reviewed; precision; analyst hours; the recall estimate with both counts and its sources; the misses and their kinds; and one sentence saying what you recommend.

Three rules keep the block honest:

- **Give counts with every percentage.** "40 per cent (2 of 5)" warns the reader by itself.
- **Compare like with like.** The same detection over the same period under the same counting rule. A quieter month is not an improvement.
- **Do not chase a target.** If a team is told to reach 80 per cent precision, the quickest way is to exclude everything doubtful, and nobody will count what was lost. Ask for the figure and the list of true positives kept, together.

The measurement also decides what may be claimed. Gulf Meridian Bank has run GMB-DET-045, "Scheduled task tool used", since April 2026. You will not find it among the existing detections in Session 02's asset profile, because that column lists only detections the bank counts as coverage, and this one was thought too noisy to count. Nobody had measured it. An opinion took a detection off the coverage map with no number behind it. This session's lab supplies the number.

There is no precision that every detection should reach. A detection for a rare and disastrous event can be worth keeping at 2 per cent, if it raises three alerts a month. A detection for something common and mild may not be worth it at 50. The measure tells you the price. The requirement from Session 02 tells you what you are willing to pay.

## Knowledge check

1. In 30 days a detection raised 50 alerts: 2 came from an intruder, 3 from an authorised red team doing what the detection targets, and 45 from administrators' planned work. What is its precision under this lesson's counting rule, and under the strict convention?

Answer: Under this lesson's rule the red team's actions stand in for an intruder, so 2 + 3 = 5 alerts are of concern: 5 ÷ 50 = 10.0 per cent. Under the strict convention only the intruder's 2 count: 2 ÷ 50 = 4.0 per cent. The 45 administrators' alerts count against the detection in both. Name the convention beside the figure.

2. Two analysts disagree about the label for a scheduled report that keeps matching a detection: one uses "false positive", the other "benign true positive". Does settling the argument change the detection's measured precision?

Answer: No. Both labels put the alert on the same side of the line: the organisation's own work, not of concern. Agreeing on one label makes the records tidier, but the number of alerts of concern and the number of alerts stay the same.

3. A detection has a precision of 5 per cent. Is that enough to say it should be tuned or retired first?

Answer: No. Look at the volume, the minutes for each alert and what a find is worth. One find in twenty from a detection that raises a handful of alerts a month may be cheap for what it protects, while a detection with better precision and a hundred times the volume may be costing the SOC a full-time analyst.

## Key terms

- **Alert volume** — The number of alerts a detection raises in a period, usually given as alerts a day.
- **Benign true positive** — An alert where the logic correctly found the behaviour it describes, but the behaviour was authorised, such as a penetration test or a planned administrative action.
- **Counting rule** — The written decision, made before measuring, about which alerts count as true positives and which count against the detection.
- **Known instance** — An occurrence of the targeted behaviour that is known from a source other than the detection itself, such as an incident timeline or a red team's log.
- **Measurement class** — The side of the line an alert is put on when a detection is measured, of concern or not of concern; it is kept apart from the disposition the analyst recorded.
- **Of concern** — In this course's counting rule, an alert on activity carried out by an intruder or by anyone acting as one, including an authorised red team; every other alert is not of concern.
- **Precision** — The proportion of a detection's alerts that are true positives: true positives divided by true positives plus false positives.
- **Recall** — The proportion of real occurrences of the targeted behaviour that a detection catches: true positives divided by true positives plus false negatives.
- **Recall estimate** — The share of known instances that raised an alert, always given with both counts and the source of the instances.

## Summary

- Write the counting rule first. In this course an alert is of concern if an intruder, or an authorised team acting as one, did it; everything else counts against the detection.
- "Benign true positive" remains the right triage label for authorised activity. Measuring asks a different question, so both facts are kept.
- Give precision with volume and analyst time. Two detections with the same precision can cost very different amounts for each find.
- Compare the record with a second source and move only the alerts on the wrong side of the line. Authorised tests keep their disposition; only their measurement class says "of concern". A recall estimate from a few known instances shows real misses, not the share of attacks you would catch.
- **Practical takeaway:** measure one detection this week and write the result as counts first, percentages second, with the counting rule on the first line.

## References

- *Remote Services: Remote Desktop Protocol (T1021.001)*, ATT&CK v20.1, MITRE: https://attack.mitre.org/techniques/T1021/001/
- *Aggregate functions*, Splunk Enterprise 10.9 SPL Search Reference, Splunk: https://help.splunk.com/en/splunk-enterprise/search/spl-search-reference/10.9/statistical-and-charting-functions/aggregate-functions
- *Mathematical functions*, Splunk Enterprise 10.9 SPL Search Reference, Splunk: https://help.splunk.com/en/splunk-enterprise/search/spl-search-reference/10.9/evaluation-functions/mathematical-functions
- *Sigma rules specification*, v2.1.0 (2025), SigmaHQ: https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-rules-specification.md

# S09-L03 — Statistical baselines and thresholds

## Overview

"Unusual" only means something when you can say unusual compared with what. This lesson builds that comparison step by step: whose history to compare with, how to describe it with two numbers, and how to choose the line above which you want to be told. It uses arithmetic you can do in a spreadsheet, and it shows how small choices in that arithmetic change who gets flagged.

## Learning objectives

- **DE101-S09-O3** Build a statistical baseline (per user, per host, per peer group) and choose a threshold with evidence

## 1. Compared with what?

Lesson S07-L03 built a detection for mass download with one fixed threshold: 300 files in an hour, for every account. The lesson admitted that the number was assumed and not measured. The trouble is not only that 300 may be the wrong number. The trouble is that no single number is right for everybody.

An auditor's job may be to read hundreds of files a day. An operations analyst may open a dozen. A threshold high enough to leave the auditor alone cannot see the analyst's account copying ten times its usual amount. A threshold low enough to see that will report the auditor every working day.

A **statistical baseline** replaces the single number with a description of what is normal, worked out from history, and compares each new value with it. The first decision is whose history to use:

| Compare with | Question | Good when | Weak when |
|---|---|---|---|
| Everybody (one fixed threshold) | Is this a lot for anyone? | Some amounts are wrong for every account | People's jobs differ, which is almost always |
| The same user or host | Is this a lot for this one? | The entity has a stable routine and enough history | It is new, or its work comes in bursts |
| A **peer group**: similar users or hosts | Is this a lot for those who do this job? | New entities, and entities with little history | The group mixes different jobs |

The same table applies to hosts. A backup server may move terabytes every night, and a workstation that does the same is a serious finding. "Per host" suits servers that do the same work every day. Peer groups suit workstations that are built alike and used alike.

These comparisons are not rivals. Many good detections use two: far above the user's own normal, **and** at least some amount that matters.

## 2. Describing normal with two numbers

A baseline usually needs two numbers. One says where the middle is. The other says how far values normally move away from the middle. Without the second, you cannot tell whether a day at twice the normal amount is strange or happens every week.

### Mean and standard deviation

The familiar pair is the **mean** (the average) and the **standard deviation**, which measures how widely the values spread around the mean. A common rule is to flag a value more than three standard deviations above the mean. The number of standard deviations a value lies from the mean is its **z-score**.

This pair has a weakness that matters in security: one extreme value moves both numbers. Take eight ordinary days of file downloads for one user, and a ninth that was not ordinary:

`10, 12, 11, 13, 12, 14, 11, 12, 90`

| Baseline | Mean | Standard deviation | Mean + 3 standard deviations |
|---|---|---|---|
| The eight ordinary days | 11.9 | 1.2 | 15.6 |
| All nine days | 20.6 | 26.1 | 98.8 |

One strange day in the history has raised the limit from about 16 to about 99. The next day of 90 downloads will not be flagged. An attacker who was active while you measured "normal" has taught your detection to accept them.

There is a second trap. If the day you are testing is included in its own baseline, it can hide itself. NIST's *e-Handbook of Statistical Methods* warns that z-scores "can be misleading (particularly for small sample sizes)", because the largest possible z-score in a sample of n values is (n − 1) ÷ √n. For ten values that is 9 ÷ 3.16 = 2.85. So with ten days of history that include today, a rule of "more than 3 standard deviations" can never fire, whatever happens today. **Always keep the day you are testing out of its own baseline.**

### Median and median absolute deviation

The **median** is the middle value when the values are put in order. The **median absolute deviation (MAD)**, which you met in Lesson S07-L01, is the middle value of the distances from the median. For the nine days above:

1. In order: 10, 11, 11, 12, **12**, 12, 13, 14, 90. The median is 12.
2. Distances from 12: 2, 0, 1, 1, 0, 2, 1, 0, 78.
3. In order: 0, 0, 0, 1, **1**, 1, 2, 2, 78. The MAD is 1.

Leave out the strange day and the median is still 12 and the MAD still 1. It has not moved either number. NIST makes the same point about the two measures of spread: "Extreme values in the tails can distort the standard deviation. However, these extreme values do not distort the median absolute deviation".

A limit is then written as the median plus some multiple of the MAD. How many is a decision, and section 3 covers it.

### Which to use

If your values are roughly symmetrical and clean, the mean and standard deviation work and people know them. Security counts are often neither. They cannot go below zero, many days are quiet, and a few are very busy. NIST's handbook warns that an apparent outlier "may in fact be due to the non-normality of the data", so the shape of the data should be checked first. If you will not check the shape for thousands of users, the median and MAD are the safer default.

### The floor

The MAD has a weakness of its own. A very steady user may have a MAD of 0. Then any limit built from it sits exactly on the median, and a day with one or two extra downloads is flagged. A MAD of 1 helps only a little: at 6 × MAD, the limit is 6 files above the median. The cure is a **floor**: a smallest value that the spread is allowed to take. A floor says "I do not care about differences this small, however unusual they are". Write it down as a constant, with its reason.

## 3. Choosing the threshold with evidence

A threshold for a baseline has the same duty as any other constant: a stated assumption, evidence and a review date. Here is a method that needs only a spreadsheet.

1. **Fix the question first.** What amount of the behaviour would hurt? If losing 20 files does not matter, do not build a detection that finds 20 files.
2. **Split the history.** Use older days as the baseline and newer days as a test.
3. **Try several values** and count how many entity-days each would flag. Look for a wide range of values that all give the same answer. A result that changes with every small step is fragile.
4. **Look at the rows** just above and just below the line. Are the ones below harmless? Are the ones above worth somebody's time?
5. **Turn the count into work.** Multiply the share of flagged days by the real number of entities, and by the minutes that one alert takes.
6. **Add a known bad case**, from a test or a past incident, and check that it is flagged.
7. **Check again on days you did not use to choose.** A value picked because it looked good on one week must prove itself on another.

Step 5 stops many bad ideas. A rule that flags 2 per cent of user-days sounds careful. With 3,000 users and five working days there are 15,000 user-days a week, and 2 per cent of them is 300 alerts.

### Percentiles

Another way to set a line is a **percentile**: the value below which a given percentage of the history falls. "Above this user's 99th percentile" is easy to explain. It has two limits. With nine days of history there is no meaningful 99th percentile. And by its definition, about one day in a hundred is above it even when nothing is wrong, so it produces a steady stream of alerts from innocent people.

Tools can also calculate the same statistic differently. For an even number of values, Splunk's documentation says its `median` is by default "approximated to the higher of the two values", while Microsoft's page for Excel's `MEDIAN` says it averages the two middle numbers. If you compare a spreadsheet with a search, use an odd number of baseline days, or expect small differences. The same page calls `median` "by its nature, nondeterministic", which means that repeated runs over the same data can differ slightly, and offers `exactperc50()` when you need an exact value at a higher cost.

## 4. How baselines go wrong

| Problem | What happens | What helps |
|---|---|---|
| **The history contains the attack** | The attacker's activity becomes normal | Median and MAD; review the history for known incidents; compare with peers as well |
| **Slow growth** | An intruder takes a little more each day, and a baseline that moves with them never objects | A fixed upper limit beside the moving one; compare this month with an earlier one |
| **Seasonality** | Month end, year end or school holidays look like attacks | Compare like with like: this Monday with other Mondays, this month end with earlier ones |
| **Too little history** | New employees and new servers have no normal | A peer group until there are enough days; say how many days are enough |
| **Quiet entities** | Any activity at all is far above a normal of nothing | A floor, and a minimum amount |
| **Missing days** | A user with no events has no row, so the history silently leaves out the zeros | Decide whether a day off counts as zero or is left out, and do it the same way every time |
| **A source that stopped** | Everything looks normal because nothing arrives | A data health check on the source |
| **A changed job** | Somebody moves to a new team and is flagged every day | Move them to the new peer group; let old days leave the baseline |

A word about fairness. Per-user baselines watch individual people. Be clear about what you collect and why, involve whoever is responsible for privacy in your organisation, and remember that a flag means "different", never "guilty". NIST's handbook says outliers "may be due to random variation or may indicate something scientifically interesting". Both halves of that sentence belong in your runbook.

## Worked detection

### Requirement

Notice an account that downloads far more files from SharePoint or OneDrive in a day than it normally does. This is T1530 Data from Cloud Storage (Collection), the same behaviour as the mass download detection in Lesson S07-L03, with a baseline in place of the fixed threshold.

### Data source and fields

`gmb9-daily-downloads`: one row per user per working day, with the number of files downloaded, counted from Gulf Meridian Bank's Microsoft 365 audit log. It covers 30 users in four departments over 14 working days, 5 to 22 January 2027: 420 rows. Fields used: `event_id`, `day`, `user`, `department`, `downloads`.

### Logic

- **Baseline days:** the nine working days from 5 to 15 January 2027.
- **Tested days:** the five working days from 18 to 22 January 2027. No tested day is in any baseline.
- For each user: the median of the nine baseline values, and the MAD of the same nine values. If the MAD is below 3, use 3.
- Flag a tested day when `downloads` is **greater than** the median plus 6 × MAD.

```spl
index=de101 sourcetype=de101:downloads
| eval period=if(day<"2027-01-18", "baseline", "tested")
| eval base_value=if(period="baseline", downloads, null())
| eventstats median(base_value) as med by user
| eval deviation=if(period="baseline", abs(downloads-med), null())
| eventstats median(deviation) as mad by user
| eval mad=max(mad, 3), limit=med+6*mad
| where period="tested" AND downloads>limit
| eval severity="medium", mitre_technique="T1530"
| table event_id day user department downloads med mad limit severity mitre_technique
```

`eventstats` works out a statistic for a group and writes it onto every event of the group, including events that did not contribute to the calculation. That is what lets the baseline's median reach the tested days. In production this search would not read weeks of raw audit events every day. A daily summary (Lesson S07-L04) would hold one count per user, and the detection would read the summary.

Applied to the course file (worked out from the CSV with a script, not run in Splunk), the logic tests 150 user-days and flags **one**: `GMB9-DLD-000359`, an operations analyst who downloaded 164 files on Wednesday 20 January. In the nine baseline days the same account downloaded between 12 and 15 files a day. Its median is 13. Its own MAD is 0, so the floor of 3 applies, and its limit is 13 + 6 × 3 = 31.

Now compare that with other designs on the same data. The first design has no baseline period, so it is counted over all 14 days; the others are counted over the five tested days.

| Design | Rows flagged | What they are |
|---|---|---|
| Fixed threshold, 200 or more a day | 14 | One internal auditor, on every one of the 14 days in the file. The analyst is missed |
| Each user's median + 6 × MAD, floor 3 | 1 | The analyst's day |
| The same, without the floor | 12 | Five users. The analyst is flagged on all five days, four of them for 15 or 16 files |
| Each user's mean + 3 standard deviations | 5 | The analyst on four of the five days, and a very steady user on a day with 21 files |
| One baseline per department, median + 6 × MAD, floor 3 | 6 | The analyst's day, and the same auditor on all five tested days |

Every row of that table is a lesson. The fixed threshold watches the wrong person for three weeks. The missing floor and the standard deviation both punish people for being regular. The department baseline finds the analyst, because 164 is far above the Operations limit of 47. But it also flags the auditor, whose normal of about 283 files a day is unlike the rest of Internal audit: that department's limit is 153.5. A department is not always a peer group.

The rule from Session 07 would have been silent about the analyst: 164 files in a whole day cannot be 300 in one hour.

What does the flag mean? The account downloaded more than twelve times its normal amount. The file does not say why. The analyst may have been given a migration task, or someone else may be using the account.

### Sigma rule

Sigma's correlation rules compare a count or another aggregate with a fixed number. The specification (v2.1.0) describes no condition that compares a value with the same user's own history, so this lesson gives no Sigma rule for the detection. The nearest one is the `event_count` rule of Lesson S07-L03, with its fixed threshold. Document a baseline detection in the query language of the tool that runs it, and record its constants beside it, as Session 05 taught.

### Why each constant

- **6 × MAD.** Chosen by trying several values on the tested days. A multiple of 3 flags four user-days, 4 flags two, and each of 5, 6, 8, 10, 20, 40 and 50 flags only the analyst's day. The answer does not depend on a fine choice, which is good evidence for these five days and weak evidence for the bank as a whole.
- **The floor of 3.** Without it, five users are flagged on twelve days, eleven of them for only 2 to 13 files above their median. With it, nobody is flagged for fewer than 19 files above their median.
- **Nine baseline days.** All the working days the sample has before the tested week. It is short: it contains no month end. An odd number, so that a spreadsheet and Splunk should agree on the median; use `exactperc50()` if they must agree exactly.
- **Greater than, not equal.** A day exactly on the limit is not flagged.

### Blind spots

- An account taken over before 5 January, whose copying is already in the baseline.
- Slow collection that stays under the limit: this analyst's account could lose files every day, up to a total of 31 downloads a day, without a flag.
- A user with a large normal amount. The auditor's limit is 349, so 60 extra files a day would not be seen.
- New accounts, which do not have nine days of history.
- Files read in the browser and never downloaded.

### False positives

- A person given a one-off task, such as moving a department's files to a new site.
- A return from leave, with a backlog of files to read.
- A new synchronisation client that downloads a whole library when it first starts.

## Knowledge check

1. A colleague's rule compares today's count with the mean and standard deviation of the last ten days, **including today**, and alerts above three standard deviations. It has been silent since the day it was released. Explain why, with the arithmetic.

Answer: With ten values the largest possible z-score is (10 − 1) ÷ √10 = 2.85, because today's own value raises both the mean and the spread. The rule can never reach 3. Leave today out of the baseline, or use the median and MAD.

2. A user's nine baseline values are 5, 5, 5, 5, 5, 5, 6, 5, 5. What are the median and the MAD, and what would the rule "median + 6 × MAD" do without a floor?

Answer: The median is 5 and the MAD is 0, so the limit is 5 and a day with 6 files is flagged. The floor stops that by refusing to treat very small differences as interesting.

3. Your organisation wants baselines for 400 seasonal staff who start next week and stay for two months. What do you use in the first weeks, and what do you check about it?

Answer: A peer group of people who do the same job, because the new staff have no history. Check that the group really does one kind of work: a group that mixes roles has a spread so wide that it hides everyone, or a middle that fits nobody.

## Key terms

- **Baseline period** — The stretch of history a detection uses to decide what is normal or already seen, whether for a first-seen or rare-value search or for a statistical baseline.
- **Floor** — A smallest value that a baseline's spread is allowed to take, so that a very steady entity is not flagged for tiny differences.
- **Mean** — The average: the sum of the values divided by how many there are.
- **Median** — The middle value when the values are put in order.
- **Median absolute deviation** — The middle value of the distances between each value and the median; a measure of spread that one outlier barely moves.
- **Outlier** — A value that lies far away from the other values in the same set.
- **Peer group** — A set of users or hosts that do similar work, used as each other's baseline.
- **Percentile** — The value below which a given percentage of the values in a set falls.
- **Seasonality** — A pattern that repeats with the calendar, such as a busy month end, and that a baseline must allow for.
- **Standard deviation** — A measure of how widely values spread around their mean.
- **Statistical baseline** — A description of normal behaviour worked out from history, usually a middle value and a spread, against which new values are compared.
- **Z-score** — The number of standard deviations by which a value lies above or below the mean.

## Summary

- Decide first whom to compare with: everybody, the entity's own past, or its peers. Each choice flags different people.
- A baseline needs a middle and a spread. The median and MAD resist the extreme values that the mean and standard deviation absorb.
- Keep the tested day out of its own baseline, and give the spread a floor.
- Choose the multiple by trying several values on days outside the baseline, then turn the result into alerts a week and minutes of work.
- **Practical takeaway:** show your threshold beside at least two other designs on the same data. The comparison is the evidence.

## References

- *Detection of Outliers* (section 1.3.5.17), NIST/SEMATECH e-Handbook of Statistical Methods, NIST: https://www.itl.nist.gov/div898/handbook/eda/section3/eda35h.htm
- *Measures of Scale* (section 1.3.5.6), NIST/SEMATECH e-Handbook of Statistical Methods, NIST: https://www.itl.nist.gov/div898/handbook/eda/section3/eda356.htm
- *Aggregate functions*, Splunk Enterprise 10.9 SPL Search Reference, Splunk: https://help.splunk.com/en/splunk-enterprise/search/spl-search-reference/10.9/statistical-and-charting-functions/aggregate-functions
- *eventstats* command, Splunk Enterprise 10.9 SPL Search Reference, Splunk: https://help.splunk.com/en/splunk-enterprise/search/spl-search-reference/10.9/search-commands/eventstats
- *MEDIAN function*, Microsoft Support, Microsoft: https://support.microsoft.com/en-us/excel/functions/median-function
- *Sigma correlation rules specification*, v2.1.0 (2025), SigmaHQ: https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-correlation-rules-specification.md
- *Data from Cloud Storage* (T1530), MITRE ATT&CK v20.1: https://attack.mitre.org/techniques/T1530/

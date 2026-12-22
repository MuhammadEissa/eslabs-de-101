# S08-L05 — Keeping detections working

## Overview

A detection that was tested, measured and tuned in December starts to age on the first of January. Servers are rebuilt, products upgraded, fields renamed, and nobody tells the detection. This lesson sets up three defences: health checks that notice when a detection's data goes quiet, regression tests that notice when a change breaks what used to work, and a watch for the slow drift of data sources that neither would notice alone.

## Learning objectives

- **DE101-S08-O5** Keep detections working: health checks for silent failure, regression tests, data source drift

## 1. How detections die quietly

A **silent failure** is a detection that stops working, because its data stopped arriving, a field changed or the logic broke, without raising any error, so it appears healthy while detecting nothing. Earlier sessions met several. Here they are along the detection chain of Lesson S08-L01, with what would have noticed each:

| Where it broke | Example | What notices it |
|---|---|---|
| The system stops writing or sending | A server is rebuilt without its logging agent | A check of expected hosts against reporting hosts |
| The source stops altogether | A certificate on the forwarder expires | A volume check on the source |
| Events come late | A batch job on the sender is slowed down | A latency check |
| A field empties or changes | A product upgrade changes the log's layout | A fill-rate check, and a check of the field's values |
| The search stops running | The schedule is overloaded, or its owner's account is disabled | A check on the search's own runs |
| The logic is changed | An exclusion is widened in a hurry | Regression tests, and review |
| The behaviour moves | Attackers use a newer tool | Repeated tests with new variants, and threat intelligence |

Notice that no single defence covers the table. The first five rows are pipeline faults, and need checks on live data. The sixth is a rule fault, and needs tests on sample events. The last is neither. Nothing is broken, but the world has changed.

Notice too what is missing: "the detection's alert count dropped to zero". A falling alert count is worth looking at, and for a detection that normally fires every day it is a useful alarm. For most good detections, silence is normal, so the count cannot tell you anything. Check the ingredients instead.

## 2. Health checks on the data

A **data health check** is a scheduled check that alerts when a data source a detection depends on stops arriving, falls well below its normal volume, or stops populating a field the logic uses. Session 03 taught the five data quality checks as an audit you do once. Here they become searches that run every day.

### Compare with a list of what should be there

The most common mistake in a health check is to ask the data about itself. A search that counts events by host lists the hosts that sent something. A host that sent nothing is not in the result with a zero; it is simply absent, and nobody misses a row that was never there.

The remedy is to bring your own list. Splunk's `append` command "Appends the results of a subsearch to the current results", and its `inputlookup` page says the command "can be first command in a search or in a subsearch". The search below is written on those two statements. It is meant to do four things: count a day of Sysmon events by host; append one row, with a count of zero, for every host in a lookup table of hosts that *should* report; add the rows for each host together; and keep the hosts whose total is still zero. The lookup name is an example; the table has one column, `host`, in lower case:

```spl
index=gmb_sysmon earliest=-24h
| eval host=lower(host)
| stats count as events by host
| append
    [| inputlookup expected_sysmon_hosts.csv
    | eval events=0
    | fields host events]
| stats sum(events) as events by host
| where events=0
```

This search has not been run in Splunk for this course. Test it first with a lookup of three hosts: two that are sending and one invented name. Only the invented name should come out. Splunk also limits how many rows a subsearch returns and how long it runs, so check both limits on the `append` page if your list is long.

Any host that comes out is a question to answer. The list that goes in is the real work. It must come from an authoritative source, such as the asset table that Session 04 introduced, and it must be kept current. A decommissioned server left on the list raises a false alarm every day, until somebody mutes the check, and then it protects nothing. A new server missing from the list is worse: it is never checked at all.

Set a threshold you can defend. Workstations are switched off at weekends and during leave, so "every workstation, every day" will fail constantly. A server that is silent for a day deserves a ticket. For the bank's trial, Session 05 chose 95 per cent of hosts in scope each day, and said openly that the figure was a choice. When a share is used, always look at *which* hosts make up the rest. Five per cent scattered at random is staff on leave. Five per cent that is the whole of one department is a fault.

### Compare volume with the same source's normal

A whole-source check compares today with an ordinary day. Compare like with like: this Tuesday with recent Tuesdays, or one hour with the same hour last week. Alert when the volume falls by more than half; that is the threshold the bank already uses for its EDR events, site by site. Look at falls first, but do not ignore rises. A source that doubles overnight may have been duplicated, and duplicated events break any detection that counts.

Check separately for each part that can fail separately. A total hides a missing site: if the smaller of two offices sends 15 per cent of the events and stops, the total falls by 15 per cent and a "half" threshold never fires.

### Check the fields the logic reads

A source can arrive in full and still be useless. For each important field a detection reads, check two things every day:

- **The fill rate**, the share of events with a value in the field. Session 03 gave the search.
- **The values themselves.** A field can be full and wrong: the same value in every event, or a new spelling the logic does not know. The proxy field at the bank held zero from 14 October 2026 until the parser was corrected in January 2027. It would have passed a fill-rate check at 100 per cent the whole time. A count of distinct values would have dropped to one at the start.

This search is written to measure both for one field, day by day over two weeks, so that a change would show as a step on a date. It has not been run in Splunk for this course either:

```spl
index=gmb_proxy earliest=-14d
| bin _time span=1d
| eval has_value=if(isnotnull(bytes_out), 1, 0)
| stats count as events sum(has_value) as filled dc(bytes_out) as distinct_values by _time
| eval fill_pct=round(100*filled/events, 1)
```

Not every detection needs every check. Write in the detection's ADS document which sources and which fields it depends on, then build one check for each source and field, shared by all the detections that use it. Forty detections on one log need one health check, not forty.

## 3. Health checks on the detection itself

The data may be perfect and the search may still not run.

Splunk's documentation is frank about one way this happens. Scheduled reports use *real-time scheduling* by default, and in that mode, "If a scheduled report cannot run on its schedule for some reason, it skips that run and moves on to the next scheduled run." That is the Reporting Manual for version 10.9, which gives as reasons other reports that are slow to finish, or too many set to run at the same time. The same section describes an alternative, *continuous scheduling*, in which "each scheduled run or a report is eventually performed", later if necessary.

Think about what a skipped run means for a detection that runs every 15 minutes over the last 15 minutes. The 15 minutes that the skipped run would have covered are never searched. No error reaches the analyst. An event in that gap is in the SIEM, matches the logic and raises nothing. There are two defences:

- **Overlap the range.** Let each run look further back than the interval, and suppress repeats, as Session 04 described. One skipped run is then covered by the next.
- **Watch the runs.** Check every day that each detection ran as often as its schedule says it should. How you find that out depends on your SIEM and its version; look for its record of scheduled searches, and confirm how it marks a skipped or failed run before you rely on it.

Other causes are more ordinary: somebody disabled the search during an incident and forgot, the account that owns it was closed, or the alert action points to a queue that was renamed. Once a month, compare three lists: the rules in the repository, the searches enabled in the SIEM, and the queues that receive their alerts. Every difference is a finding.

### A heartbeat through the whole chain

The strongest check is a small end-to-end test that runs itself. A **heartbeat test** is a harmless, recognisable action, repeated on a schedule, for which an alert must appear. If the alert is missing, something in the chain has broken, and you know within one interval.

For example, a scheduled job on a test machine performs a marked action every morning. A detection built for it, on the same source, raises a low-severity alert. A second check raises a ticket if that alert has *not* appeared by nine o'clock. Three rules make it work: the marker must be unmistakable, nobody should have to close the alert by hand, and the check for its absence must run somewhere that does not depend on the thing it is checking.

A heartbeat proves the chain for one machine, one source and one simple rule. It does not prove that your other detections on that source are right. It is a smoke alarm in the corridor, not in every room.

## 4. Regression tests: what worked must still work

A **regression** is a fault that a change introduces into something that used to work. A **regression test** repeats a test that passed before, after something has changed, to confirm that it still passes. No new kind of test is needed. What makes it a regression test is when you run it, and that you keep it for ever.

### Build the set from experience

Each rule's sample events, begun in Session 05, grow into a regression set. Three moments add to it:

1. **When a true positive is confirmed**, in production or in an exercise, its event becomes a positive sample. No later change may lose it.
2. **When something is missed and the logic is fixed**, the missed event becomes a positive sample. Otherwise the next person to simplify the rule will bring the miss back, and nothing will object.
3. **When an exclusion is added**, two samples go in: the excluded activity (no alert), and the same activity with one condition changed (alert).

A set built this way becomes the team's memory. A newcomer who wonders why the rule has an odd-looking second pattern can delete it, watch a test fail, and read the note that says which incident it came from.

Keep samples small and clean. Remove personal details, give each a one-line reason and a date, and never delete one because it is failing. A failing sample is either a real regression or a decision to stop detecting something. The second is allowed, and it needs a reviewer and a sentence in the ADS document.

### Know what triggers a rerun

Rule tests run on every commit, which covers changes to the rules. Most regressions come from somewhere else:

| What changed | What to rerun |
|---|---|
| The rule, or a lookup it uses | The rule's own tests; the old and new versions side by side on recent data |
| The field mapping, or the Sigma conversion tool | Conversion and tests for every rule |
| The parser, or the product that writes the log | Fill rate and values before and after; the tests with *fresh* samples from the new version; an end-to-end test for the most important rules |
| The SIEM's version | The full set of tests; a sample of end-to-end tests; a comparison of alert volumes |
| The logging policy or agent configuration | The check of expected hosts; an end-to-end test on a rebuilt system |

The third row contains a trap. If a firewall upgrade changes the log format, your saved samples still have the old format. Every rule test passes, because rule and sample agree about a format that no longer exists. After any change to a source, take new samples from the new version first, and only then trust the tests.

That is why change management matters to detection engineering. Ask to be told about changes to systems that feed the SIEM, before they happen. One line in the change form, "Does this system send logs to the SIEM?", gives the detection team a chance to compare before and after on the day, instead of discovering the difference in an incident review.

## 5. Data source drift

**Data source drift** is a gradual or unannounced change in what a source sends: its hosts, volume, fields, values or timing, compared with what the detections built on it assumed. A failure happens on a date. Drift often does not, and so it slips past checks that look for a sudden fall.

Typical forms:

- **Coverage drift.** Each month a few new servers are built without the agent. After a year a tenth of the estate is missing, and no single day looked wrong.
- **Volume drift.** A filter added at the source to save licence removes a kind of event that nobody thought was used.
- **Value drift.** New software writes a user name with its domain where the old version wrote it without. Both are filled, and an exact match quietly stops matching part of the data.
- **Meaning drift.** An organisation moves an application to a new server, and a host list in a rule now protects an empty machine.

The defence is to compare with a fixed point and not with yesterday. When a detection is released, write down a **source baseline**: the number of hosts sending, events on an ordinary day, the fill rate of each field the logic reads, the most common values, and the usual delay. Then compare every quarter with that baseline, not with last quarter. Ten steps of 2 per cent look like nothing from one to the next, and like nearly a fifth when you measure from the start.

When the comparison shows a difference, there are three possible answers. The source is wrong: raise it with its owner. The detection's assumption is out of date: change the logic, retest and record it. Or the change is harmless: update the baseline, with a date and a reason, so that the next comparison starts from the truth.

## 6. A routine that survives a busy week

All of this fails if it depends on somebody remembering. Give each check an owner, a schedule and a place where its result is seen. A workable plan for a small team, with intervals that are the course's suggestions:

| When | What | Who acts on a finding |
|---|---|---|
| Daily, automatic | Expected hosts; source volume; fill rate and values for key fields; detections that did not run; the heartbeat | SIEM engineering, with the detection engineer told |
| Every change, automatic | Rule tests, including the regression set | The author of the change |
| Monthly, one hour | Repository against the SIEM; exclusions whose review date falls this month; health alerts that were muted | Detection engineer |
| Quarterly, half a day | Source baselines; end-to-end tests of the high-priority detections; "last test" dates on the coverage map | Detection engineer, reported to the SOC lead |
| After an incident or exercise | New samples; repeat of anything missed | Detection engineer |

Treat health alerts as real alerts. They need a severity, a response and somebody on duty who understands them. "Sysmon from the Abu Dhabi office has fallen by 60 per cent" may be a network fault. It may also be an intruder switching off what watches them, and until somebody has checked, it is both. Session 07 made the same point about a cloud trail that stops.

Watch the checks as well. A health check is itself a scheduled search with a list, a threshold and a queue, so it can fail silently like any other. Once a quarter, make each one fire on purpose: add a host that does not exist to the expected list, and see whether the ticket arrives. A smoke alarm has a test button for the same reason.

Finally, accept that some detections should end. If a source is retired, a behaviour no longer applies, or a detection has failed its test twice and nobody has time to repair it, retire it in the repository with a reason, and change the coverage map on the same day. An honest gap can be funded. A detection that everybody believes in and nobody has checked is the assumption this session began with.

## Knowledge check

1. A daily check counts events by host and alerts if any host's count is below 100. A server's agent was removed last week, and the check said nothing. Why?

Answer: A host that sends nothing has no events to count, so it does not appear in the result and its count is never compared with 100. The check needs a list of the hosts that should report, joined to the counts, so that a missing host appears with zero.

2. An engineer's change makes one of the rule's older samples fail, and she wants to delete the sample so that the merge can go ahead. What are the two things the failure could mean, and what should happen in each case?

Answer: It may be a real regression: the change has lost something the rule used to catch, so the change must be corrected. Or the team may have decided to stop detecting that activity. That is allowed, but it is a decision, so it needs a reviewer and a sentence in the ADS document before the sample goes. Deleting it quietly turns the first case into the second without anyone deciding.

3. A heartbeat alert has arrived every morning for a year. What does that prove about the other 30 detections that use the same source, and what does it not prove?

Answer: It proves that events from that one machine reach the SIEM, are searched and produce an alert that is delivered. It does not prove that other hosts are sending, that the fields the other rules read are filled, or that their logic is right. Those need the expected-host check, field checks and each rule's own tests.

## Key terms

- **Data health check** — A scheduled check that alerts when a data source a detection depends on stops arriving, falls well below its normal volume, or stops populating a field the logic uses.
- **Data source drift** — A gradual or unannounced change in what a source sends (its hosts, volume, fields, values or timing) compared with what the detections built on it assumed.
- **Heartbeat test** — A harmless, recognisable action repeated on a schedule, for which an alert must appear, so that a missing alert shows that the detection chain is broken.
- **Regression test** — A test that passed before, repeated after something has changed, to confirm that what worked still works.
- **Silent failure** — A detection that stops working, because its data stopped arriving, a field changed or the logic broke, without raising any error, so it appears healthy while detecting nothing.
- **Source baseline** — A dated record of what a source normally sends (hosts, volume, fill rates, common values and delay), used as the fixed point for later comparisons.

## Summary

- Silence cannot show whether a detection works. Check its ingredients: hosts, volume, delay, fields, values and the search's own runs.
- A health check needs a list of what should be there. Data cannot report its own absence.
- Regression tests keep every past true positive, every fixed miss and every exclusion's edge as a sample, and rerun when the rule, the parser, the source or the SIEM changes.
- Drift is slow, so compare with a fixed baseline rather than with last month.
- **Practical takeaway:** choose your three most important detections, list the source and fields each depends on, and schedule one expected-host check and one field check for each source this week.

## References

- *Configure the priority of scheduled reports*, Splunk Enterprise 10.9 Reporting Manual, Splunk: https://help.splunk.com/en/splunk-enterprise/create-dashboards-and-reports/reporting-manual/10.9/report-management/configure-the-priority-of-scheduled-reports
- *inputlookup* command, Splunk Enterprise 10.9 SPL Search Reference, Splunk: https://help.splunk.com/en/splunk-enterprise/search/spl-search-reference/10.9/search-commands/inputlookup
- *append* command, Splunk Enterprise 10.9 SPL Search Reference, Splunk: https://help.splunk.com/en/splunk-enterprise/search/spl-search-reference/10.9/search-commands/append
- *stats* command, Splunk Enterprise 10.9 SPL Search Reference, Splunk: https://help.splunk.com/en/splunk-enterprise/search/spl-search-reference/10.9/search-commands/stats
- *Informational functions* (`isnotnull`), Splunk Enterprise 10.9 SPL Search Reference, Splunk: https://help.splunk.com/en/splunk-enterprise/search/spl-search-reference/10.9/evaluation-functions/informational-functions

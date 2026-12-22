# S08-L01 — An untested detection is an assumption

## Overview

Seven sessions have produced detections: written, documented, reviewed and released. None of that proves that an alert will appear when the behaviour happens next Tuesday on a server in the other data centre. This lesson explains what an untested detection really claims, separates the two kinds of test that settle different parts of the claim, and gives you a way to find where a failed test broke.

## Learning objectives

- **DE101-S08-O1** Explain why an untested detection is an assumption, and the difference between testing the rule and testing the pipeline

## 1. What an untested detection claims

A detection in the SIEM looks like a fact. It has a name, a severity, a green status and a square on the coverage map. What it actually is, until somebody has seen it fire on the behaviour it targets, is a statement of belief: "if this happens, we will be told." Session 01 said that every constant in a detection is a bet. So is everything around the constants, and this lesson counts those bets.

Take a plain example: a detection for a new account being added to the local Administrators group on a server. For it to help anyone, all of the following must be true at the same moment:

1. The server writes an event when the group changes.
2. The event leaves the server and reaches the SIEM.
3. It arrives early enough for the search to look at it.
4. The fields the logic reads are extracted, with the values the logic expects.
5. The scheduled search runs, over a time range that contains the event.
6. The logic selects the event.
7. An alert is created and lands in a queue that somebody reads.
8. The analyst who opens it can tell what it means and what to do.

This course calls that list the **detection chain**: the sequence of steps from the behaviour on a system to an analyst who can act on the alert. The word matters because of how a chain fails. Seven good links and one broken one give the same result as eight broken ones: no useful alert.

It also explains why belief is not enough even when every person involved is competent. Suppose, for illustration, that each of the eight links is 95 per cent likely to be sound and that they fail independently of one another. The chance that all eight are sound is 0.95 multiplied by itself eight times, which is about 0.66. A detection built entirely from parts that are "almost certainly fine" would work about two times in three. The 95 per cent is invented for the arithmetic, and real links do not fail independently. The point stands without the exact number: small doubts multiply, and nobody sees the product until something is tested.

### Why silence hides it

A broken detection does not look broken. A web server that stops working produces complaints within minutes. A detection that stops working produces nothing, which is exactly what a working detection for a rare behaviour produces on a good day. The two states are identical from the analyst's chair.

Gulf Meridian Bank has seen this. The parsed field `bytes_out` in the bank's proxy index held zero for every event from a firmware upgrade on 14 October 2026 until the parser was corrected in January 2027, so any logic that asked for a large upload found none. Nothing reported an error.

So the honest description of an untested detection is not "working" and not "broken". It is "unknown". Session 02's coverage levels already say this: a rule that exists but has not been tested is level 1, not level 2. Testing is the only thing that moves it.

## 2. Testing the rule

Session 01 separated two questions early and promised to return to them here. The first is about the logic.

**Rule testing** asks whether the logic gives the right answer for the events it is given. You supply events whose correct result you already know, run the logic over them, and compare. In terms of the chain, it tests link 6 and nothing else.

You have already done this. The unit tests of Session 05 are rule tests: sample events kept beside the rule, each with an expected result, run automatically on every change. The labs of Sessions 04, 06 and 07 were rule tests on a larger scale: a file of events, a known set of right answers, and your logic in between.

Rule tests have three great strengths:

- **They are cheap and quick.** No server, no permission and no waiting. They can run on every commit.
- **They can test what you would never do in production.** A sample event can describe a domain administrator's stolen session without anyone stealing one.
- **They are exact.** A near-miss test, one condition away from firing, proves that a single threshold or value is doing its job. It is hard to arrange a near miss on a live system.

And they have one weakness, which follows from the same design. The events are the ones you supplied. If you wrote the sample event from the documentation and the real system writes something slightly different, the rule and its test agree with each other and both are wrong. A rule test shows that the logic matches your idea of the event. It cannot show that your idea is right.

There is a simple defence: build sample events from real ones. Take an event that a real system wrote, from a test action or from a past incident, remove the personal details, and keep it as the positive test. The sample then carries the real spelling, the real empty fields and the real order of values.

## 3. Testing the pipeline

The second question is about everything around the logic.

**Pipeline testing** asks whether events from the systems that matter reach the logic, complete and on time, and whether the result reaches a person. It covers links 1 to 5 and link 7. You carry out the behaviour, or something that writes the same event, on a real system, and follow it to the alert.

Pipeline tests come in two sizes:

- **A partial test** checks one stretch of the chain. "Did an event from each of these forty servers arrive in the last day?" is a partial test of link 2. "Does the field have a value?" is a partial test of link 4. The data quality checks of Session 03 (coverage, latency, fill rate, parsing, time) are all partial pipeline tests, and most of them can run on a schedule without anyone doing anything on a server.
- An **end-to-end test** covers the whole chain in one go: a real action on a real system, watched until an analyst has the alert in the queue. It is the only test that shows the links work together.

The strength of an end-to-end test is that it needs no assumptions about the event. Whatever the system writes is what gets tested. Its weaknesses are the mirror image of the rule test's strengths. It is slow, it needs permission, it touches real systems, and it tests one system at a time. A pass on one server says that the chain works for that server. It does not say that it works for the server beside it, which may have been built from a different image.

That last limit is easy to forget and expensive to forget. At the bank, a released detection for new Windows services had passed its lab test, while about 40 head office servers never wrote the event it needed. The test was honest; the conclusion drawn from it was too wide. An end-to-end pass on one system should always be reported together with a partial test that says how many other systems send the same event.

### The two tests side by side

| | Rule test | Pipeline test |
|---|---|---|
| Question | Is the logic right for these events? | Do the events reach the logic, and does the alert reach a person? |
| Input | Sample events you supply | An action on a real system, or the data already arriving |
| Links covered | 6 | 1 to 5 and 7; all of them if end to end |
| Runs | On every change, automatically | On a schedule, and after changes to systems or data |
| Finds | Wrong values, wrong thresholds, wrong brackets | Missing hosts, late events, empty fields, searches that never ran |
| Cannot find | An event that looks different in real life | A near miss, or behaviour you did not carry out |
| Typical owner | Detection engineer | Detection engineer with SIEM engineering |

Neither replaces the other. A team with only rule tests has correct logic over data that may not exist. A team with only end-to-end tests knows that one path worked on one day, and cannot say which part of the logic is doing the work.

Link 8 belongs to neither. Whether an analyst can recognise the alert and act on it is tested by handing it to one. The cheapest way is to let the end-to-end test's alert go to the triage queue, tell the SOC lead but not the shift, and watch what happens to it. Agree this in advance with the lead: a test that wakes people without warning costs you their goodwill, and one that nobody was told about can start a real incident response.

## 4. When a test fails: walk the chain

A failed rule test is easy to read, because only one link was involved. A failed end-to-end test tells you that something among eight links is broken. The way to find out what is to check them in order, one question at a time.

Suppose the test is this: a colleague with permission adds a test account to the local Administrators group on one server at 10:00. The detection runs every 15 minutes. By 11:00 there is no alert. Start at the system and follow the event:

| Step | Question | How you check | If the answer is no |
|---|---|---|---|
| 1 | Did the action happen? | Look at the group on the server | The test did not run; there is no result |
| 2 | Is the event in the server's own log? | Open the log on the server | The audit setting or the agent is the fault |
| 3 | Is the event in the SIEM? | Search for the host and the minute, with no other condition | Collection or forwarding is the fault |
| 4 | When did it arrive? | Compare the event's time with its index time | Latency: the search looked before it came |
| 5 | Do the fields hold what the logic reads? | Compare the raw event with the extracted fields | Parsing, or a field with another name or value |
| 6 | Does the logic select it? | Run the detection's search by hand over that hour | The logic is the fault; add this event as a sample |
| 7 | Did the scheduled search run? | Look at the SIEM's record of its runs | The schedule, or the search was skipped |
| 8 | Was an alert created and delivered? | Look in the queue, including closed and suppressed alerts | Routing, or suppression of repeats |

Three habits make this quicker.

**Search widely before you search precisely.** Step 3 asks for the host and the minute and nothing else. If you search with the detection's own conditions, a parsing fault and a missing event look the same: no results.

**Stop at the first "no", fix it and run the whole test again.** Faults hide behind one another. An event that never arrived may also have been parsed wrongly, had it arrived.

**Compare a failing system with a working one.** If the same action on a second server gives an alert, the logic, the schedule and the queue are all cleared at once, and the fault lies in the first server's own part of the chain.

The search for step 3 can be as plain as this. It lists everything one host sent in the last two hours, with the delay before each event could be searched; read the rows around the minute of the test. The index and host names are examples, and the search has not been run in Splunk for this course:

```spl
index=wineventlog host="TEST-SRV-01" earliest=-2h
| eval lag_seconds=_indextime-_time
| table _time lag_seconds sourcetype _raw
```

An empty result here sends you back to the server. A result with a lag of 40 minutes sends you to the schedule. A result that shows the event in `_raw`, but an empty field in the detection's own search, sends you to the parser.

## 5. What a result lets you say

Testing turns "unknown" into a statement, and the statement is always narrower than people would like. Write it with its limits attached.

A good statement names the behaviour as carried out, the system, the version of the rule, the date and the outcome. "On 15 December 2026, version 3 of the rule raised one alert within 15 minutes when a test account was added to the local Administrators group on TEST-SRV-01" is something another person can rely on and repeat. "The detection works" is not.

Four common over-readings:

- **From one method to the technique.** The test added an account with one built-in command. An attacker may use another program, or change the group through a remote management interface. One pass covers one way of doing it.
- **From one system to the estate.** Covered above. The partial test of coverage belongs beside the end-to-end result.
- **From one day to today.** A test result has a date because systems change. Lesson S08-L05 deals with how long a result stays good and what makes it expire.
- **From a real alert to a test.** "It caught an incident last year" is valuable evidence, and better than nothing. It is still one method, one system and one day, and nobody chose them to be representative.

A failed test deserves the same care. "The detection failed" may mean that the logic is wrong, that a parser changed, or that the endpoint protection stopped the action before it happened. The last of these is not a failure of the detection at all: the behaviour never took place. Record what the walk along the chain showed, not only "failed".

### A failed test is a cheap result

Teams sometimes put off testing because a failure is embarrassing, above all for a detection that has been on the coverage map for a year. Turn that round. A broken detection will be found, either by a test on a day you chose, or by an incident on a day somebody else chose. The test is the cheaper way to find out by a very large margin. A programme in which every test passes is probably testing only what it already knows.

## 6. What to test, and when

No team can run an end-to-end test of every detection every week. A workable starting plan follows from what each kind of test costs. The intervals below are this course's suggestions, not a standard.

| Moment | Rule tests | Pipeline tests |
|---|---|---|
| Before the merge | All of them, automatically | Partial: the source exists, and the fields are filled in real data |
| During the trial period | On every change made in the trial | End to end, once, in production |
| After a change to a source, parser or SIEM version | All rules that read the source | End to end for the most important rules on that source |
| On a schedule | With every change to the repository | Health checks daily; end to end quarterly for high-priority detections, yearly for the rest |
| After an incident or exercise | Add a sample for anything missed | Repeat the action that was missed, once fixed |

When you inherit a large set of untested detections, as Rana Saleh did at the bank with 140, order the work by what a silent failure would cost. Begin with detections that cover the behaviours the organisation fears most, and among those, the ones that have been quiet longest. A noisy detection is at least known to be receiving data.

One caution about order inside a single detection: do the partial data checks first. An end-to-end test on a detection whose source has not arrived for a month is a slow way to learn what one search would have told you in a minute.

The rest of the session follows the chain outwards. Lesson S08-L02 shows how to carry out a realistic test and record it so that it can be repeated. Lesson S08-L03 measures how good the alerts are once they flow. Lesson S08-L04 improves them without breaking what works, and Lesson S08-L05 keeps the whole chain from decaying after you have moved on.

## Knowledge check

1. A colleague says, "We ran the real attack on a server and the alert arrived, so we can delete the sample events from the repository." Why should they stay?

Answer: The end-to-end test showed that one method on one system worked on one day. The sample events test what it could not: near misses, cases that should not fire, and each threshold on its own. They also run on every change, so they catch a mistake made in the logic next month, when nobody is repeating the real action.

2. An end-to-end test on a server gives no alert. Your first search uses the detection's own conditions and returns nothing. Why is that a poor first search, and what would you search for instead?

Answer: An empty result from the detection's own conditions cannot tell a missing event from one that arrived with an empty or renamed field. Search for the host and the few minutes around the test with no other condition. If nothing is there, the fault is at the server or in collection; if the event is there, compare its fields with the ones the logic reads.

3. Why is "level 2, tested" on a coverage map incomplete without a date?

Answer: A test shows that the chain worked on the day it ran. Systems, agents, parsers and schedules change afterwards, and any of them can break a link without an error. The date lets a reader judge how much has changed since.

## Key terms

- **Detection chain** — The sequence of steps from a behaviour on a system to an analyst who can act on the alert: the event is written, collected, on time and parsed, the search runs and selects it, and the alert is delivered and understood.
- **End-to-end test** — A pipeline test that covers the whole detection chain at once: a real action on a real system, followed until the alert reaches the queue.
- **Pipeline testing** — Checking that events from the systems that matter reach the detection's logic complete and on time, and that the resulting alert reaches a person.
- **Rule testing** — Checking that a detection's logic gives the right result for events whose correct result is already known.

## Summary

- An untested detection is a belief about eight links in a chain. One broken link gives silence, and silence looks the same as a quiet day.
- Rule testing checks the logic against events you supply. It is cheap, exact and automatic, and it cannot show that real events look like your samples.
- Pipeline testing checks that real events reach the logic and that alerts reach people. An end-to-end pass covers one method, on one system, on one day.
- When an end-to-end test fails, walk the chain in order from the system to the queue, search widely first, and stop at the first link that is broken.
- **Practical takeaway:** pick the most important detection you own and write down, for each of the eight links, the evidence that it works and the date of that evidence. The first blank is your next test.

## References

- *Alerting and Detection Strategies Framework* (Validation section), Palantir Technologies (GitHub): https://github.com/palantir/alerting-detection-strategy-framework
- *Configure the priority of scheduled reports*, Splunk Enterprise 10.9 Reporting Manual, Splunk: https://help.splunk.com/en/splunk-enterprise/create-dashboards-and-reports/reporting-manual/10.9/report-management/configure-the-priority-of-scheduled-reports
- *ATT&CK*, v20.1, MITRE: https://attack.mitre.org/

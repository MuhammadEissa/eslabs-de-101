# S10-L01 — Metrics That Are Hard to Game

## Overview

A detection programme is judged by its numbers, and most of the numbers in common use can improve while the detection gets worse. This lesson defines four that are harder to cheat: validated coverage, alert quality, time to detect and backlog age. For each one it gives the exact calculation, the way people game it, and the second number that catches them.

## Learning objectives

By the end of this lesson you will be able to:

- **DE101-S10-O1** Define programme metrics that cannot be gamed easily: validated coverage, alert quality, time to detect, backlog age.

## 1. Why good teams report bad numbers

For nine sessions you have worked on single detections. This session is about the whole set, and the people who pay for it. A **detection programme** is the organised, continuing work of building, running, improving and retiring an organisation's detections, with an owner, a backlog, a budget and a report.

A **programme metric** is a number, defined in writing and measured the same way each time, that tells you whether the programme is doing its job. The definition matters more than the number. "Coverage: 75 per cent" means nothing until somebody says 75 per cent of what, shown by what.

A metric is **gamed** when the number improves and the thing it stands for does not. Usually nobody is lying. People do what they are measured on. If a team is praised for the number of detections it released, it will release many small, easy ones. If analysts are measured on closed alerts, alerts will be closed. The number did exactly what it was asked to do.

Here are the usual numbers, and what each one rewards:

| Number in the monthly report | What it seems to show | How it rises without better detection |
|---|---|---|
| Detections in production | Strength | Split one rule into five; never retire anything |
| ATT&CK techniques with a rule | Breadth | Write one narrow rule for each technique and never test it |
| Alerts handled | Hard work | Run noisier rules |
| Alerts closed within 15 minutes | Speed | Close faster, with less thought |
| Detections released this quarter | Progress | Choose the easy ones; Session 02 called this letting effort lead |
| Average precision | Quality | Exclude everything doubtful, and do not count what was lost |

None of these is useless, and measuring something is better than measuring nothing. Kyle Bailey's Detection Engineering Maturity Matrix puts teams where "Little to no detection-related metrics exist" at its lowest level. The number of detections in production is a fair measure of how much there is to maintain. The mistake is to present it as a measure of protection.

### Five questions to ask any metric

Before you adopt a metric, put these to it. They work on other people's metrics as well.

1. **What decision will it change?** If no answer would make anyone do anything differently, do not collect it.
2. **What is counted, and out of what?** Name the numerator, the denominator, and who decides what belongs in each.
3. **How would I improve it on Friday afternoon without improving detection?** If you find a way in two minutes, so will somebody else.
4. **Which second number would show that I had done that?** Report the two together.
5. **What evidence could a stranger check?** A record with a date is evidence. An opinion is not.

The third question is the one people skip, and it is the most productive. The rest of this lesson puts it to each of the four metrics.

The examples below use one invented organisation, a water company with a small SOC. All its figures are made up for this lesson.

## 2. Validated coverage

Session 02 defined **validated coverage** as coverage confirmed by a recorded test on production systems across the stated scope, with the data source health-checked and the alerts handled by triage with a written response. On the coverage map it is level 3. As a programme metric it becomes a share:

```text
validated coverage = priority behaviours at level 3 / all priority behaviours on the backlog and coverage map
```

A **priority behaviour** here is a requirement scored P1 or P2 with the Session 02 scheme, whether or not a detection exists for it. That denominator is the heart of the metric. It is a list of what the organisation needs to see, drawn from its threats and its assets. It is not a list of what the team has built, and it is not the whole of ATT&CK.

The water company has 24 priority behaviours:

| Coverage level | Behaviours | Share of 24 |
|---|---|---|
| 0, none | 6 | 25.0% |
| 1, a rule exists | 9 | 37.5% |
| 2, tested | 5 | 20.8% |
| 3, validated | 4 | 16.7% |

A slide that said "we have detections for 18 of 24 priority behaviours, 75 per cent" would be true. So would "four of 24 are validated, 17 per cent". The first sentence describes rules. The second describes what the company has shown it can detect. A board that hears only the first will believe it means the second.

### How it is gamed, and the guard

- **Shrinking the denominator.** Rescore three hard behaviours from P2 to P3 and the share jumps with no work done. *Guard:* publish the list itself with the number, and report every item that joined, left or changed band since last time, with its reason.
- **Old tests.** A detection tested once stays at level 3 for ever. *Guard:* give every test an expiry date. When it passes, the row falls back to the level that its evidence still supports. A share that can go down by itself is a healthy metric.
- **Shrinking the scope.** The test passed on one server, and the row says "servers". *Guard:* Session 02's rule that a level holds only for the stated scope. Coverage on 6 of 46 servers is written as 6 of 46.
- **Easy variants.** The test is built to fit the rule. *Guard:* Session 08's advice to plan the test from the detection's goal, and to let a colleague who has not seen the logic carry it out.

Always show the count of all four levels, not only the top one. The movement from level 0 to 1 and from 1 to 2 is real work, and hiding it discourages the people who do it.

## 3. Alert quality

Session 08 gave you the measures for one detection: precision, alert volume, analyst time and a recall estimate. **Alert quality**, at the level of the programme, is the picture those measures give across all the detections that reach the analysts. It is a small table and not one figure.

Why not an average? Suppose the water company has two detections. One raised 4 alerts in a month and 2 were of concern, a precision of 50 per cent. The other raised 400, and 4 were of concern, 1 per cent. The average of the two percentages is 25.5. But an analyst who opens an alert at random has 6 chances in 404 that it is of concern, which is 1.5 per cent. The average of percentages describes nobody's day.

Report these five things instead:

| Measure | Why it is there |
|---|---|
| Alerts of concern and all alerts, as counts, for the whole queue | The analysts' real day |
| Analyst hours, in total and for each alert of concern | What the queue costs |
| The five detections that use the most hours | Where tuning pays first |
| Detections with no measurement in the last six months | How much of the picture is guesswork |
| Alerts closed with no decision | Whether the queue is being read at all |

### How it is gamed, and the guard

- **Wide exclusions.** Precision rises, and real cases vanish without a sound. *Guard:* Session 08's rule that a tuned detection must keep every known true positive. Next to each precision figure, state how many known instances the detection still catches.
- **Relabelling.** Doubtful alerts are filed under a label that counts well. *Guard:* a written counting rule, and a sample of closed alerts, 20 a month, for example, reviewed by somebody else. Report how many changed sides.
- **Testing often.** Each planned test counts as an alert of concern, so a team can lift its precision by testing. *Guard:* give the figure with and without the team's own planned tests, as in Lesson S08-L03.
- **Switching off.** The noisiest detection is disabled on the last day of the month. *Guard:* report the detections disabled or retired in the period, with reasons. Lesson S10-L03 shows the record.

Do not set a precision target for the whole programme. A detection for a rare disaster can be worth keeping at two per cent. A target would remove it first.

## 4. Time to detect

**Time to detect** is the time from the first event of the behaviour a detection targets to the moment the alert about it is raised. Two words in that definition need care, and teams that skip them compare numbers that cannot be compared.

**The first event.** The clock starts when the behaviour happened, and not when the log reached the SIEM. The time comes from the event itself, or from the incident timeline. If the investigation later finds an earlier step, the clock moves back and the figure gets worse. That is correct.

**Raised.** The clock stops at the alert, not when an analyst opened it. The wait in the queue matters too, but it is a different problem with a different remedy. Measure it separately and call it time to open.

### Where the minutes go

Part of the time is built into the design, and you can work it out before any attack. An example from the water company:

| Step | Clock | Added |
|---|---|---|
| The behaviour happens | 09:02 | |
| The event reaches the SIEM | 09:07 | 5 minutes of latency |
| The scheduled search next runs (every 15 minutes) | 09:15 | 8 minutes of waiting |
| The search ends and raises the alert | 09:16 | 1 minute |
| An analyst opens it | 09:41 | 25 minutes in the queue |

Time to detect is 14 minutes, and time to open is 25. In the worst case the event arrives just after a run has begun, so the design's upper limit is latency plus one interval plus the run: 5 + 15 + 1 = 21 minutes. That assumes the next run looks back far enough to include it (Session 04). If the company wants to detect this behaviour in five minutes, tuning will not help. It needs a faster feed and a shorter schedule, and those cost money.

So there are two figures, and both are worth reporting. The **designed** delay comes from latency and schedule, and a planned test confirms it. The **observed** time to detect comes from real incidents and red team exercises.

### How it is gamed, and the guard

The great weakness of this metric is that it can only be calculated for what was detected. In one year the water company had seven confirmed intrusions or exercise actions that its detections were meant to catch. Five raised an alert, after 14 minutes, 21 minutes, 35 minutes, 3 hours and 9 days. The other two never did: a member of staff noticed one and the police reported the other.

- The mean of the five is 44 hours, almost all of it from one case.
- The median, the middle value, is 35 minutes.
- "We detect intrusions in 35 minutes" is false. Two of the seven were not detected at all.

The honest sentence is: "Five of seven were detected, with a median of 35 minutes and a longest of 9 days. Two were not detected by us." *Guard:* never publish a time to detect without the number that were missed. A team that stops looking for missed cases will otherwise report an excellent time.

With only a few cases, list them all. Seven lines tell a reader more than any average, and each line has a cause that can be fixed.

There is one more trap, and it is an honest mistake. A good new detection for a slow, quiet behaviour may find an intrusion that began four months ago. The observed time to detect gets much worse in the month when the team did its best work. Say so in the report before somebody else draws the wrong conclusion.

## 5. Backlog age

**Backlog age** is the number of days an open backlog item has waited since the date it was first raised. It shows whether the organisation acts on what it has decided is important. Like validated coverage, it shows trouble before an attack does.

Measure it for each priority band, on the open items, on a fixed day:

```text
age of one item = report date - date first raised
report: number of open items, median age, oldest item, and what each P1 item is waiting for
```

On 31 March the water company has four open P1 items, aged 12, 40, 75 and 210 days. The median is 57.5 days, and the oldest has waited 210. The oldest item is the most useful line in the report, because it is waiting for a logging change that another department has not made. That is not something the detection team can fix by working harder. It is something a manager can fix with one conversation, and backlog age is what starts it.

For this reason, record what every item waits for: **data**, **capacity**, **a decision** or **a test**. Four items waiting for data and none for capacity is an argument for a logging project, not for hiring.

### How it is gamed, and the guard

- **Counting closed items.** "Items are closed in 9 days on average" is easy when only the quick ones are closed, while the hard ones grow old out of sight. *Guard:* measure open items.
- **Starting the clock again.** An item is closed and reopened under a new number, and its age is zero. *Guard:* keep the date first raised, for ever, whatever happens to the number.
- **Moving down a band.** A P1 item that embarrasses everyone becomes P2. *Guard:* the same change list as for validated coverage. A new score needs new evidence.
- **Not writing it down.** The youngest backlog belongs to the team that has stopped recording what it cannot do. *Guard:* report how many items were added, and from which sources. A quarter with no new items is a finding.

The band's meaning gives you a natural limit. Session 02 says that a P1 item is built this quarter, or its logging change is raised now. A P1 item older than a quarter with neither done has broken the team's own rule, and no other target is needed.

## 6. Put the four together

Each of the four can be pushed in the wrong direction alone. Together they pull against each other, which is what makes the set hard to game. A team that excludes doubtful alerts improves its alert quality and then loses known instances. A team that releases untested rules lowers its backlog age, but its validated coverage does not move.

| Metric | The question it answers | Report it with |
|---|---|---|
| Validated coverage | What have we shown that we can detect? | Counts at all four levels; changes to the list |
| Alert quality | Is the queue worth reading? | Known instances kept; detections disabled |
| Time to detect | How long does an intruder have? | The number that were missed |
| Backlog age | Do we act on what we decided? | What each P1 item waits for; items added |

Write each one down once, in a **metric definition**: a short record of what is counted, out of what, from which source, how often, who owns it, how it could be gamed and which second number guards it. Here is one, filled in for the water company:

```text
Metric:        Validated coverage
Question:      What share of our priority behaviours have we shown we can detect?
Numerator:     P1 and P2 behaviours at coverage level 3 on the report date
Denominator:   all P1 and P2 behaviours on the backlog and coverage map on that date
Source:        coverage map in the detection repository; test records beside each rule
Expiry:        a test older than six months no longer counts for level 3
How often:     quarterly
Owner:         detection engineer; checked by the SOC lead
Could be gamed by:  moving hard items to P3; narrow test scope
Reported with:      counts at levels 0 to 3; items added, removed or rescored, with reasons
Decision it feeds:  which behaviours get test and build time next quarter
```

Three habits keep the set honest after the first report. **Never change a definition quietly.** If it must change, show the old and the new figure side by side once. **Give counts with every percentage.** "17 per cent (4 of 24)" warns the reader that one behaviour is worth four points. **Do not pay people for the number.** A metric used to learn stays honest for years. The same metric used to rank people is gamed within months.

Start small. If your SOC measures nothing today, list your priority behaviours, mark each level honestly and note the date each was raised. That takes an afternoon and a spreadsheet, and it gives you validated coverage and backlog age. The other two need a counting rule and a few months of records.

## Knowledge check

1. A courier firm's detection team reports: "We now have rules for 60 ATT&CK techniques, up from 35." Name one way in which this number could have risen without any improvement in detection, and the figure you would ask for instead.

Answer: Any of these: a narrow rule was written for each technique; rules were enabled and never tested; one rule was tagged with several techniques. Ask for the firm's own list of priority behaviours, and how many of them are at each coverage level, above all how many are validated by a recorded and still valid test.

2. A city council's SOC says that its median time to detect is 20 minutes. What must you know before you can use the figure?

Answer: How many cases it is based on, how many behaviours of the same kind were missed, and where the clock starts and stops. A median of the detected cases alone says nothing about the ones nobody saw, and a clock that starts when the log arrives leaves out the latency.

3. A backlog report shows an average age of six days for items closed last month. Why is that not backlog age, and what would you report?

Answer: It describes the items that were finished, which are often the easy ones. Backlog age is measured on open items from the date first raised. Report the number open in each priority band, their median age, the oldest one and what each P1 item is waiting for.

## Key terms

- **Detection programme** — The organised, continuing work of building, running, improving and retiring an organisation's detections, with an owner, a backlog, a budget and a report.
- **Programme metric** — A number, defined in writing and measured the same way each time, that tells you whether the programme is doing its job.
- **Gamed** — Describes a metric that improves while the thing it stands for does not.
- **Priority behaviour** — A behaviour the organisation has decided it needs to detect: a requirement scored P1 or P2, whether or not a detection exists.
- **Alert quality** — The picture that alert counts, precision, analyst time and known instances kept give across all the detections that reach the analysts.
- **Time to detect** — The time from the first event of the behaviour a detection targets to the moment the alert about it is raised.
- **Backlog age** — The number of days an open backlog item has waited since the date it was first raised.
- **Metric definition** — A short record of what a metric counts, out of what, from which source, how often, who owns it, how it could be gamed and which second number guards it.

## Summary

- Most common SOC numbers measure activity. They can rise while detection gets worse, usually without anyone meaning it.
- Validated coverage counts priority behaviours at level 3 out of all priority behaviours. The denominator is what you need, not what you have built.
- Alert quality is a small table for the whole queue, always shown with the known instances kept.
- Time to detect runs from the first event to the alert, and is never published without the number of cases missed.
- Backlog age is measured on open items from the date first raised, with what each P1 item is waiting for.
- **Practical takeaway:** before you publish any number, ask how you could improve it on Friday afternoon without improving detection, and print beside it the figure that would give you away.

## References

- Kyle Bailey, *Detection Engineering Maturity Matrix*, 2021, updated 2022: https://detectionengineering.io

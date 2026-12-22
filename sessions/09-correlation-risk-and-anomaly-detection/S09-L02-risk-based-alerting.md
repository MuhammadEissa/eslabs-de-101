# S09-L02 — Risk-based alerting

## Overview

Most detections ask an analyst to judge one event at a time. Risk-based alerting changes the question. It lets each detection add a small amount of risk to a user or a host, and calls an analyst only when one of them has collected enough. This lesson explains how the score is built, which design decisions change its answers, and what the change means for the people who work the queue.

## Learning objectives

- **DE101-S09-O2** Explain risk-based alerting: attribute risk to entities, alert on accumulated risk, and what that changes for analysts

## 1. The problem: a queue of alerts nobody can judge

Picture a SOC with twenty medium-severity detections. Each one is reasonable, and each one finds real attacker behaviour. Together they raise 900 alerts a week. At eight minutes each that is 7,200 minutes, or 120 hours of triage. (These are this lesson's own round figures, not measurements.)

Two things go wrong. The first is **alert fatigue**: attention falls, and alerts are closed quickly. The second is less obvious. Four alerts that belong to one intrusion arrive on different days and are closed by four different analysts. Every one of them makes a sensible decision about the alert in front of them. An early logon? The user has a deadline. A new scheduled task? Some installer. Nobody is careless, and the intrusion is missed.

The usual answers do not help much. Tuning each detection harder (Session 08) reduces noise, but at some point it starts to remove the behaviour as well. Turning the noisy detections off leaves a hole. Raising the severity of everything helps nobody.

**Risk-based alerting (RBA)** keeps the noisy detections running and changes what they do. A detection no longer sends its result to the analyst. It records a note against the user or the host: "this happened here, and it is worth this many points". A second detection reads the notes, adds them up, and raises an alert when the total for one user or host reaches a limit. The analyst sees one alert that contains the whole collection.

Microsoft makes the same argument about anomalies in its Sentinel documentation. One anomaly, it says, is not a strong signal of malicious behaviour, "but a combination of several anomalies at different points on the kill chain sends a clear message."

## 2. The parts of a risk detection

Five terms describe almost every design.

| Part | Meaning | Decision to make |
|---|---|---|
| **Entity** | The thing that collects risk: in this course one user or one host | Which types of entity, and which field of each alert names them |
| **Risk event** | One contributing alert, recorded against an entity | Which detections contribute |
| **Base score** | The points one detection gives | How many for each detection |
| **Accumulated risk** | An entity's total in the time window | How repeats are counted; how long the window is |
| **Risk alert** | The alert raised when the total reaches the threshold | The threshold |

You can build all of this in plain SPL or in a spreadsheet, and in the lab you will. Some products package it. Splunk Enterprise Security, a separate premium product that needs its own paid licence, has it as a feature. Its documentation (version 8.9 at the time of writing, Dec 2026) defines a risk score as "the single metric that shows the relative risk of an entity over time." In that product, detections write what it calls intermediate findings to a risk index, and another detection adds them up for each entity. The names differ from this lesson's; the idea is the same. Nothing in this course needs that product.

### Attributing risk to entities

An alert may name a user, a host, or both. The simplest fair rule is to give the alert to every entity it names: once to the user, and separately once to the host. Keep the two totals separate. Adding a user's score to their computer's score counts the same alert twice.

Why keep both? Because each one sees something the other cannot:

- **The user** ties together activity on several machines, when an attacker uses one stolen account in many places.
- **The host** ties together activity under several accounts, including activity that names no person at all. Software that runs as a service often appears in logs under the computer's own account.

Decide in advance what to do with an empty user. An alert with no person belongs to its host only. If you let the empty value become an entity, it will collect everybody's anonymous alerts, soon reach the threshold, and mean nothing.

Shared accounts and shared hosts need the same care. A kiosk that thirty people use will collect thirty people's ordinary oddities.

## 3. A small worked example

This example is invented for the lesson. Four detections contribute, and the threshold is **60 or more**, over one week.

| Detection | Base score |
|---|---|
| D1 New program run from a downloads folder | 10 |
| D2 VPN sign-in from a country new for the user | 25 |
| D3 New Windows service installed on a workstation | 20 |
| D4 Connection to a destination nobody else uses | 35 |

The week's alerts:

| Alerts | Day | Detection | User | Host |
|---|---|---|---|---|
| 1 to 7 | Monday to Friday | D1, seven times | user-a | pc-1 |
| 8 | Tuesday | D1 | user-b | pc-2 |
| 9 | Tuesday | D2 | user-b | (none) |
| 10 | Wednesday | D3 | user-b | pc-2 |
| 11 | Thursday | D4 | (none) | pc-2 |

### First design: add every alert

| Entity | Sum | Raised at 60? |
|---|---|---|
| user-a | 7 × 10 = 70 | Yes |
| pc-1 | 7 × 10 = 70 | Yes |
| user-b | 10 + 25 + 20 = 55 | No |
| pc-2 | 10 + 20 + 35 = 65 | Yes |

The highest totals belong to somebody who runs a lot of downloaded programs, perhaps a tester. Their total says "this detection is noisy here". It does not say "several different things happened here".

### Second design: count each detection once

Now let each detection count **once per entity**, however many times it fired.

| Entity | Different detections | Score | Raised at 60? |
|---|---|---|---|
| user-a | D1 | 10 | No |
| pc-1 | D1 | 10 | No |
| user-b | D1, D2, D3 | 10 + 25 + 20 = 55 | No |
| pc-2 | D1, D3, D4 | 10 + 20 + 35 = 65 | Yes |

The noisy pair disappears. What remains is a host with three different kinds of oddity in one week. Notice also that user-b is not raised, although three detections named them, because Thursday's connection carried no user name. If this design scored users only, it would have raised nobody.

### In SPL

The logic needs two steps of grouping: first one row per entity and detection, then one row per entity.

```spl
index=example_alerts earliest=-7d@d latest=@d
| eval entity=mvappend(user, host)
| mvexpand entity
| where entity!="-"
| stats count as alerts by entity detection
| lookup example_scores detection OUTPUT base_score
| stats sum(base_score) as score values(detection) as detections sum(alerts) as alerts by entity
| where score>=60
```

`mvappend` puts the user and the host together into one field with two values, and `mvexpand` makes "separate events, one event for each value". After those two lines each alert exists once for its user and once for its host. The `where` line removes the marker this example uses for "none". The first `stats` is what makes a repeat count once: seven D1 alerts on user-a become one row. The second `stats` adds the scores. This is written logic, not executed in Splunk.

Before you use it as an alert, it needs the fields an analyst needs, a severity and technique tags. The lab asks you for those.

## 4. Design decisions, and evidence for them

### Scores

A score should say how much an alert from this detection changes your mind. Start from evidence: a detection whose alerts are more often real deserves more points. Session 08 is about measuring precision; use that figure if you have it. Then adjust for how serious the behaviour is.

Keep the numbers few and round. The difference between 20 and 40 can be explained to an analyst. The difference between 37 and 41 cannot.

### Does the score matter at all?

A set of scores is worth having only if it can change an answer. Here is a quick test. Add up the smallest scores and compare them with the threshold, then add up the largest.

In the example above, the three smallest scores add to 10 + 20 + 25 = 55, which is below 60, so three detections are not always enough. The two largest add to 25 + 35 = 60, which is exactly 60, so two can be enough. The scores matter: this rule is not the same as "count the different detections". You will do this test on the bank's own scores in the lab.

Sometimes the test shows the opposite: every possible set of three reaches the threshold and no set of two does. Then the score is only a complicated way of writing "three different detections". That is not wrong, and the scores may start to matter when you add a fifth detection. But you should know it and say it, because a simple count is easier to explain.

### Threshold

There is no standard threshold. Replay the rule over several weeks of past alerts. Look at how many entities each candidate value raises, and whether known incidents and tests would have been raised. Then choose the value whose workload the team can carry and whose misses you can accept, and write both down.

State the edge exactly. "60 or more" and "more than 60" are different rules, and with round scores many entities can land exactly on the edge.

### Window

The window is the time an entity has to collect its points. A short window misses an intruder who works slowly. A long one adds up things that have nothing to do with each other, and lets a busy but innocent user drift over the line. Splunk's page describes the effect of a moving window plainly: "the score of the entity eventually drops as the events contributing to the score no longer apply."

Watch the edges as well. If the window is a calendar day, an intrusion that starts in the evening and ends after midnight is cut in two. Calendar days also depend on the time zone: midnight UTC is 04:00 in the Gulf. A window that moves forward with each run avoids the cut, and needs suppression so that one entity does not raise a new alert every hour.

### Multipliers

It is tempting to multiply the score for administrators or for critical servers, because an intrusion there would matter more. Be careful. Impact and likelihood are different things. An administrator's account is more valuable, and administrators may also do more unusual things in an ordinary week. A multiplier makes the same ordinary activity cross the line sooner. A better first step is to use the importance of the entity to decide the **priority** of an alert that the evidence has already raised. Add a multiplier only after a replay shows what it adds.

## 5. What it changes for analysts

RBA is a change to how people work, not only to a search. Tell the team what will be different.

**Fewer alerts, longer investigations.** Suppose the SOC of section 1 moves its twenty detections to RBA and receives 25 risk alerts a week, at 45 minutes each. That is 1,125 minutes, or about 19 hours in place of 120. But each case now has several events from several sources, and it takes someone who can read them all. Measuring that analyst by alerts closed per hour would punish them for doing the job properly.

**The question changes.** For a single alert the question is "is this event bad?" For a risk alert it is "is there **one story** that explains all of these events?" That story may be an attack. It may also be a new employee, a project deadline or a software roll-out. An analyst who explains two of three contributing alerts has not finished.

**One situation may raise two alerts.** A user and their own workstation often reach the threshold together, because the same alerts belong to both. Treat them as one investigation.

**A closed alert is not a closed subject.** The contributing alerts stay in the record. If something new happens to the same entity next week, the earlier alerts are part of its history.

**Feedback goes to the contributing detections.** When a risk alert turns out to be harmless, ask which contributing detection was noise, and tune that one. Otherwise the same entity comes back next week.

**A high score is not a verdict.** It says that several different things happened to one entity. It does not say that one person caused them or that any of them was malicious. Write runbooks and train people with that sentence in mind.

## 6. What it cannot do

- **Anything that raises too few alerts.** If two detections can never reach the threshold together, an intrusion that touches only two of them is never shown to anybody. This is a permanent blind spot of the rule. Calculate it from the scores and write it in the documentation.
- **Quiet steps.** RBA adds up alerts. A step that no detection covers adds nothing. The user in Lesson S09-L01's sequence had no alert at all.
- **Hosts with few detections.** If only two of your detections can fire on a kind of host, that kind of host may never reach the threshold. Check the highest possible score for each kind of entity.
- **Urgent single signals.** Some alerts should call a person at once: ransomware behaviour, a disabled audit trail, a use of an emergency account. Do not feed those into a score and wait. Let them alert directly, and add to the score as well if you wish.

That last point deserves a rule: **moving a detection into RBA removes it from the queue, so somebody must decide that it is safe to do so.** For each detection, record whether it alerts directly, contributes risk, or both, who decided it and when it will be reviewed. A team that moves everything into RBA to make the queue look better has hidden its alerts, not judged them.

The reverse case is useful. A new detection in its monitored trial (Lesson S05-L05) is not yet allowed to call an analyst by itself. Its alerts may still contribute risk, marked as coming from a trial. That does not end the trial or replace its exit criteria. If its volume turns out too high for direct alerts, contributing risk may be the better permanent role, and that is a decision to record.

The numbers can mislead managers too. Someone may see the number of alerts fall by 90 per cent and call it success. It is success only if the real cases are still found. Prove that by replaying known incidents, red team exercises and tests before and after the change.

## Knowledge check

1. In the small worked example, the team decides to score hosts only and drop users. Using the table of alerts, what would they still catch, and what kind of attack would they lose?

Answer: pc-2 is still raised with 65. They would lose an attacker who uses one stolen account on several machines, because each machine collects only part of the points while the user would collect them all. D2 would also stop contributing, because that alert names no host.

2. A user and their workstation both appear in this morning's risk alerts with the same three contributing alerts. A colleague suggests adding the two scores together to set the priority. What is wrong with that?

Answer: The alerts are the same ones, attributed twice, so adding the scores counts each alert twice. It is one situation with one body of evidence. Handle both alerts as one investigation and take the priority from the evidence and from the importance of the user and the host.

3. After six weeks of RBA, the number of alerts has fallen by 85 per cent and no incident has been found. What can you conclude, and what would you do next?

Answer: Only that analysts receive fewer alerts. Finding no incident may mean there was none, or that the rule misses them. Replay known incidents and tests through the rule, check which combinations of detections can never reach the threshold, and sample some entities just below it.

## Key terms

- **Accumulated risk** — The total of the risk points an entity has collected within the time window.
- **Alert fatigue** — The gradual loss of attention that sets in when analysts handle many alerts that rarely matter, so that real attacks are closed or missed with the noise.
- **Base score** — The number of risk points a detection gives to an entity, before any multiplier.
- **Entity** — The thing a detection keeps count for, such as one user or one host.
- **Multiplier** — A factor applied to a risk score to raise or lower it for some entities, such as administrators; it needs its own evidence.
- **Risk alert** — The alert raised when an entity's accumulated risk reaches the threshold.
- **Risk event** — One contributing alert, recorded against an entity with its score instead of being sent to an analyst.
- **Risk-based alerting (RBA)** — A design in which detections add risk points to users and hosts, and an analyst is alerted only when one of them has accumulated enough.

## Summary

- RBA keeps noisy detections useful by letting them add points to an entity instead of each calling an analyst.
- Give each alert to its user and, separately, to its host; ignore empty names; never add the two totals together.
- Counting each detection once per entity asks "how many different things happened?" Adding every alert asks "how noisy is it here?"
- Scores, threshold, window and multipliers are constants. Each needs evidence, an exact edge and a stated blind spot.
- **Practical takeaway:** before adopting a risk rule, work out from the scores alone which combinations can never raise an alert, and decide who accepts that.

## References

- *Risk scoring in Splunk Enterprise Security*, Splunk Enterprise Security 8.9, Splunk: https://help.splunk.com/en/splunk-enterprise-security-8/administer/8.9/risk-based-alerting/risk-scoring-in-splunk-enterprise-security
- *Splunk Enterprise Security*, Splunkbase, Splunk: https://splunkbase.splunk.com/app/263
- *mvexpand* command, Splunk Enterprise 10.9 SPL Search Reference, Splunk: https://help.splunk.com/en/splunk-enterprise/search/spl-search-reference/10.9/search-commands/mvexpand
- *Multivalue eval functions* (`mvappend`), Splunk Enterprise 10.9 SPL Search Reference, Splunk: https://help.splunk.com/en/splunk-enterprise/search/spl-search-reference/10.9/evaluation-functions/multivalue-eval-functions
- *Use customizable anomalies to detect threats in Microsoft Sentinel*, 2026, Microsoft Learn: https://learn.microsoft.com/en-us/azure/sentinel/soc-ml-anomalies

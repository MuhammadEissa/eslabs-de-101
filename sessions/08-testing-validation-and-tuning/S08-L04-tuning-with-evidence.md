# S08-L04 — Tuning with evidence

## Overview

Every noisy detection has a quick fix: exclude whatever is making the noise. It takes a minute, the queue goes quiet, and sometimes the attack goes quiet with it. This lesson replaces the quick fix with a short method: find the causes, choose the smallest change that removes each one, prove that nothing of concern was lost, and write down enough for the next person to undo it.

## Learning objectives

- **DE101-S08-O4** Tune with evidence: scope the exclusion, record the reason, set a review date

## 1. Start from causes, not from alerts

Session 01 defined tuning as changing a detection after release, based on evidence from its alerts, to reduce false positives or close blind spots without losing the true positives it exists to catch. Two parts of that sentence are usually skipped. "Based on evidence" means that a measurement comes first (Lesson S08-L03). "Without losing the true positives" means that you must know which alerts those are before you touch anything.

So the starting point is a reviewed list: every alert in the period, with the ones of concern marked and their ids written down. Put that short list at the top of the page. It is the thing you must not break.

Next, sort the rest by cause. A **noise cause** is one identifiable source of alerts that are not of concern: one program, one schedule, one team's habit. Hundreds of alerts usually come from a handful of causes, and each cause has a fingerprint in the fields: the same parent program, the same account, the same command, the same hour.

A pivot table finds them quickly. Take two or three fields that describe who did it and how, count the alerts in each combination, and read examples from the largest groups. In SPL the same idea is one line of `stats` and a sort. This search lists the largest combinations for a detection's alerts, with the hosts involved; the index and field names are examples, and the search has not been run in Splunk for this course:

```spl
index=soc_alerts detection_name="Logon to clinical servers from outside the clinical network" earliest=-30d
| stats dc(alert_id) as alerts dc(host) as hosts by account source_host
| sort - alerts
```

Two cautions when reading the result.

**A group is not a cause until someone has explained it.** "One account, 40 alerts" is a pattern. "The nightly export job, run by that account from this server, owned by this team" is a cause. The explanation comes from the owner, not from the count.

**Look inside every group for something that does not belong.** An alert of concern may well share an account, a host or a parent program with a noisy cause, either by chance or because an intruder is using the same trusted thing. Mark the group's alerts against your reviewed list before you call the group noise. The odd one out, with one different value, is the reason this lesson exists.

## 2. Choose the smallest change that works

Not every cause needs an exclusion. Try the options in this order:

1. **Fix the source.** Ask whether the activity should be happening. Examples are a client with a wrong password that keeps retrying, an old tool nobody retired, or an account used where it should not be. Fixing it removes the noise and leaves no blind spot at all. It is slower, and it depends on another team.
2. **Correct the logic.** Ask whether the logic matches the goal. If the goal is one behaviour and the logic catches four, narrowing it to the goal is not an exclusion. It is a repair. Compare the logic with the ADS document's Goal, line by line.
3. **Enrich or lower the severity.** Ask whether the alert is useful at a lower priority or with more context. Session 04's lookups can do this.
4. **Exclude.** When the activity is legitimate, will continue and matches the goal's own description, exclude that activity and nothing wider.
5. **Group.** If one piece of activity raises many alerts, change how results are grouped or how repeats are suppressed. The behaviour stays visible.

Changes interact, so apply them one at a time and measure after each. Remember also what an alert is. If an alert gathers several events, it disappears only when every one of its events has been removed. An exclusion that matches some of them changes nothing in the queue, and its effect may only appear once another change has dealt with the rest.

Stop when the next change costs more than it saves. Five alerts a month from five different administrators do not form a cause. Writing five exclusions to remove them would add five blind spots to save an hour. Close them by hand, and look again if they grow.

## 3. Scope the exclusion

An **exclusion** is a condition added so that the detection does not alert on specific, known-benign activity. Session 01 gave its three properties: narrow scope, a recorded reason and a review date. Scope is where most of the damage is done.

### Describe the activity, not the actor

Compare four ways to exclude the same activity, a nightly export run by one service account from one server:

| Exclusion | What it hides | Who else can hide in it |
|---|---|---|
| Everything on the target server | The export, and all other activity there | Anyone who reaches that server |
| Everything by the service account | The export, and anything else done with the account | Anyone who steals the account |
| The account, from its own server | The export, and anything else the account does from there | Anyone who controls that server and uses the account |
| The account, from its own server, running the export command | The export | Anyone who controls that server and account and can make their action look like the export |

Each row adds a condition and shrinks the hiding place. The rule of thumb is to combine **who** (account), **where** (host or source) and **what** (program, path or command), using at least two and preferably all three.

Then test each condition with one question: **who can make this true?** A value that an ordinary user can set, such as a file name, a task name, a folder they can write to or a word in a command line, is weak on its own, because an intruder can copy it. A value that needs administrator rights or control of a particular system is stronger. A weak condition is still useful beside a strong one. On its own it is an invitation.

Prefer exact values to patterns. "Equals this path" is safer than "contains this word". If you must use a pattern, write down what else it could match.

### Time and convenience are not reasons

"Exclude Sunday nights, that is when the job runs" excludes the job, and the intruder who has noticed when nobody is watching. "Exclude the admin team, they do this all the time" excludes the accounts an intruder most wants. Session 01 called the widest exclusion the easiest tuning change. It is easy because it describes the noise instead of the activity.

### Harmless so far is not harmless

Suppose an exclusion removes 300 alerts, and none of your known true positives is among them. That is necessary, and it is not enough. It says that nothing of concern fell inside the exclusion *in this period*. For a detection with a few true positives a year, an exclusion that hides half the estate would pass the same test most months. So make two checks. One is on the data: was anything lost? The other is on the scope: if an intruder did this next month inside the excluded conditions, would we see it, and how likely are those conditions? The second needs no data, only honest thought.

## 4. Record it: the five statements

An exclusion without a record becomes permanent on the day its author changes jobs. The course's **exclusion record** has five statements:

| Statement | Question it answers | Weak | Better |
|---|---|---|---|
| Conditions | Exactly what is excluded? | "The backup job" | Every field, operator and value, as written in the rule |
| Scope | What does it cover and not cover? | "Low impact" | "One account, from one server, to three servers; any other use still alerts" |
| Reason, with evidence | Why is it not of concern, and how do we know? | "Known noise" | "42 alerts in 21 days; the service owner confirmed the job; none of the known true positives match" |
| Blind spot | What can now happen unseen? | "None" | "Someone who controls that server and account could log on without an alert" |
| Review date | When does somebody look again, and who? | "Ongoing" | A date, a name, and the event that would bring it forward |

"Blind spot: none" is always wrong. Every exclusion hides something, and if you cannot say what, you have not finished thinking about it. When the blind spot is serious, say what covers it: another detection, a control on the server, or an accepted risk with a name against it.

### Setting the review date

A **review date** is the day on which an exclusion must be confirmed again, changed or removed. It is not a reminder that can be snoozed. Choose it from the reason:

- If the reason has an end, such as a project, a rollout or a contract, use that end.
- If the reason depends on a vendor's product or a script, use the next planned upgrade, or three to six months.
- If the reason is a stable feature of the environment, six months to a year is reasonable.

Those lengths are the course's suggestions. What matters is what happens on the day. If nobody confirms the reason, the exclusion comes out. The default must be removal, because the opposite default is how a rule ends up with forty exclusions that nobody can explain. A rule can enforce this: Session 05's metadata policy could reject an exclusion that has no date.

Keep the record beside the rule, in the same commit as the change, on a `tune-` branch with a review by someone else. A blank copy, `tuning-record-template.txt`, is in this session's lab downloads.

## 5. Prove it: before and after

Tuning is finished when you can show two sets of figures side by side.

**Use the same data for both.** Run the old logic and the new logic over the same period and compare. If "before" is November and "after" is December, you have measured the difference between two months.

**Check the list of true positives by id.** For each alert on your list, confirm that it survives. "We had some before and some after" is not proof, because one could have gone and another could have been miscounted.

**Read what was removed.** Take the alerts only the old version raises. If there are few, read them all. If there are many, group them by cause: each group must be one you meant to remove. A surprise in this list is the most valuable result of the exercise.

**Report everything that moved.** Alerts, alerts a day, of concern, precision, analyst hours and the recall estimate. Expect precision to rise and volume to fall. The recall estimate should stay exactly where it was. If it fell, a true positive was lost and the change goes back. If it seems to rise, check your list.

**Then test what you excluded.** Add three samples to the rule's tests: one that matches the exclusion exactly (no alert), one that differs in a single condition (alert), and each true positive on the list (alert). Session 05 called the second a near-miss test. For an exclusion it is the sample that proves the scope is as narrow as you claim.

Finally, release it like any other change. Session 05's comparison table, with old and new versions run side by side during the trial, does the same job on live data that you have just done on past data.

One warning about targets. If two tunings both keep every known true positive, the one with the higher precision is not automatically better. Compare the scope of their exclusions first. A few points of precision bought with a wide exclusion are a poor trade, because the price is paid later, and by somebody else.

## Worked detection

This example tunes Al Noor Health's detection for logons to its clinical servers, which Sessions 03 and 05 introduced. Its data faults were repaired first. Tuning a detection whose source is broken only hides the break.

### Requirement

Notice a logon to one of the 14 clinical application servers from outside the clinical network, because on 3 December 2026 an intruder reached clinical servers from a compromised administration workstation. The SOC is six analysts, so volume matters.

### Data source and fields

Windows event 4624 (an account was successfully logged on) from the 14 servers, with `IpAddress` (the source address), `TargetUserName` (the account) and `host`. The measurement covers 21 days, 7 to 27 December 2026.

### Logic

The detection as released alerts on any logon whose source is outside the clinical network, 10.40.0.0/16. It raised 60 alerts, 2.86 a day. Huda Rahman's review found three of concern, all planned tests by the purple team, and two causes for the rest:

| Cause | Alerts | Fingerprint |
|---|---|---|
| The medical imaging integration | 42 | Account `svc-imaging`, always from the imaging server `anh-img-01`, to three clinical servers |
| Server administration | 15 | Two administrators' accounts from the administration network, 10.12.0.0/16, to two clinical servers |
| Purple team tests | 3 | Two accounts from the administration network, to three clinical servers; **of concern** |

Precision before tuning is 3 ÷ 60 = 5.0 per cent. Without the planned tests it is 0 ÷ 57, zero: there was no real attack in the period.

Two exclusions were proposed:

| Proposal | Alerts left | Of concern kept | Precision | Alerts a day |
|---|---|---|---|---|
| Exclude every logon from 10.12.0.0/16 | 60 − 18 = 42 | 0 of 3 | 0 ÷ 42 = 0.0% | 2.00 |
| Exclude `svc-imaging` when it comes from `anh-img-01` | 60 − 42 = 18 | 3 of 3 | 3 ÷ 18 = 16.7% | 0.86 |

The first removes 18 alerts: the 15 administration logons and all three tests with them. It is the pull request from Session 05's Case, now with figures, and the figures say what the review said then. The tests came from the same network as the attack of 3 December, so an exclusion that hides the tests would have hidden the attack.

The second is accepted. This search shows the tuned logic. It is written to remove the clinical network, and then the one account only when it comes from the one server. It has not been run in Splunk; before relying on it, test one logon for each case, including one with an empty source address. The index name is an example, and the address of `anh-img-01` is written as a placeholder:

```spl
index=wineventlog EventCode=4624 host="anh-clin-*"
| where NOT cidrmatch("10.40.0.0/16", IpAddress)
| eval account=lower(TargetUserName)
| where NOT (account="svc-imaging" AND IpAddress="<address of anh-img-01>")
| stats count as logons min(_time) as first_seen max(_time) as last_seen by host account IpAddress
```

The 15 administration alerts stay. Fifteen in three weeks is fewer than one a day, and they sit exactly where the last attack came from. If they become a burden, the first answer is to fix the source: have administrators reach clinical servers through one managed server, and alert on everything else.

### Sigma rule

The same logic, with the exclusion as its own named filter so that a reviewer sees it as one unit:

```yaml
title: Logon to clinical servers from outside the clinical network
id: 9d1f4b7a-3c52-4e86-a0b9-5f2e7c8d6a13
status: experimental
description: DE 101 S08 worked detection. Successful logon to a clinical application server from an address outside 10.40.0.0/16, except the imaging integration account from its own server.
logsource:
    product: windows
    service: security
detection:
    selection:
        EventID: 4624
        host|startswith: 'anh-clin-'
    filter_clinical_network:
        IpAddress|cidr: '10.40.0.0/16'
    filter_imaging_integration:
        TargetUserName: 'svc-imaging'
        IpAddress: '<address of anh-img-01>'
    condition: selection and not 1 of filter_*
falsepositives:
    - Server administrators working from the administration network
tags:
    - attack.lateral-movement
    - attack.t1021
level: high
```

`host` is the field that holds the server's name in this course's examples; it would need to be mapped for a real pipeline.

### Why each constant

The exclusion is the constant that changed, so here is its record:

- **Conditions.** Account equals `svc-imaging` and source address equals the address of `anh-img-01`.
- **Scope.** One account from one server. The same account from anywhere else still alerts, and so does any other account from the imaging server.
- **Reason, with evidence.** 42 of 60 alerts in 21 days; one account and one source in all 42; confirmed as the integration that sends images to the clinical applications; none of the three alerts of concern matches.
- **Blind spot.** An intruder who controls the imaging server and uses this account can log on to clinical servers without an alert.
- **Review date.** 30 June 2027, or sooner if the imaging system is upgraded or its server is replaced. Owner: Huda Rahman.

The clinical network range assumes that the hospital's address plan is kept; it is reviewed with each network change.

### Blind spots

- **The imaging server**, as recorded above. A detection for unusual logons *to* `anh-img-01` would cover part of it.
- **Movement inside the clinical network.** The logic never looked at it, and tuning does not change that.
- **Logons without a source address.** Session 03 showed this field empty for a time on some of these servers. The rule depends on the fill-rate check described in Lesson S08-L05.

### False positives

- Administrators working from the administration network: 15 alerts in the measured period, kept on purpose.
- A new integration, or the imaging system moving to another server, which would alert until its exclusion is reviewed. That is the behaviour you want.

## Case

Al Noor Health's detection ANH-DET-007, "Patient record snooping", missed a ward clerk who repeatedly opened one patient's record, as Session 01 described. Huda Rahman has since rebuilt it. It now alerts when a staff account opens the same patient's record five or more times in three days while the patient is not on a ward where the staff member works; the ward comes from a second source, the patient administration system's ward assignment list, joined to the audit events as a lookup, so the detection is only as current as that list.

In its first 30 days the new version raised 90 alerts. Huda reviewed them with the privacy office, using this session's counting rule:

- **3 were of concern.** A ward clerk looked at a neighbour's record. A clinical coder looked at a relative's record. The privacy office ran one planned test with a test account and a test patient.
- **52 were the clinical coding team.** Coders open a record several times after a patient goes home, to assign the codes used for billing and statistics.
- **24 were physiotherapists**, who treat patients on several wards.
- **11 were single cases** with 11 different explanations.

The privacy office also told her of two more improper accesses in the same 30 days, both reported by patients. In each, a member of staff had opened a record once. Neither raised an alert.

Two changes are proposed. **Proposal A**, from an analyst: exclude the Clinical Coding and Physiotherapy departments. **Proposal B**, from the coding team's manager: exclude a clinical coder's account only when the record is on that coder's own worklist, which the records application exports every day. Checked against the 90 alerts, proposal B removes 49 of the coding team's 52, and none of the three of concern.

1. For the detection as it is and for each proposal, work out the alerts left, the alerts of concern kept and the precision. Which proposal would you approve, and what would you tell the author of the other one?
2. Write the exclusion record for the proposal you approve, with all five statements. Choose a review date and give the reason for it.
3. What recall estimate can Huda report, and what should she say beside it? Would either proposal change it? What do the two patients' reports ask for, if not tuning?

## Knowledge check

1. One account raises 90 per cent of a detection's alerts, and a colleague proposes to exclude the account. Name three things to find out first.

Answer: Whether any alert of concern used that account; what the activity is, from its owner, and whether it should be happening at all; and what else describes it, such as the source, the program and the command, so that the exclusion can cover the activity and not everything the account might ever do.

2. After tuning, why is it not enough to report that "the detection still has true positives"?

Answer: One may have been lost while others stayed, and a count can hide that. List the ids of the alerts of concern before the change and confirm each one after it, on the same data. A missing id shows which exclusion was too wide.

3. An exclusion removes many alerts, and none of the known true positives was among them. What else must you ask before approving it?

Answer: What it could hide in future. A few known cases in one period cannot show that a wide exclusion is safe. Ask which accounts, hosts and actions now fall inside it, who can make its conditions true, and whether an intruder doing the targeted behaviour there would still be seen.

## Key terms

- **Exclusion** — A condition added to a detection so that it does not alert on specific, known-benign activity; it should have a narrow scope, a recorded reason and a review date.
- **Exclusion record** — The five statements kept with an exclusion: its exact conditions, its scope, the reason with evidence, the blind spot it opens, and its review date.
- **Noise cause** — One identifiable source of a detection's alerts that are not of concern, such as one program, schedule or team habit, recognised by the values its events share.
- **Review date** — The day on which a detection, or something it relies on such as an exclusion, an allow-list or an assumption, must be checked again and then confirmed, changed or removed; an exclusion whose reason nobody confirms is removed.
- **Tuning** — Changing a detection after release, based on evidence from its alerts, to reduce false positives or close blind spots without losing the true positives it exists to catch.

## Summary

- Begin with a reviewed list of the alerts of concern, then sort the rest into causes. Look inside each group for the alert that does not belong.
- Fix the source or correct the logic before you exclude. Exclude the activity, not the person, the server or the hour.
- Combine who, where and what, and ask of each condition who else could make it true. No losses in one period does not make a wide exclusion safe.
- Record five statements for every exclusion, and let it expire if nobody confirms it.
- **Practical takeaway:** find the oldest exclusion in your SIEM and try to write its five statements. If you cannot state its reason, that exclusion is your next piece of work.

## References

- *Remote Services (T1021)*, ATT&CK v20.1, MITRE: https://attack.mitre.org/techniques/T1021/
- *4624(S): An account was successfully logged on*, Microsoft Learn: https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4624
- *Sigma rules specification*, v2.1.0 (2025), SigmaHQ: https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-rules-specification.md
- *Alerting and Detection Strategies Framework*, Palantir Technologies (GitHub): https://github.com/palantir/alerting-detection-strategy-framework

# S10-L03 — Managing the Portfolio: Owners, Reviews, Retirement

## Overview

A detection is easy to add and hard to remove, so most SOCs run far more of them than anyone looks after. This lesson treats all the detections as one portfolio. It gives every detection an owner, fits a review cycle to the hours you have, and shows how to tell a quiet detection from a dead one and retire the dead ones safely.

## Learning objectives

By the end of this lesson you will be able to:

- **DE101-S10-O3** Manage the portfolio: ownership, review cycles, retirement of dead detections.

## 1. The portfolio and its register

A **detection portfolio** is all the detections an organisation runs, managed together as one set with a limited budget of attention. The word is borrowed from investment for a reason. Nobody judges an investment portfolio by the number of shares in it. The questions are what each one is for, what it costs to keep and whether it still belongs there.

Every detection has running costs, even a silent one: search time every few minutes, a place in every review, a test to repeat, a line in every coverage report. Session 01 met Gulf Meridian Bank with 140 scheduled detections, fewer than 20 of them documented when Rana Saleh joined. Its problem was not a shortage of rules. Nobody could say what the rules were for.

The tool is a **portfolio register**: one table with one row for each detection, showing its owner, purpose, state, last test and next review. It is short on purpose. The details stay in the ADS document and the test record beside the rule (Session 05).

| Column | What goes in it | What an empty cell tells you |
|---|---|---|
| Id and name | As in the repository and the SIEM | The two do not match |
| Requirement | The backlog requirement it serves | Nobody knows why it exists |
| Priority band | The band of that requirement | It cannot be ranked against others |
| Owner and deputy | Two names | It is an orphan |
| State | In trial, released, disabled or retired | Nobody is sure whether it runs |
| Last alert, and alerts in 30 days | From the queue | Unknown cost |
| Last test and verdict | From the test record | Unproven |
| Sources and health check | The log sources it reads, and the check on each | It could be silent and broken |
| Next review | A date | It will never be looked at again |

Build the first version in a day, from three lists you can export: the rules in the repository, the searches enabled in the SIEM and the alerts of the last 30 days. Do not try to fill in every cell. The empty ones are the result.

## 2. Ownership

A **detection owner** is the named person who decides about a detection: whether it changes, how it is tuned and when it is retired. The owner answers for it. The owner does not have to do all the work.

An owner is a person, not a team. "SOC" and "shift leads" are not owners, because everyone in the group can believe that somebody else is looking. Add a **deputy** with the same rights, because people go on leave, change jobs and fall ill.

Three other people are involved, and mixing them up with the owner causes trouble:

| Role | Decides about | Example question |
|---|---|---|
| Detection owner | The logic, the exclusions and the detection's life | Should this rule still exist? |
| Data owner | The log source, its settings and its volume | Can we record this event on those servers? |
| Response owner | What is done about an alert | Who may isolate this computer? |
| SOC lead | Priorities, and disputes between the others | What do we drop this quarter? |

### Orphans

An **orphaned detection** is one that still runs and has no owner who works there. Session 01's file held a good example. GMB-DET-012, a list of 212 hashes, was created in October 2025, was never changed, never fired, and belonged to an analyst who had left the bank. It was still counted in the monthly coverage report. Session 08 met another: GMB-DET-045, written in April 2026 by an analyst who has since left, with no measurement or tuning on record until that session's lab.

Orphans are not caused by carelessness. They are caused by a leaving process that collects the laptop and the badge and never asks about the rules. The cure is cheap:

1. **Add one line to the leaver's checklist:** "Which detections, lookups and dashboards do you own, and who takes each?"
2. **Give every orphan 30 days.** The SOC lead offers it to a likely owner. If nobody takes it, the detection goes to review with retirement as the default answer.
3. **Refuse new orphans.** The review checklist rejects a rule without an owner and a deputy.

The second step sounds hard, and it should. A detection that nobody in the organisation will own is already unattended. The decision only makes that visible.

Watch the opposite problem as well: one person who owns everything. Rana Saleh inherited 140 detections. Nobody can look after 140 with care. Spread ownership to the people who know the systems, such as a senior analyst for email or a cloud engineer for the cloud rules, and keep the detection engineer as reviewer.

## 3. Review cycles that fit the hours you have

A **review cycle** is the fixed interval at which each detection is examined and a decision about it is recorded. Reviews happen for two reasons: because the date has come, or because something has happened. Both models of Lesson S10-L02 look at this. Bailey's matrix has "Little or no active maintenance or monitoring of existing detection" at its lowest level, and the DEBMM uses the share of rules reviewed each year as one of its measures.

**Events that bring a review forward:** the alert volume doubles or falls to nothing; the log source or the software behind it changes; an incident or exercise shows that it missed something; an exclusion reaches its review date; the owner leaves.

**Dates:** the calendar catches what no event announces. Give the important ones more attention, because an equal share for all means too little for each.

### Do the arithmetic

A review plan that needs more hours than you have is not a plan. A manufacturer of car parts, invented for this example, runs 90 detections:

| Band of the requirement | Detections | Reviews a year | Minutes for each | Hours a year |
|---|---|---|---|---|
| P1 | 20 | 4 | 45 | 60 |
| P2 | 40 | 2 | 30 | 40 |
| P3 | 30 | 1 | 20 | 10 |
| **Total** | **90** | | | **110** |

110 hours a year is a little over two hours a week. That can be done. The same company with a quarterly 45-minute review for all 90 would need 270 hours, more than five hours a week, and it would stop in the second month.

Now read the table the other way. If you have only one hour a week, 52 hours a year, you cannot look after this portfolio. You can lower the frequency and accept the risk, find another owner, or run fewer detections. Those are the real choices, and the third is often the best.

### Six questions, one decision

A review is short because the questions are always the same:

1. **Is the reason still there?** The threat, the system, the requirement.
2. **Is the data still arriving, from the whole scope?** Look at the health check and at the source baseline (Session 08).
3. **Does it still work?** The date and verdict of the last test. If it has expired, run it.
4. **What did it cost, and what did it find?** Alerts, hours, alerts of concern since the last review.
5. **Are the exclusions still true?** Each has a reason and a review date.
6. **Does another detection do the same job?** Better, on more data, or with less noise.

Every review ends in one of five decisions, recorded with a date and a name:

| Decision | When | What follows |
|---|---|---|
| Keep | The answers are good | New review date |
| Tune | It works but costs too much | A tuning record, as in Session 08 |
| Repair | The data or the logic is broken | A dated task; the coverage map is lowered today |
| Merge | Two detections do one job | One rule that covers both; the other is retired |
| Retire | The reason has gone, or it cannot work and will not be repaired | The procedure in section 5 |

"Look at it again next time" is not on the list. If the same detection gets that answer twice, choose one of the five.

## 4. Dead, or only quiet?

A **dead detection** is one that can no longer do its job, whatever the SIEM says about its status, because its reason, its data or its logic has gone. A dead detection is worse than none. It costs a little search time. It also stands on the coverage map and tells everyone that a behaviour is watched.

The mistake is to look for the dead among the silent ones and stop there. Lesson S01-L02 warned that "It never fires" is a bad reason to retire a detection. A rule for a rare disaster should be silent for years. Silence is a question, and these four steps answer it, in order:

```text
1. Is there still a reason?       no  -> retire: the reason has gone
   (threat, system, requirement)  yes -> go on
2. Is the data arriving, from     no  -> repair the source, or retire if it will never return
   the whole scope, with the      yes -> go on
   fields the logic reads?
3. Does it fire when tested?      no  -> repair the logic, or retire if nobody will
                                  yes -> it is alive, however quiet: go on
4. Does another detection cover   yes -> merge, or retire the weaker one
   all of this, at least as well? no  -> keep, with the test result and a new review date
```

The order saves work. There is no point in testing a detection for a system that was switched off last year.

Work through three examples from the car parts company, each with no alerts for a year:

- **Remote support product.** The rule watches a remote support product that was removed in the spring. Step 1 ends it: the reason has gone. Retire it, after checking that the product really is off every computer.
- **Endpoint agent stopped on a server.** The reason stands, since an intruder who can stop the agent can work unseen. The data arrives from all servers. A planned test on a lab server raises an alert. It is alive, and it is one of the best rules the company has. Keep it.
- **Logon with a leaver's account.** The reason stands. At step 2 the lookup of leavers turns out to be empty since the personnel system was replaced in February. For ten months the rule compared every logon with an empty list. Repair the feed, test it, and lower the coverage map until the test passes.

All three looked the same in the alert queue: zero.

Noisy detections can be dead too. If an alert is closed in five seconds, every time, by everyone, the detection finds nothing any more, even though its logic is right. Session 08's answer comes first: measure it, then tune it. If two honest attempts at tuning leave it unread, replace it with something narrower and retire the old one.

One more kind is easy to miss: the detection that works, on a thing nobody needs. It has an owner, data and a passing test. Its requirement is P3, and the reason came from a report four years ago. The question for these is what else the hour could buy.

## 5. How to retire a detection safely

Session 01 defined **retirement** as the deliberate removal of a detection from production, with a recorded reason, because it is no longer needed, no longer able to work, or replaced. "Deliberate" and "recorded" are what separate it from switching a rule off in anger at three in the morning.

1. **Write the reason**, with evidence, and the answer to one question: what will we no longer see?
2. **Ask the people who use it.** The triage team, the incident handlers, and anyone whose dashboard, report or risk score reads its alerts. A detection that looks useless alone may contribute to a risk score (Session 09).
3. **Have it reviewed.** Retirement is a change like any other: a branch, a pull request and a second person. The bank's repository uses the prefix `retire-` for these branches.
4. **Disable it, and wait.** Turn it off in the SIEM and leave it in the repository, marked as disabled, for a fixed time, such as 30 days. If somebody misses it, bring it back in a minute.
5. **Remove it, and keep the record.** The history in Git keeps the rule. The retirement record keeps the reason.
6. **Change the coverage map on the same day**, and the register, and the list the health checks use. If the behaviour is now without cover, put the gap on the backlog with its original date.

The record is short enough to write for every one:

```text
RETIREMENT RECORD
Detection:            <id and name>
Reason:               no longer needed / cannot work and will not be repaired / replaced by <id>
Evidence:             <what was checked, by whom, on what date>
Last alert, last test: <dates and verdict>
What we no longer see: <behaviour and scope; "nothing" needs a reason>
Coverage map:         <level before, level after, date changed>
Gap on the backlog:   <requirement id, or why there is no gap>
Used by:              <reports, dashboards, risk scores that were checked>
Agreed by:            <owner, reviewer, date>
Disabled on / removed on: <dates>
```

The line "What we no longer see" does the most work. If the answer is something you still need, you are not retiring a detection. You are recording a gap, and somebody senior should know.

Two warnings. Never retire the last detection of a priority behaviour because it is noisy, without telling the SOC lead in writing. And never retire in bulk because a project wants a smaller number: 60 retirements in an afternoon are 60 checks that nobody made.

## 6. Keep the portfolio the right size

Rules are added after every incident, report and exercise, and nothing removes them by itself. A few habits keep the number near what the team can look after.

- **Ask for the running cost before release.** The release plan already asks about search cost and noise. Add minutes of review a year. If the author cannot find an owner with those minutes, the detection is not ready.
- **Look for overlap first.** After an incident, somebody writes a new rule in a hurry. Before it is merged, search the register for a detection that nearly does the job. Widening an old rule, with its test, is often better than adding a near copy.
- **Give new detections a first birthday.** At the first annual review, the owner must make the case for keeping it. The question is "why keep?" and not "why remove?"
- **Report retirements as good news.** If the monthly report celebrates only new rules, nobody will ever remove one. "Released 3, retired 7, none of the 7 left a gap" describes a healthy month.

Do not set a target number of detections. The right size is the number your owners can review, test and answer for. That can be 40 in a small hospital and 400 in a large bank. If the review plan fits the hours, and every row of the register is filled in, the size is right.

A last word on rules you did not write. Vendors and communities publish detection rules by the thousand, and switching on a whole package takes a minute. Each one then needs what your own rules need: a reason, an owner, a test and a review date. Bring them in one at a time, through the same review, or you will have a new version of the 140.

## Knowledge check

1. A law firm's detection for deleted audit logs has raised no alert in two years. A manager asks you to retire it "because it does nothing". What do you check, and in which order?

Answer: First whether the reason still stands, which it surely does for deleted audit logs. Then whether the data arrives from all the systems in scope with the fields the logic reads. Then whether it fires in a planned test. Then whether another detection covers it at least as well. If it passes the test and nothing replaces it, keep it and record the result: silence is normal for this behaviour.

2. A charity has 60 detections and one person with one hour a week for reviews. Quarterly reviews of 30 minutes each are proposed. Is that possible, and what would you suggest?

Answer: No. 60 × 4 × 0.5 hours is 120 hours a year, and there are about 52. Review the P1 detections quarterly, the others once a year or when something changes, spread ownership to other people, and use the first round of reviews to retire what is dead or duplicated.

3. A detection was retired last month. Name two places, apart from the SIEM, that must have changed on the same day, and say why.

Answer: The coverage map, because it would otherwise claim cover that no longer exists, and the backlog, if the behaviour is still a priority and is now a gap. The register and the health check list should change too.

## Key terms

- **Detection portfolio** — All the detections an organisation runs, managed together as one set with a limited budget of attention.
- **Portfolio register** — One table with one row for each detection, showing its owner, purpose, state, last test and next review.
- **Detection owner** — The named person who decides about a detection: whether it changes, how it is tuned and when it is retired.
- **Orphaned detection** — A detection that still runs and has no owner who works there.
- **Review cycle** — The fixed interval at which each detection is examined and a decision about it is recorded.
- **Dead detection** — A detection that can no longer do its job, whatever the SIEM says about its status, because its reason, its data or its logic has gone.
- **Retirement** — The deliberate removal of a detection from production, with a recorded reason, because it is no longer needed, no longer able to work, or replaced.

## Summary

- Manage all the detections as one portfolio, in a register whose empty cells show you the problems.
- Every detection has a named owner and a deputy. An orphan gets 30 days to find one, and then goes to review with retirement as the default.
- Fit the review cycle to the hours you have, and end every review with one of five decisions: keep, tune, repair, merge or retire.
- A silent detection may be alive, broken or pointless. Check the reason, the data, a test and any overlap, in that order.
- **Practical takeaway:** export the list of enabled searches in your SIEM and write a name beside each one. The rows where you cannot are your first review list.

## References

- Kyle Bailey, *Detection Engineering Maturity Matrix*, 2021, updated 2022: https://detectionengineering.io
- Elastic Security Labs, *Elastic releases the Detection Engineering Behavior Maturity Model*, 6 September 2024: https://www.elastic.co/security-labs/elastic-releases-debmm

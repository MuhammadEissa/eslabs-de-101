# S10-L05 — Reporting to Leadership, and Your Next Steps

## Overview

Leaders decide what a detection programme gets, and most of them have never seen a good report about one. This lesson teaches a one-page report built on three statements: what we can detect, what we cannot, and what it would cost to change that. It then explains the capstone, the final exam and some steps to take after the course.

## Learning objectives

By the end of this lesson you will be able to:

- **DE101-S10-O5** Report to leadership: what we can detect, what we cannot, and what it would cost to change that.

## 1. Who reads it, and what they decide

A **leadership report** is a short, regular account of what the organisation can and cannot detect, what it would cost to change that, and what decision is needed. Its readers may be a CISO, a chief executive, a hospital's medical director or a board. They are intelligent, busy, and not interested in how a detection works.

They can do things that you cannot. They can spend money, order another department to change a setting, accept a risk in the organisation's name, or say that something matters less than you think. A report that asks for none of these is a newsletter.

So begin from the decision and work backwards. Before you write, complete this sentence: "After reading this page, I want ___ to decide ___ by ___." If you cannot, you are not ready to write.

Three mistakes ruin most reports:

- **The activity report.** "We handled 4,212 alerts and released 11 detections." The reader learns that you were busy.
- **The green dashboard.** Everything is fine, until the day of the incident. After that, nobody believes the next one.
- **The frightening list.** Forty gaps, all urgent. A reader with no way to choose will choose nothing.

Session 02 promised a better shape, with three statements. The rest of this lesson builds them one by one, using the invented water company of Lesson S10-L01. All its figures are made up.

## 2. Statement one: what we can detect, and have shown

The words "and have shown" do the work. A leader who reads "we can detect" will take it to mean "if it happens, we will know". Only validated coverage supports that. For anything else, use a weaker verb.

| Coverage level | What you may write |
|---|---|
| 3, validated | "We detect this. We proved it on production systems on [date]." |
| 2, tested | "We expect to detect this. It worked in a test, but not yet across all the systems." |
| 1, a rule exists | "We have a rule for this that has never been tested. Do not rely on it." |
| 0, none | "We would not see this." |

Write the behaviour in the reader's language. Leave out technique numbers, product names and event numbers.

| For the team | For the leader |
|---|---|
| T1110.003 validated on Entra sign-in log | An outsider trying common passwords against many of our staff accounts |
| T1136.001 partial, 31 of 40 servers | Somebody creating a new account on one of our servers; we would see it on 31 of the 40 |
| T1567.002 no coverage, upload sizes not logged | Data being copied to a private storage service; our records do not show how much was sent |

Group the behaviours so that there are three to five lines. Leaders think about what would hurt: "stops the pumps", "leaks customer data", "moves money". Those are better headings than tactics.

Say when each was last shown. "Tested in February" is a fact with an age. "Covered" is not.

Do not offer a percentage of ATT&CK. Session 02 explained why: a cell with a rule does not mean detection, and the full matrix is not a list of what matters to you. If somebody asks for one number, give the validated share of your own priority list, with both counts: "four of our 24 priority behaviours".

## 3. Statement two: what we cannot detect

This is the statement that people leave out, and the reason to write the report at all. It takes some courage. Three things make it easier.

**Choose.** Not every gap. Take the three to five that matter most, from the top of the backlog. Say that the full list exists and where it is.

**Explain each one in four parts:** what could happen, what it would mean for the organisation, why we would not see it, and what protects us meanwhile.

> *An intruder who gets the password of a maintenance contractor could connect to our network at night. That is how the pumps at two other utilities were stopped. The gateway that contractors use does not send us its records, so we would not see the connection. For now, the gateway is open only on working days.*

Four sentences, no jargon and no drama. The reader now knows more about the company's exposure than from any dashboard.

**Separate the kinds of "cannot".** They have different remedies, and mixing them hides the cheap ones:

| Kind | Example sentence | Who can fix it |
|---|---|---|
| No data | "Our records do not contain it." | The owner of the system, with your request |
| Data, but no detection | "We record it, and nobody has built the check." | You, with time |
| A detection, but no proof | "We have a check that we have not tested." | You, with permission to test |
| It cannot be told apart from normal work | "Our own staff do the same thing every day." | Perhaps nobody. A preventive control may be better |

The last row matters for credibility. Some behaviours should not be a detection at all, and saying so shows judgement.

Never write "no gaps". And never let a gap be found in an audit or an incident before it was in your report. If you told leadership in March and it happened in June, you have a hard conversation about a decision. If you did not tell them, you have a hard conversation about you.

## 4. Statement three: what it would cost to change that

A gap without a price is a complaint. Every change costs three kinds of thing. Most requests mention only the first:

- **Data.** Gigabytes a day against the SIEM licence, storage for the retention period, and load on the systems that write the log. Session 03 showed how to estimate it.
- **People.** Days to build and test, then the hours a week that somebody will spend on the alerts, for ever. This running cost is the one that surprises everyone a year later.
- **Time.** How long until it works, including approvals, a pilot and the two-week trial.

Offer choices. One request can only be accepted or refused. Two or three options let a leader do what leaders are for. Always include doing nothing, with its consequence, because doing nothing is what happens by default.

The water company's page offers these:

| Option | What becomes detectable | Data | People | Ready by | What we would still not see |
|---|---|---|---|---|---|
| A. Send us the contractor gateway's records | Contractor sign-ins at unusual times or from unusual places | 2 GB a day; the licence allows 100, and we use 88 | 4 days to build, then 1 hour a week | 6 weeks | What contractors do after they connect |
| B. Test the nine detections that have never been tested | Nothing new; we learn which of the nine work | None | 9 days, and permission from three system owners | 10 weeks | The six behaviours with no detection |
| C. Both | A and B | 2 GB a day | 13 days, then 1 hour a week | 14 weeks | As above |
| D. Neither | Nothing | None | None | | An intruder with a contractor's password |

Check the arithmetic as if an opponent will, because one will. 88 + 2 = 90 of 100 GB, so the licence is enough. C needs 4 + 9 = 13 days. If the team has one engineer with ten free days in the quarter, C does not fit into it, and the page must say so.

Then **recommend one**, with one reason. "We recommend A. It closes the way in that stopped two other utilities, and it needs four days." A leader may decide differently. That is their right, and you want it in writing.

### Numbers on the page

Use as few as you can, with counts. From the four metrics of Lesson S10-L01, take the one or two that support the decision. Show the change since the last report and say what caused it, including when the number got worse. "Validated fell from five to four, because one test expired and the system was not available to repeat it" takes one line and earns a great deal of trust.

## 5. One page, five parts

Everything above fits on a page if every part is short.

```text
WHAT WE CAN AND CANNOT DETECT                                     First quarter, 31 March
To: the operations director          From: the security operations team

THE DECISION WE NEED
  Approve sending the contractor gateway's records to our monitoring system by 15 April.

WHAT WE CAN DETECT, AND HAVE SHOWN     4 of our 24 priority behaviours
  - Outsiders trying common passwords on staff accounts (tested in February)
  - A new administrator account on the office network (tested in January)
  - Somebody switching off the security software on our office servers (tested in March)
  - Large copies of customer data leaving the billing system (tested in March)
  Five more worked in a limited test. Nine have a check that was never tested: do not rely on them.

WHAT WE CANNOT DETECT TODAY            the three that matter most, of six
  - An intruder using a contractor's password at night. Two utilities were stopped this way.
    The gateway does not send us its records. It is open only on working days for now.
  - Changes to the pump control programs. The system keeps no record of them.
  - Customer data copied slowly over weeks. It looks the same as normal work. We suggest a
    limit in the billing system instead of a detection.

WHAT IT WOULD COST TO CHANGE
  A. Contractor gateway records: 4 days, 1 hour a week, no licence cost. Ready in 6 weeks.
  B. Test the nine untested checks: 9 days and three permissions. Ready in 10 weeks.
  Neither: we would learn about a contractor intrusion from its effects.
  We recommend A now and B next quarter. We have ten free days this quarter; both need 13.

HOW FAST WE FIND THINGS
  Of seven real cases and exercises in the last twelve months, we detected five: three within
  35 minutes, one after three hours and one after nine days. Two were found by other people.
```

Look at what is missing: technique numbers, rule names, the number of alerts, colours, and any promise. With only five cases, plain counts say more than a median.

Before you send it, do three tests:

1. **The stranger test.** Give it to somebody outside IT for two minutes. Ask what you want and why. If they cannot say, rewrite it.
2. **The evidence test.** Put your finger on each claim and name the record behind it. If there is none, weaken or remove the claim.
3. **The morning-after test.** Imagine that the first item on the "cannot" list happened last night. Would you be content with this page?

If you report regularly, keep the format. A leader who has read the same five parts three times will find what changed in ten seconds.

## 6. The capstone, the exam and what comes next

### The capstone

The capstone puts the whole course into one pack for Al Noor Health: a prioritised backlog, an audit of the data, five detections that you document and test, a tuning record, a coverage map and a one-page leadership report. The brief is in this session's lab. It is a **take-home assessment**. In class you get the briefing, start the data audit and the backlog, and can ask questions in a clinic. You finish at home, and the pack is due two weeks after the session. Expect about eight hours in all: two in class and about six at home. That is an estimate. Nobody has timed it yet.

Your instructor marks it on a published rubric, and 70 out of 100 passes. No AI grades it. Three things are worth knowing now. The pack is one answer of limited length, so it is written in short records, with one full ADS document. You choose the five behaviours, and any sensible choice can earn full marks. And an honest "we cannot detect this, because this record does not exist" earns the marks for that line, while a detection claimed over missing data does not. That is the subject of this lesson, applied to you.

### The final exam

The **final exam is separate from the capstone** and is not part of the eight hours. It has 50 multiple-choice questions in two parts of 25. Part A covers Sessions 01 to 05, and Part B covers Sessions 06 to 10. The pass mark is 70 per cent in each part, which means 18 correct answers of 25, and both parts must be passed. Most questions give you a short situation and ask what you would do. To prepare, go back to the session quizzes and read the explanations, above all for the answers you got right by luck.

The course certificate needs every lesson completed, every session quiz and practical passed, the capstone passed, and both parts of the exam passed.

### After the course

Detection engineering is learned by owning detections over time. A plan for the first year:

| When | Do this |
|---|---|
| First month | Pick three detections at work. Write the ADS document for each and test each one. If you do not work in a SOC yet, do the same with the course files, and keep it all in a Git repository of your own |
| By three months | Take one report through the whole path: requirement, data check, detection, test, tuning record. Ask a colleague to review it with the checklist of Session 05 |
| By six months | Own a small portfolio, such as all the email detections. Set the review dates and keep them |
| By one year | Write a leadership page for real. Assess your team against one of the models of Lesson S10-L02 |

A portfolio of your own work is worth more in an interview than a list of tools. Use the course's fictional organisations or your own lab in it, and never your employer's data, rules or incidents.

The NICE Framework (Components v2.2.0, 2026), which Session 01 used to place the job, has neighbouring work roles to grow into. *Defensive Cybersecurity* (PD-WRL-001) is the nearest to this course: "Responsible for analyzing data collected from various cybersecurity defense tools to mitigate risks." *Threat Analysis* (PD-WRL-006) suits people who enjoy Session 02 most. *Incident Response* (PD-WRL-003) suits those who enjoy the pressure. The framework describes work and not careers, so use it to compare job advertisements, not to predict your life.

## Knowledge check

1. A leadership page says: "We are covered against account takeover." The coverage map shows a rule at level 1. Rewrite the sentence.

Answer: For example: "We have a check for account takeover that has never been tested. Do not rely on it until we have proved it, which we plan to do by the end of May." The verb must match the evidence, and level 1 supports only the existence of a rule.

2. A pharmacy chain's security lead asks the board for "20 GB a day more licence". The board asks what for. What was missing from the request?

Answer: The behaviour that would become detectable and what it would mean for the company; the people and the time needed as well as the data; what would still not be seen; other options, including doing nothing; and a recommendation with a date for the decision.

3. Your report's most important number got worse this quarter, for a good reason. What do you do with it?

Answer: Show it, with the change and the cause in one line. If the number disappears, the reader will wonder which others are missing. An honest fall makes the later rises believable.

## Key terms

- **Leadership report** — A short, regular account of what the organisation can and cannot detect, what it would cost to change that, and what decision is needed.
- **Validated coverage** — Coverage confirmed by a recorded test on production systems across the stated scope, with the data source health-checked and the alerts handled by triage with a written response.
- **NICE Framework** — NIST's framework that describes cybersecurity work as work roles with tasks, knowledge and skills; Components v2.2.0 (April 2026) at the time of writing.

## Summary

- Start from the decision you need. A report that asks for nothing changes nothing.
- Say what you can detect in words that match the evidence: only a validated detection supports "we detect this".
- Say what you cannot detect: the three to five gaps that matter most, each with its effect, its cause and what protects you meanwhile.
- Give every change a cost in data, people and time, offer options that include doing nothing, and recommend one.
- **Practical takeaway:** write the "what we cannot detect" part first. If it is honest and clear, the rest of the page almost writes itself.

## References

- NIST, *NICE Framework Current Versions* (Components v2.2.0): https://www.nist.gov/itl/applied-cybersecurity/nice/nice-framework-resource-center/nice-framework-current-versions
- NIST, *NICE Releases NICE Framework Components v2.2.0*, 28 April 2026: https://www.nist.gov/news-events/news/2026/04/nice-releases-nice-framework-components-v220

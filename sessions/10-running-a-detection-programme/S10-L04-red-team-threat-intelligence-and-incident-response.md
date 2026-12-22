# S10-L04 — Red Team, Threat Intelligence and Incident Response

## Overview

A detection team that chooses its own work will build what it already understands. The red team, threat intelligence and incident response each see something the detection team cannot. This lesson shows how to turn what they know into backlog items, what each of them needs back from you, and how to keep the exchange going when everyone is busy.

## Learning objectives

By the end of this lesson you will be able to:

- **DE101-S10-O4** Work with the red team, threat intelligence and incident response to feed the backlog.

## 1. Three neighbours, one backlog

Session 01 placed detection engineering beside its neighbours in the SOC. Session 02 turned threat reports into requirements. Now consider the whole flow. New work for the backlog comes from three main partners, and each knows a different kind of truth:

| Partner | What they know | How sure it is | What it cannot tell you |
|---|---|---|---|
| Threat intelligence | What attackers did to somebody else | A report, often second-hand | Whether it would work here |
| Red team or purple team | What works here, when a skilled person tries | A dated action on your own systems | Whether anybody will really try it |
| Incident response | What an attacker actually did here | Evidence | Whether it is the most likely next event |

None of the three is enough alone. A backlog fed only by intelligence follows the news. One fed only by the red team follows the taste of a few skilled people. One fed only by incidents prepares carefully for last year. A healthy backlog shows all three as sources, and a quick look at its source column shows when one has gone quiet.

The rule that keeps this manageable is simple: **whatever the source, every item enters the backlog in the same form.** That form is the requirement of Session 02: behaviour, scope, data needed and expected response, with a source you can check. It is then scored with the same four factors. No partner has a private door, and nobody's item is first because they shouted.

A short **intake form** is enough. It is the small set of questions that turns somebody's finding into a requirement:

```text
1. What did somebody do, or could do?       (one behaviour, in one sentence, no product names if possible)
2. Where was it seen, and when?             (report and paragraph, exercise action, or incident timeline row)
3. Which of our systems does it concern?
4. What did we see at the time?             (no event / event but no alert / alert but nobody acted / caught)
5. What should happen if it is seen again?  (who does what, how fast)
6. Who can answer questions about it?
```

Question 4 does most of the sorting. Each answer leads to a different kind of work, as the next section shows.

## 2. The red team and the purple team

The NIST glossary, quoting the CNSSI 4009-2022 glossary, defines a red team as "A group of people authorized and organized to emulate a potential adversary's attack or exploitation capabilities against an enterprise's security posture." Session 08 separated two ways to work with one. In a **red team exercise** the team acts alone, with a goal, and the shifts do not know. In a **purple team** exercise both sides work openly, one action at a time.

They answer different questions. (The DEBMM of Lesson S10-L02 places red team exercises, third-party assessments and work with outside intelligence providers in one Tier 3 criterion, external validation.) Use the purple team to check whether detections work, technique by technique. Use the red team to find out whether you would notice and act on something you did not expect. A secret exercise is an expensive way to discover that a log source is missing. Find that out first, openly, in an afternoon.

### Before

Agree in writing, with the red team lead and the SOC lead:

- **What will be recorded.** Every action with its time in UTC, the host, the account and the exact command. Without this log the exercise cannot be measured. With it, every action becomes a known instance (Session 08).
- **Who knows.** At Gulf Meridian Bank's exercise in December 2026, the incident response lead and the SOC lead knew, and the shifts did not.
- **What happens when it is caught.** Who tells the analysts, when, and how a real incident in the same week will be told apart from the exercise.
- **Which priority behaviours you would like included.** Offer a list from the coverage map: rows at level 1 or 2 that you believe in and have not proved.

That last point is a matter of balance. If the red team tests only your list, you learn nothing about what you did not think of. Ask for some, and leave the rest to them.

### After

Sit down together within a week and go through the log, action by action. Put each one into a row:

| What happened | What it means | What enters the backlog |
|---|---|---|
| No event was recorded | A data blind spot | A logging change request, then a requirement |
| Events arrived, no alert | No detection, or a logic blind spot | A new requirement, or a change to an existing rule |
| An alert was raised, nobody acted | The handover failed | A better alert or runbook (Session 09), not a new rule |
| An alert was raised and handled | It works | A new positive test sample; the coverage map is updated |

The third row is the one that detection teams tend to miss, because their part worked. For the organisation the result was the same as no alert.

Give the red team something back: tell them, action by action, what you saw. They rarely find out, and it makes their next exercise better. A dispute about whether a detection "counts" is a waste of the meeting. The time of the action and the time of the alert settle it.

## 3. Threat intelligence

Intelligence analysts read more in a week than you will in a quarter. The usual complaint on both sides is the same: they send reports, and nothing happens. The reports are often about products you do not run or lists of addresses that will be useless in a month, and nobody ever told the analyst that.

So **ask better questions.** A **standing question** is a question the detection team asks the intelligence team to keep answering, chosen from the organisation's assets and backlog. Three or four are enough:

- "Which behaviours have been reported against organisations like ours in the last quarter, on systems that we run?"
- "For the P1 items on our backlog, has anything changed in how attackers do them?"
- "What did the attackers do *after* they got in?" Reports are rich in first steps and poor in later ones, and the later ones are what your logs can show.

To answer these, the analyst needs things from you: the asset list, the list of what you collect, and the current backlog. Few intelligence teams have ever been shown them. Half an hour with your log inventory will do more for the quality of the reports you receive than any subscription.

NIST's incident response guide, SP 800-61 Rev. 3 (April 2025), makes the same link. It lists among the uses of cyber threat intelligence "improving the accuracy of cybersecurity technologies with incident detection or response capabilities" and understanding the methods that attackers use, and it points readers to SP 800-150 for guidance on sharing.

When a report arrives, use Session 02's method: separate behaviours from indicators, write a requirement for each behaviour that matters here, and score it. Give indicators to the indicator process, with an expiry date. Then close the loop. Each report gets an answer within two weeks, even a short one:

```text
Report:            sharing group note, received 4 March
Used for:          one new requirement (P2); one existing requirement moved from relevance 2 to 3
Not used, and why: the mail gateway product in paragraph 6 is not used here
Question back:     how did the intruders move from the mail server to the file servers?
```

After a few of these, the reports get better, because the analyst knows what you can use.

## 4. Incident response

Incidents are the most expensive source of backlog items, and the most honest. Something really happened, in your organisation, with your logs. NIST describes the improvements that come out of handling an incident as including "identifying TTPs that are not currently being blocked by safeguards or flagged by detection technologies". TTPs are tactics, techniques and procedures, the attacker's methods. That is a detection backlog, described by an incident response standard.

The guide also says when: "The lessons learned during incident response should often be shared as soon as they are identified, not delayed until after recovery concludes." Do not wait for the final report, which may take two months. While the incident is still open, the detection engineer can help in three ways:

- **Join the case early**, as a listener. Ask for the timeline as it is written.
- **Offer searches, not opinions.** "Has this happened on any other host in the last 90 days?" is a hunting question that you can answer in minutes.
- **Build a temporary detection if it helps contain the case**, with an owner, a label and an end date. Rules written in the middle of an incident are often narrow and noisy. After the case they go through the normal review or they are retired, as Lesson S10-L03 describes. They must not quietly become permanent.

### Five questions for the review

When the case closes, bring these to the review meeting:

1. What was the first event that we could have detected? Did we record it?
2. Which steps did we have a detection for? Did each one fire? If not, was it the data or the logic?
3. How did we find out in the end: our own alert, a member of staff, or somebody outside?
4. How long was it from the first event to the first alert, and from the alert to somebody opening it?
5. Which one new or repaired detection would have shortened this case the most?

The last question matters because a review tends to produce a long list. An intruder's path has many steps, and you do not need a detection on every one. Find the step that every variation of the attack must pass through, at a point where there is still time to act.

Translate what you hear. "We need better monitoring" is a feeling, not a requirement. Ask what was done, on which system, and what the logs held. A vague sentence that survives into the backlog will still be there next year, because nobody can build it, and nobody dares to delete it.

Be careful with blame. If the review becomes a search for the person who missed an alert, people will stop telling you what they missed, and you will lose your best source.

## 5. Keep it going

Good relations start after every incident and fade by the next quarter. A small routine keeps them alive.

| When | Who | What |
|---|---|---|
| Weekly, 15 minutes | Detection engineer, triage lead | New closed cases; alerts that nobody understood; anything urgent |
| Monthly, 45 minutes | Detection, intelligence, incident response, red team | New items on the intake form; each item from last month: accepted, refused or waiting, and why |
| Quarterly | The same, with the SOC lead | The backlog in order; coverage changes; plans for exercises and tests |
| After an exercise or incident | Those who took part | The action-by-action table, or the five questions |

Three habits make the monthly meeting worth attending. Every item gets one of three answers, **accepted, refused or waiting**, with a reason. The backlog is on the screen in priority order, so that whoever wants to put something at the top can see what it would push down. And the first five minutes report what came of last month's items. People stop bringing findings to a place where findings disappear.

Threat hunting belongs in this circle too. A hunt that finds something is a requirement with proof. A hunt that finds nothing still tells you which data was missing.

### When something is urgent

Once in a while a partner brings an item that cannot wait: an attack that is happening this week in your sector. Have a rule before it happens. One is enough: the SOC lead alone may put an item at the front, for a stated number of days, and must name what waits. After that time it is scored like everything else. Without the rule, everything becomes urgent. With it, urgency has a price that somebody senior agrees to pay.

### What not to share

Two limits apply. A planned red team exercise is known to few people, so its details do not go on a shared backlog before it ends. Some intelligence arrives with conditions about who may read it. Write the requirement so that it describes the behaviour without the source's name, and keep the source where the conditions allow.

## Case: three messages in one week

It is the first week of February 2027 at Gulf Meridian Bank. Rana Saleh has time to build one new detection this month. Three messages reach her.

**From the red team lead.** "We are planning the next exercise for May. If it helps, I can send you the list of techniques now, so that your detections are ready. Last time some people found the results embarrassing."

**From Adel Mansour, threat intelligence.** "A sharing group note, received today. At two insurers in the region, intruders with a cloud administrator's access started virtual machines of their own in the victims' cloud accounts, in a region that the companies never used. They worked from those machines, where no endpoint agent was running. The note names no cloud provider, and it lists nine addresses."

**From an incident handler, in the draft review of case IR-2027-004.** "Over two days an employee copied customer letters from his workstation to a personal storage service, in 38 uploads of about 1 MB each. We learned of it on the third day from a colleague. Detection failed. We need a better data loss rule."

The bank's detection GMB-DET-064, whose trial began on 11 January 2027, reads the web proxy log. It selects a single upload of 5,000,000 bytes or more to a destination outside the allow-list that few computers contact.

1. Turn the second and the third message into backlog entries: the behaviour, the scope, the data needed and the expected response. For each, name the facts you must find out before you can score it.
2. The handler wrote "Detection failed". Say exactly what happened, as far as the case text allows, and what kind of work it leads to.
3. What do you answer the red team lead? Then write one sentence of feedback for each of the other two people.

## Knowledge check

1. After a purple team exercise, one action produced an alert at the right time, and the analyst closed it as routine. A colleague marks the row "detected, no work needed". What is missing?

Answer: The alert worked and the handover did not. For the organisation the result is the same as no alert. The work is a clearer alert or runbook, and a check of why it looked routine. A new rule is not needed.

2. An intelligence analyst at a broadcaster says that none of his 14 reports this year led to a detection. Give two things the detection team should do.

Answer: Answer every report briefly with what was used, what was not and why; and give the analyst the asset list, the log inventory, the backlog and a few standing questions, so that the next reports concern systems and behaviours that matter there.

3. During a ransomware case a responder asks for a rule on one file name, today. How do you handle it?

Answer: Build it if it helps to contain the case, with an owner, a label that marks it as temporary and an end date. After the case, review it like any other detection: turn the behaviour behind the file name into a requirement, and retire the temporary rule.

## Key terms

- **Red team** — A group authorised to act as an attacker against its own organisation, to show whether an intrusion would be noticed and handled.
- **Purple team** — Attackers and defenders working together openly, running an action and checking its detection before moving to the next.
- **Incident response** — The coordinated work of containing, investigating, eradicating and recovering from a confirmed security incident, and learning from it.
- **Intake form** — The small set of questions that turns somebody's finding into a detection requirement, the same for every source.
- **Standing question** — A question the detection team asks the intelligence team to keep answering, chosen from the organisation's assets and backlog.
- **Temporary detection** — A detection built during an incident to help contain it, with an owner, a label and an end date.

## Summary

- Intelligence knows what happened to others, the red team what works here, and incident response what really happened here. The backlog needs all three.
- Every item enters through the same form and is scored in the same way, whoever brings it.
- After an exercise, sort each action by what you saw: no event, no alert, no action or caught. Each leads to different work.
- Share incident lessons while the case is still open, and end each review with the one detection that would have shortened it most.
- **Practical takeaway:** answer the next intelligence report you receive with four lines: what it was used for, what was not used, why, and one question back.

## References

- NIST, *SP 800-61 Rev. 3, Incident Response Recommendations and Considerations for Cybersecurity Risk Management: A CSF 2.0 Community Profile*, April 2025: https://csrc.nist.gov/pubs/sp/800/61/r3/final
- NIST Computer Security Resource Center, *Glossary: red team*, definition from CNSSI 4009-2022: https://csrc.nist.gov/glossary/term/red_team
- Elastic Security Labs, *Elastic releases the Detection Engineering Behavior Maturity Model*, 6 September 2024: https://www.elastic.co/security-labs/elastic-releases-debmm
